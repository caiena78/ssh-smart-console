// Plugins: one folder per plugin in <config dir>/plugins/<name>/ holding plugin.json, a Python script and optional files.
// The app runs `python script` with one JSON request on stdin and reads one JSON answer from stdout:
//   in:  {"args": {...}, "session": {"name", "host"}, "config": {...}, "data": {...}}
//   out: {"commands": ["line", ...], "notes": "optional"}  or  {"error": "why"}
// config = the plugin folder's config.json. data = the answers to the manifest's "data" requests, fetched by the app
// (see gather) so a plugin never holds a token: later requests can use earlier results, e.g. "{device.site.id}".
// A plugin never touches a device: its commands go to a review box (or to the AI, which proposes them to the user).
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUT: u64 = 1_000_000;
const MAX_FILE: usize = 200_000;
const MAX_FILES: usize = 20;
const MAX_DATA: usize = 10;
const RESERVED: [&str; 6] = ["session", "args", "answers", "config", "data", "netbox"];

/// Plugin names become folder names, so only these characters (no path separators or dots).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn valid_ident(n: &str) -> bool {
    n.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && n.len() <= 40
}

/// A file inside a plugin folder: plain name, a known extension, not hidden.
fn valid_file(n: &str) -> bool {
    n.len() <= 64 && !n.starts_with('.') && n.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        && [".py", ".json", ".md", ".txt", ".csv"].iter().any(|e| n.ends_with(e))
}

// ---------- forms: what a plugin may ask the user for ----------

const FIELD_TYPES: [&str; 6] = ["text", "password", "textarea", "number", "select", "checkbox"];
const MAX_FIELDS: usize = 30;

/// One field of a form, checked and cleaned. A plugin's words are shown to the user as plain text, never as HTML. A "password" field
/// (or any text field marked "secret") is masked, and what is typed in it never reaches the plugin or the AI: see typed secrets in main.rs.
fn clean_field(f: &Value) -> Result<Value, String> {
    let name = f["name"].as_str().unwrap_or("");
    if !valid_ident(name) {
        return Err(format!("A form field name {name:?} must be letters, digits and _ (starting with a letter or _)."));
    }
    let ty = f["type"].as_str().unwrap_or("text");
    if !FIELD_TYPES.contains(&ty) {
        return Err(format!("Field {name}: type must be one of {}.", FIELD_TYPES.join(", ")));
    }
    let text = |k: &str, max: usize| -> Result<String, String> {
        match &f[k] {
            Value::Null => Ok(String::new()),
            Value::String(s) if s.chars().count() <= max && !s.contains('\0') => Ok(s.clone()),
            _ => Err(format!("Field {name}: {k} must be text of at most {max} characters.")),
        }
    };
    let secret = matches!(ty, "text" | "password" | "textarea" | "number") && (ty == "password" || f["secret"] == true);
    let ty = if secret { "password" } else { ty }; // a secret is always a single masked line
    let options = if ty == "select" {
        let o: Vec<String> = f["options"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        if o.is_empty() || o.len() > 100 || o.iter().any(|x| x.chars().count() > 200) || o.len() != f["options"].as_array().map_or(0, |a| a.len()) {
            return Err(format!("Field {name}: a select needs \"options\", a list of 1 to 100 short texts."));
        }
        json!(o)
    } else {
        Value::Null
    };
    let default = match &f["default"] {
        Value::Null => Value::Null,
        Value::String(s) if s.chars().count() <= 5000 && !s.contains('\0') && !secret => json!(s),
        Value::Number(_) | Value::Bool(_) if !secret => f["default"].clone(),
        _ if secret => Value::Null, // a secret has no default in the form
        _ => return Err(format!("Field {name}: default must be text, a number or true/false.")),
    };
    let label = text("label", 200)?;
    Ok(json!({"name": name, "label": if label.is_empty() { name.to_string() } else { label }, "type": ty, "secret": secret,
              "required": f["required"] == true, "help": text("help", 500)?, "placeholder": text("placeholder", 200)?,
              "default": default, "options": options, "rows": f["rows"].as_u64().map(|r| r.clamp(1, 20))}))
}

fn clean_fields(list: &[Value], at_least_one: bool) -> Result<Vec<Value>, String> {
    if list.len() > MAX_FIELDS || (at_least_one && list.is_empty()) {
        return Err(format!("A form has {}{MAX_FIELDS} fields.", if at_least_one { "1 to " } else { "at most " }));
    }
    let out = list.iter().map(clean_field).collect::<Result<Vec<_>, _>>()?;
    let mut seen: Vec<&str> = vec![];
    for f in &out {
        let n = f["name"].as_str().unwrap_or("");
        if seen.contains(&n) {
            return Err(format!("The form has two fields named {n}."));
        }
        seen.push(n);
    }
    Ok(out)
}

/// The form a plugin shows before it runs: its "inputs", or (older plugins) one text box for each entry of "args".
fn inputs_of(m: &Value) -> Vec<Value> {
    if let Some(a) = m["inputs"].as_array() {
        return clean_fields(a, false).unwrap_or_default();
    }
    m["args"].as_object().map(|o| o.iter().filter(|(k, _)| valid_ident(k)).filter_map(|(k, v)| {
        clean_field(&json!({"name": k, "label": k, "help": v.as_str().unwrap_or("")})).ok()
    }).collect()).unwrap_or_default()
}

/// The manifest's checks, shared by listing, running and saving. Returns its data requests.
fn check(m: &Value) -> Result<Vec<Value>, String> {
    if !m.is_object() {
        return Err("plugin.json must be a JSON object.".into());
    }
    let script = m["script"].as_str().unwrap_or("main.py");
    if !valid_file(script) || !script.ends_with(".py") {
        return Err("\"script\" must be a .py file inside the plugin's folder (a plain file name).".into());
    }
    if !m["inputs"].is_null() {
        match m["inputs"].as_array() {
            Some(a) => { clean_fields(a, false)?; }
            None => return Err("\"inputs\" must be a list of form fields.".into()),
        }
    }
    let spec = match &m["data"] {
        Value::Null => vec![],
        Value::Array(a) => a.clone(),
        _ => return Err("\"data\" must be a list of requests: [{\"name\": ..., \"source\": ...}].".into()),
    };
    if spec.len() > MAX_DATA {
        return Err(format!("At most {MAX_DATA} data requests."));
    }
    let mut seen: Vec<&str> = vec![];
    for e in &spec {
        let name = e["name"].as_str().unwrap_or("");
        if !valid_ident(name) || RESERVED.contains(&name) || seen.contains(&name) {
            return Err(format!("Data request name {name:?} must be unique, made of letters, digits and _, and not one of {}.", RESERVED.join(", ")));
        }
        if !e["source"].is_string() {
            return Err(format!("Data request {name:?} needs a \"source\" (for example \"netbox\")."));
        }
        if e["source"] == "vault" {
            let list = |k: &str| e[k].is_null() || e[k].as_array().is_some_and(|a| a.iter().all(|x| x.is_string()));
            if !e["path"].as_str().is_some_and(|p| !p.is_empty()) || !list("plain") || !list("secret") {
                return Err(format!("Data request {name:?}: a vault request needs a \"path\" and lists of field patterns in \"plain\" and \"secret\"."));
            }
        }
        seen.push(name);
    }
    Ok(spec)
}

fn manifest(dir: &Path, name: &str) -> Result<(Value, PathBuf), String> {
    if !valid_name(name) {
        return Err(format!("{name:?} is not a plugin name (letters, digits, _ and - only)."));
    }
    let folder = dir.join(name);
    let text = std::fs::read_to_string(folder.join("plugin.json")).map_err(|_| format!("No plugin named {name:?}."))?;
    let m: Value = serde_json::from_str(&text).map_err(|e| format!("Plugin {name}: plugin.json is not valid JSON: {e}"))?;
    check(&m).map_err(|e| format!("Plugin {name}: {e}"))?;
    let script = m["script"].as_str().unwrap_or("main.py").to_string();
    Ok((m, folder.join(script)))
}

/// What a data request reads, in a few words, for the plugin list.
fn reads(e: &Value) -> String {
    let what = e["path"].as_str().map(String::from).or_else(|| e["lookup"].as_str().map(|l| format!("{l} lookup"))).unwrap_or_default();
    format!("{} {}", e["source"].as_str().unwrap_or("?"), what).trim().to_string()
}

/// Every plugin with its title, description, arguments and what it reads. A broken plugin is listed with its problem.
pub fn list(dir: &Path) -> Value {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten().filter(|e| e.path().is_dir()) {
            let name = e.file_name().to_string_lossy().to_string();
            if !valid_name(&name) {
                continue;
            }
            out.push(match manifest(dir, &name) {
                Ok((m, _)) => json!({"name": name, "title": m["title"].as_str().unwrap_or(&name), "description": m["description"].as_str().unwrap_or(""),
                                     "args": if m["args"].is_object() { m["args"].clone() } else { json!({}) }, "inputs": inputs_of(&m),
                                     "reads": m["data"].as_array().map(|a| a.iter().map(reads).collect::<Vec<_>>()).unwrap_or_default()}),
                Err(e) => json!({"name": name, "title": name, "description": "", "args": {}, "inputs": [], "reads": [], "error": e}),
            });
        }
    }
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(out)
}

pub fn data_spec(dir: &Path, name: &str) -> Result<Vec<Value>, String> {
    check(&manifest(dir, name)?.0)
}

/// The plugin's own settings, from config.json in its folder ({} if there is none).
pub fn config(dir: &Path, name: &str) -> Value {
    std::fs::read_to_string(dir.join(name).join("config.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({}))
}

// ---------- data requests ----------

pub fn lookup<'a>(scope: &'a Value, path: &str) -> Option<&'a Value> {
    path.trim().split('.').try_fold(scope, |v, p| match p.parse::<usize>() { Ok(i) => v.get(i), Err(_) => v.get(p) })
}

/// Fill in {a.b.c} in every text of `v` from `scope` (arguments, session, config, earlier results). A placeholder that has no
/// value, or an empty one, is an error: an empty filter would silently match everything.
fn render(v: &Value, scope: &Value) -> Result<Value, String> {
    Ok(match v {
        Value::String(s) => {
            let (mut out, mut rest) = (String::new(), s.as_str());
            while let Some(i) = rest.find('{') {
                out.push_str(&rest[..i]);
                let after = &rest[i + 1..];
                let j = after.find('}').ok_or_else(|| format!("{s:?} has a {{ with no closing }}."))?;
                let path = &after[..j];
                let text = match lookup(scope, path) {
                    Some(Value::String(x)) if !x.is_empty() => x.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::Bool(b)) => b.to_string(),
                    Some(Value::String(_)) => return Err(format!("{{{path}}} is empty. Fill it in.")),
                    _ => return Err(format!("{{{path}}} has no value (it is not an argument, a session field, a setting or an earlier result).")),
                };
                out.push_str(&text);
                rest = &after[j + 1..];
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| render(x, scope)).collect::<Result<_, _>>()?),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| Ok((k.clone(), render(x, scope)?))).collect::<Result<Map<_, _>, String>>()?),
        other => other.clone(),
    })
}

/// Run the manifest's data requests in order. `fetch` gets one request with every {placeholder} filled in and returns its data.
/// Each result is available to the later requests under its name. A "by" list may name things that do not exist for this
/// session (a serial console has no host): those entries are dropped instead of failing the request.
pub fn gather(spec: &[Value], scope: &Value, fetch: &mut dyn FnMut(&Value) -> Result<Value, String>) -> Result<Value, String> {
    let (mut ctx, mut data) = (scope.clone(), Map::new());
    for e in spec {
        let name = e["name"].as_str().unwrap_or("");
        let by: Option<Vec<Value>> = e["by"].as_array().map(|a| a.iter().filter_map(|b| render(b, &ctx).ok()).collect());
        let mut plain = e.clone();
        plain.as_object_mut().map(|o| o.remove("by"));
        let mut req = render(&plain, &ctx).map_err(|m| format!("Data request {name:?}: {m}"))?;
        if let Some(by) = by {
            req["by"] = Value::Array(by);
        }
        let got = fetch(&req).map_err(|m| format!("Data request {name:?}: {m}"))?;
        ctx[name] = got.clone();
        data.insert(name.to_string(), got);
    }
    Ok(Value::Object(data))
}

// ---------- running ----------

/// The only environment variables a plugin inherits: what Python needs to start and find its files. A plugin is still code running as
/// the user, so it can read any file the user can (a token file in the home folder, for one); this keeps secrets out of its environment,
/// it is not a sandbox.
const KEEP_ENV: [&str; 14] = ["PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOME", "LANG"];

/// Run one plugin. `request` is what goes to its stdin. Returns {"commands": "text, one per line", "notes": "..."}.
pub fn run(dir: &Path, name: &str, request: &Value) -> Result<Value, String> {
    let (_, script) = manifest(dir, name)?;
    if !script.is_file() {
        return Err(format!("Plugin {name}: script {} is missing.", script.file_name().unwrap_or_default().to_string_lossy()));
    }
    let mut request = request.clone();
    request["config"] = config(dir, name);
    let request = &request;
    let mut last = String::new();
    for exe in ["python", "py", "python3"] {
        let mut cmd = Command::new(exe);
        cmd.args(["-X", "utf8"]).arg(&script).current_dir(script.parent().unwrap_or(dir))
            .env_clear() // a plugin gets only what the request carries: not VAULT_TOKEN, cloud keys or anything else in the environment
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for k in KEEP_ENV {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000); // no console window
        match cmd.spawn() {
            Ok(child) => match finish(name, child, request) {
                Err(e) if e == STORE_STUB => last = e, // try the next name: `py` is often there when `python` is only the stub
                r => return r,
            },
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("Could not start Python ({last}). Plugins need Python installed and on the PATH."))
}

/// Windows' Microsoft Store shortcut `python.exe` starts but only says Python is not installed, with exit code 9009.
const STORE_STUB: &str = "found only the Microsoft Store shortcut";

fn finish(name: &str, mut child: std::process::Child, request: &Value) -> Result<Value, String> {
    // stdin is written on its own thread, so a plugin that never reads it cannot hang the app
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let body = request.to_string();
    std::thread::spawn(move || { let _ = stdin.write_all(body.as_bytes()); });
    let (mut so, mut se) = (child.stdout.take().ok_or("no stdout")?, child.stderr.take().ok_or("no stderr")?);
    // keep only MAX_OUT, but read on to the end: a plugin blocked on a full pipe would otherwise look like a timeout
    let out = std::thread::spawn(move || { let mut s = String::new(); let _ = (&mut so).take(MAX_OUT).read_to_string(&mut s); let _ = std::io::copy(&mut so, &mut std::io::sink()); s });
    let err = std::thread::spawn(move || { let mut s = String::new(); let _ = (&mut se).take(MAX_OUT).read_to_string(&mut s); let _ = std::io::copy(&mut se, &mut std::io::sink()); s });
    let start = Instant::now();
    let mut exited = None;
    let status = loop {
        if exited.is_none() {
            exited = child.try_wait().map_err(|e| e.to_string())?;
        }
        match exited {
            // done once it exited and its output closed: a process it started can keep the output open, and must not hang the app
            Some(s) if out.is_finished() && err.is_finished() => break s,
            _ if start.elapsed() > TIMEOUT => {
                if exited.is_some() {
                    return Err(format!("Plugin {name} exited, but a program it started kept its output open for {} seconds, so its answer was not used.", TIMEOUT.as_secs()));
                }
                let _ = child.kill();
                let _ = child.wait(); // reap it: otherwise it stays a zombie process on macOS and Linux
                return Err(format!("Plugin {name} took longer than {} seconds and was stopped.", TIMEOUT.as_secs()));
            }
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let (out, err) = (out.join().unwrap_or_default(), err.join().unwrap_or_default());
    if status.code() == Some(9009) && out.trim().is_empty() {
        return Err(STORE_STUB.into());
    }
    if !status.success() {
        let tail: Vec<&str> = err.lines().rev().take(6).collect();
        return Err(format!("Plugin {name} failed:\n{}", tidy(&tail.into_iter().rev().collect::<Vec<_>>().join("\n"))));
    }
    answer(name, &out)
}

/// A plugin's own words for an error, which reach the AI and the window: no control, bidi or zero-width characters (line breaks stay), at most 2,000 characters.
fn tidy(s: &str) -> String {
    s.lines().map(|l| l.chars().map(|c| if crate::connlog::hidden(c) { ' ' } else { c }).collect::<String>()).collect::<Vec<_>>().join("\n").chars().take(2000).collect()
}

/// The plugin's stdout as {"commands": text, "notes": text}.
fn answer(name: &str, out: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(out.trim()).map_err(|_| format!("Plugin {name} did not answer with JSON."))?;
    if let Some(e) = v["error"].as_str() {
        return Err(tidy(e));
    }
    if v["ask"].is_object() {
        // the plugin needs the user to fill in a form: it is run again with the answers
        let a = &v["ask"];
        let fields = a["fields"].as_array().ok_or_else(|| format!("Plugin {name} asked for information without a list of \"fields\"."))
            .and_then(|f| clean_fields(f, true)).map_err(|e| format!("Plugin {name} asked for information with a bad form: {e}"))?;
        let words = |k: &str, max: usize| a[k].as_str().filter(|s| s.chars().count() <= max && !s.contains('\0')).unwrap_or("").to_string();
        return Ok(json!({"ask": {"title": words("title", 200), "intro": words("intro", 2000), "fields": fields}}));
    }
    let lines: Vec<String> = match &v["commands"] {
        Value::String(s) => s.lines().map(String::from).collect(),
        Value::Array(a) if a.iter().all(|x| x.is_string()) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => return Err(format!("Plugin {name} must answer with \"commands\" as a list of text lines.")),
    };
    if lines.iter().any(|l| l.contains('\0')) {
        return Err(format!("Plugin {name} returned a NUL character."));
    }
    if lines.iter().all(|l| l.trim().is_empty()) {
        return Err(format!("Plugin {name} returned no commands."));
    }
    Ok(json!({"commands": lines.join("\n"), "notes": v["notes"].as_str().unwrap_or("")}))
}

// ---------- creating, reading and removing plugins (the app asks the user to approve before calling write/remove) ----------

/// The text files of a plugin, by file name.
pub fn read(dir: &Path, name: &str) -> Result<Value, String> {
    if !valid_name(name) || !dir.join(name).is_dir() {
        return Err(format!("No plugin named {name:?}."));
    }
    let mut files = Map::new();
    for e in std::fs::read_dir(dir.join(name)).map_err(|e| e.to_string())?.flatten() {
        let f = e.file_name().to_string_lossy().to_string();
        if valid_file(&f) && e.metadata().map(|m| m.is_file() && m.len() <= MAX_FILE as u64).unwrap_or(false) {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                files.insert(f, Value::String(t));
            }
        }
    }
    Ok(json!({"files": files}))
}

/// Create or replace a plugin from {file name: text}. plugin.json must be among the files and valid; the script it names must be
/// among the files or already in the folder. Replaced files are kept next to the new ones as .bak.
pub fn write(dir: &Path, name: &str, files: &Map<String, Value>) -> Result<String, String> {
    if !valid_name(name) {
        return Err(format!("{name:?} is not a plugin name (letters, digits, _ and - only)."));
    }
    // on Windows `CON` or `nul.json` opens a device, not a file (checked here, not in valid_name, so an existing plugin elsewhere is still listed)
    if crate::tftp::device(name) || files.keys().any(|f| crate::tftp::device(f)) {
        return Err("A plugin or file name may not be a Windows device name (CON, NUL, COM1...).".into());
    }
    if files.is_empty() || files.len() > MAX_FILES {
        return Err(format!("A plugin has 1 to {MAX_FILES} files."));
    }
    for (f, t) in files {
        let t = t.as_str().ok_or_else(|| format!("{f} must be text."))?;
        if !valid_file(f) || t.len() > MAX_FILE || t.contains('\0') {
            return Err(format!("{f:?} is not allowed: use a plain file name ending in .py, .json, .md, .txt or .csv, under {MAX_FILE} characters."));
        }
    }
    let mut lower: Vec<String> = files.keys().map(|f| f.to_ascii_lowercase()).collect();
    lower.sort();
    lower.dedup();
    if lower.len() != files.len() {
        // on Windows and macOS they are one file, and which text it ends up with is not the one the user may have read
        return Err("Two file names differ only in upper and lower case. Use one name per file.".into());
    }
    let m: Value = serde_json::from_str(files.get("plugin.json").and_then(|t| t.as_str()).ok_or("plugin.json is required.")?)
        .map_err(|e| format!("plugin.json is not valid JSON: {e}"))?;
    check(&m)?;
    let script = m["script"].as_str().unwrap_or("main.py");
    let folder = dir.join(name);
    if !files.contains_key(script) && !folder.join(script).is_file() {
        return Err(format!("The manifest names the script {script:?}, but it is not among the files."));
    }
    let existed = folder.join("plugin.json").exists();
    forget_synced(dir, name)?;
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    for (f, t) in files {
        let path = folder.join(f);
        if path.exists() {
            let _ = std::fs::copy(&path, folder.join(format!("{f}.bak")));
        }
        std::fs::write(&path, t.as_str().unwrap_or("")).map_err(|e| e.to_string())?;
    }
    Ok(format!("{} the plugin {name}.", if existed { "Replaced" } else { "Added" }))
}

pub fn remove(dir: &Path, name: &str) -> Result<String, String> {
    if !valid_name(name) || !dir.join(name).join("plugin.json").is_file() {
        return Err(format!("No plugin named {name:?}."));
    }
    forget_synced(dir, name)?;
    std::fs::remove_dir_all(dir.join(name)).map_err(|e| e.to_string())?;
    Ok(format!("Deleted the plugin {name}."))
}

// ---------- syncing the shared plugins from a git repo ----------

/// Plugins that came from the repo, so a sync updates only those and never a plugin the user wrote.
const SYNCED: &str = ".synced.json";

/// A plugin saved or deleted through the app is the user's from then on, so a sync never replaces it (or one made later with its name).
fn forget_synced(dir: &Path, name: &str) -> Result<(), String> {
    let marker = dir.join(SYNCED);
    let Some(mut ours) = std::fs::read_to_string(&marker).ok().and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok()) else { return Ok(()) };
    if !ours.iter().any(|n| n == name) {
        return Ok(());
    }
    ours.retain(|n| n != name);
    std::fs::write(&marker, serde_json::to_string(&ours).unwrap_or_default()).map_err(|e| e.to_string())
}

/// Copy every valid plugin folder of `src` (a checkout of the shared repo) into `dir`. A folder is replaced only if an earlier sync put it
/// there; a plugin with the same name that the user made is skipped. A plugin's config.json is never overwritten (it holds the user's settings).
/// Returns {"added": [...], "updated": [...], "unchanged": [...], "skipped": [...]} (names).
pub fn sync_from(src: &Path, dir: &Path) -> Result<Value, String> {
    let marker = dir.join(SYNCED);
    let mut ours: Vec<String> = std::fs::read_to_string(&marker).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let (mut added, mut updated, mut unchanged, mut skipped) = (vec![], vec![], vec![], vec![]);
    let mut names: Vec<String> = std::fs::read_dir(src).map_err(|e| e.to_string())?.flatten()
        .filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| valid_name(n) && !crate::tftp::device(n)).collect();
    names.sort();
    for name in names {
        let from = src.join(&name);
        let ok = std::fs::read_to_string(from.join("plugin.json")).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).is_some_and(|m| check(&m).is_ok());
        if !ok {
            skipped.push(format!("{name} (invalid in the repo)"));
            continue;
        }
        let to = dir.join(&name);
        if to.exists() && !ours.contains(&name) {
            skipped.push(format!("{name} (you already have a plugin with this name)"));
            continue;
        }
        let existed = to.exists();
        if !ours.contains(&name) { // recorded before copying: a sync that fails halfway must not leave it looking like the user's own
            ours.push(name.clone());
            std::fs::write(&marker, serde_json::to_string(&ours).unwrap_or_default()).map_err(|e| e.to_string())?;
        }
        std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
        let mut changed = false;
        for e in std::fs::read_dir(&from).map_err(|e| e.to_string())?.flatten() {
            let f = e.file_name().to_string_lossy().to_string();
            let meta = e.metadata().map_err(|e| e.to_string())?;
            if !valid_file(&f) || crate::tftp::device(&f) || !meta.is_file() || meta.len() > MAX_FILE as u64 || (f == "config.json" && to.join(&f).exists()) {
                continue;
            }
            let text = std::fs::read(e.path()).map_err(|e| e.to_string())?;
            if std::fs::read(to.join(&f)).ok().as_deref() != Some(&text) {
                std::fs::write(to.join(&f), &text).map_err(|e| e.to_string())?;
                changed = true;
            }
        }
        match (existed, changed) { (false, _) => added.push(name), (true, true) => updated.push(name), _ => unchanged.push(name) }
    }
    ours.sort();
    std::fs::write(&marker, serde_json::to_string(&ours).unwrap_or_default()).map_err(|e| e.to_string())?;
    Ok(json!({"added": added, "updated": updated, "unchanged": unchanged, "skipped": skipped}))
}

/// Clone (first time) or fast-forward the shared repo into `cache`, then sync_from it. Needs git on the PATH; git asks for no password in the
/// terminal (a private repo works when git's credential manager is signed in).
pub fn sync_repo(url: &str, cache: &Path, dir: &Path) -> Result<Value, String> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(()); // two syncs share the cache and the marker file
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let git = |args: &[&str], cwd: &Path| -> Result<(), String> {
        let mut cmd = Command::new("git");
        cmd.args(args).current_dir(cwd).env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_HTTP_LOW_SPEED_LIMIT", "1000").env("GIT_HTTP_LOW_SPEED_TIME", "30") // a stalled download gives up instead of hanging the sync
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
        let out = cmd.output().map_err(|e| format!("Could not run git ({e}). Install Git and make sure it is on the PATH."))?;
        if out.status.success() { Ok(()) } else { Err(format!("git {} failed: {}", args[0], String::from_utf8_lossy(&out.stderr).trim())) }
    };
    if cache.join(".git").is_dir() {
        git(&["fetch", "--depth", "1", url, "main"], cache)?; // the URL, not the cache's origin: a changed URL takes effect
        git(&["reset", "--hard", "FETCH_HEAD"], cache)?; // the cache is ours alone, so discarding is safe
    } else {
        let _ = std::fs::remove_dir_all(cache);
        let parent = cache.parent().ok_or("bad cache path")?;
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        git(&["clone", "--depth", "1", "--branch", "main", url, &cache.to_string_lossy()], parent)?;
    }
    sync_from(cache, dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example plugins live in the repo's plugins/ folder, not in the program: tests copy them into a fresh folder (once, like a first run).
    fn seed(dir: &Path) {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for e in std::fs::read_dir(from).unwrap().flatten() {
                let (src, dst) = (e.path(), to.join(e.file_name()));
                if src.is_dir() { copy(&src, &dst) } else if dir_is_plugin_file(&src) { std::fs::copy(&src, &dst).unwrap(); }
            }
        }
        fn dir_is_plugin_file(p: &Path) -> bool { p.file_name().is_some_and(|n| n != "README.md") }
        if !dir.exists() { copy(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../plugins"), dir); }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sshclaude-plugins-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Run a plugin, or skip the check when this machine has no Python.
    fn with_python(r: Result<Value, String>, check: impl FnOnce(Result<Value, String>)) {
        match r {
            Err(e) if e.contains("Could not start Python") => eprintln!("skipped: {e}"),
            r => check(r),
        }
    }

    #[test]
    fn sync_updates_only_plugins_it_brought_and_keeps_config_and_custom_plugins() {
        let (src, dir) = (tmp("sync-src"), tmp("sync-dst"));
        let mk = |root: &Path, name: &str, title: &str| {
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("plugin.json"), format!(r#"{{"title":"{title}"}}"#)).unwrap();
            std::fs::write(root.join(name).join("main.py"), title).unwrap();
        };
        mk(&src, "shared", "v1");
        if !cfg!(windows) { // Windows devices: only a real file elsewhere, and not to be copied into a folder Windows may share
            mk(&src, "aux", "a Windows device name");
            std::fs::write(src.join("shared/nul.json"), "{}").unwrap();
        }
        mk(&src, "clash", "repo");
        mk(&dir, "clash", "mine");
        mk(&dir, "custom", "mine");
        std::fs::write(src.join("shared/config.json"), "{\"a\":1}").unwrap();
        let r = sync_from(&src, &dir).unwrap();
        assert_eq!((r["added"].clone(), r["skipped"].as_array().unwrap().len()), (json!(["shared"]), 1));
        std::fs::write(dir.join("shared/config.json"), "{\"a\":2}").unwrap(); // the user's setting
        mk(&src, "shared", "v2");
        let r = sync_from(&src, &dir).unwrap();
        assert_eq!(r["updated"], json!(["shared"]));
        assert_eq!(std::fs::read_to_string(dir.join("shared/main.py")).unwrap(), "v2");
        assert_eq!(std::fs::read_to_string(dir.join("shared/config.json")).unwrap(), "{\"a\":2}", "config.json kept");
        assert_eq!(std::fs::read_to_string(dir.join("clash/main.py")).unwrap(), "mine", "same-name user plugin untouched");
        assert_eq!(std::fs::read_to_string(dir.join("custom/main.py")).unwrap(), "mine");
        assert!(cfg!(windows) || (!dir.join("aux").exists() && !dir.join("shared/nul.json").exists()), "device names are not copied");
        assert_eq!(sync_from(&src, &dir).unwrap()["unchanged"], json!(["shared"]));
        // a synced plugin changed through the app (the user, or Claude with approval) is the user's now: the next sync leaves it alone
        let files: Map<String, Value> = serde_json::from_value(json!({"plugin.json": "{}", "main.py": "edited"})).unwrap();
        write(&dir, "shared", &files).unwrap();
        mk(&src, "shared", "v3");
        assert_eq!(sync_from(&src, &dir).unwrap()["skipped"].as_array().unwrap().len(), 2);
        assert_eq!(std::fs::read_to_string(dir.join("shared/main.py")).unwrap(), "edited");
        let _ = (std::fs::remove_dir_all(&src), std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn output_past_the_limit_is_read_on_so_the_plugin_is_not_stuck_on_a_full_pipe() {
        let d = tmp("chatty");
        std::fs::create_dir_all(d.join("chatty")).unwrap();
        std::fs::write(d.join("chatty/plugin.json"), "{}").unwrap();
        std::fs::write(d.join("chatty/main.py"), "import sys, json\nsys.stdin.read()\nsys.stderr.write('x' * 3000000)\nprint(json.dumps({'commands': ['show clock']}))\n").unwrap();
        let start = Instant::now();
        with_python(run(&d, "chatty", &json!({"args": {}, "session": {"name": "a", "host": "b"}})), |r| {
            assert_eq!(r.unwrap()["commands"], "show clock");
            assert!(start.elapsed() < TIMEOUT);
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn the_store_shortcut_exit_code_means_try_the_next_python() {
        let child = Command::new("cmd").args(["/c", "exit 9009"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        assert_eq!(finish("p", child, &json!({})).unwrap_err(), STORE_STUB);
    }

    #[test]
    fn form_fields_are_cleaned_and_secrets_are_always_masked_lines_without_defaults() {
        let f = |v: Value| clean_field(&v);
        let t = f(json!({"name": "acl_extra", "label": "More", "type": "textarea", "rows": 99, "default": "10.1.1.1"})).unwrap();
        assert_eq!((t["type"].as_str(), t["rows"].as_u64(), t["default"].as_str(), t["secret"] == false), (Some("textarea"), Some(20), Some("10.1.1.1"), true));
        let s = f(json!({"name": "community", "type": "textarea", "secret": true, "default": "oops"})).unwrap();
        assert_eq!((s["type"].as_str(), s["secret"] == true, s["default"].is_null()), (Some("password"), true, true), "{s}");
        assert_eq!(f(json!({"name": "pw", "type": "password"})).unwrap()["secret"], true);
        assert_eq!(f(json!({"name": "pick", "type": "select", "options": ["a", "b"]})).unwrap()["options"], json!(["a", "b"]));
        assert_eq!(f(json!({"name": "x"})).unwrap()["label"], "x", "the label defaults to the name");
        for bad in [json!({"name": "1x"}), json!({"name": "a b"}), json!({}), json!({"name": "x", "type": "html"}), json!({"name": "x", "type": "select"}),
                    json!({"name": "x", "type": "select", "options": []}), json!({"name": "x", "type": "select", "options": [1]}), json!({"name": "x", "label": 5}),
                    json!({"name": "x", "help": "a".repeat(501)}), json!({"name": "x", "default": [1]})] {
            assert!(f(bad.clone()).is_err(), "{bad}");
        }
        assert!(clean_fields(&[json!({"name": "a"}), json!({"name": "a"})], false).unwrap_err().contains("two fields"));
        assert!(clean_fields(&[], true).is_err() && clean_fields(&[], false).unwrap().is_empty());
        assert!(clean_fields(&(0..31).map(|i| json!({"name": format!("f{i}")})).collect::<Vec<_>>(), false).is_err());
    }

    #[test]
    fn a_plugin_may_ask_for_information_and_its_form_is_checked() {
        let r = answer("p", r#"{"ask": {"title": "More", "intro": "Tell me", "fields": [{"name": "k", "label": "K", "type": "password"}]}}"#).unwrap();
        assert_eq!((r["ask"]["title"].as_str(), r["ask"]["fields"][0]["secret"] == true, r.get("commands").is_none()), (Some("More"), true, true));
        for bad in [r#"{"ask": {"title": "x"}}"#, r#"{"ask": {"fields": []}}"#, r#"{"ask": {"fields": [{"name": "1"}]}}"#] {
            assert!(answer("p", bad).unwrap_err().contains("bad form") || answer("p", bad).unwrap_err().contains("without a list"), "{bad}");
        }
        // inputs: the manifest's own, or one text box per args entry
        assert_eq!(inputs_of(&json!({"args": {"interface": "An interface"}}))[0]["help"], "An interface");
        assert_eq!(inputs_of(&json!({"inputs": [{"name": "a", "type": "number"}], "args": {"b": "x"}})).len(), 1);
        assert!(check(&json!({"inputs": {"a": 1}})).unwrap_err().contains("list of form fields"));
        assert!(check(&json!({"inputs": [{"name": "a", "type": "nope"}]})).is_err());
        assert!(check(&json!({"data": [{"name": "answers", "source": "netbox"}]})).unwrap_err().contains("not one of"), "answers is reserved");
    }

    #[test]
    fn answers_are_checked() {
        assert_eq!(answer("p", r#"{"commands":["a","b"],"notes":"n"}"#).unwrap(), json!({"commands": "a\nb", "notes": "n"}));
        assert_eq!(answer("p", r#"{"commands":"a\nb"}"#).unwrap()["commands"], "a\nb");
        assert_eq!(answer("p", r#"{"error":"no data"}"#).unwrap_err(), "no data");
        // a plugin's error text reaches the AI: hidden characters become spaces, line breaks stay, and it is cut short
        assert_eq!(answer("p", &json!({"error": "a\u{1b}[2Jb\u{202e}c\nd"}).to_string()).unwrap_err(), "a [2Jb c\nd");
        assert_eq!(answer("p", &json!({"error": "x".repeat(5000)}).to_string()).unwrap_err().len(), 2000);
        assert!(answer("p", "not json").is_err());
        assert!(answer("p", r#"{"commands":[1]}"#).is_err());
        assert!(answer("p", r#"{"commands":[" "]}"#).is_err());
        assert!(answer("p", r#"{"commands":["a\u0000"]}"#).is_err());
    }

    #[test]
    fn names_cannot_leave_the_plugins_folder() {
        for bad in ["", "..", "a/b", "a\\b", "../x", "a.b"] {
            assert!(!valid_name(bad), "{bad}");
            assert!(manifest(Path::new("."), bad).is_err());
        }
        for bad in ["../evil.py", "sub/x.py", ".hidden.py", "x.exe", "x"] {
            assert!(check(&json!({"script": bad})).is_err(), "{bad}");
        }
        assert!(check(&json!({})).is_ok(), "main.py is the default");
    }

    #[test]
    fn the_examples_are_seeded_once_and_listed() {
        let d = tmp("seed");
        seed(&d);
        let l = list(&d);
        assert_eq!(l[0]["name"], "dns", "the DNS plugin is the first one");
        assert_eq!((l[1]["name"].as_str(), l[1]["reads"].as_array().unwrap().len()), (Some("example"), 0));
        assert_eq!((l[2]["name"].as_str(), l[2]["error"].is_null()), (Some("site_baseline"), true));
        assert!(l[3]["error"].is_null() && l[3]["name"] == "snmp" && l[3]["reads"].as_array().unwrap().len() == 5, "{}", l[3]);
        assert_eq!(l[2]["reads"], json!(["netbox device lookup", "netbox /api/dcim/sites/{device.site.id}/"]));
        std::fs::remove_file(d.join("example/main.py")).unwrap();
        seed(&d); // the folder exists, so the user's changes are never overwritten
        assert!(!d.join("example/main.py").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn data_request_names_are_checked() {
        let bad = |d: Value| check(&json!({"data": d})).unwrap_err();
        assert!(bad(json!({"a": 1})).contains("list"));
        assert!(bad(json!([{"name": "args", "source": "netbox"}])).contains("not one of"));
        assert!(bad(json!([{"name": "a", "source": "x"}, {"name": "a", "source": "x"}])).contains("unique"));
        assert!(bad(json!([{"name": "a b", "source": "x"}])).contains("unique"));
        assert!(bad(json!([{"name": "a"}])).contains("source"));
        assert_eq!(check(&json!({"data": [{"name": "a", "source": "x"}]})).unwrap().len(), 1);
    }

    #[test]
    fn placeholders_come_from_arguments_session_settings_and_earlier_results() {
        let scope = json!({"args": {"tag": "scan", "n": 3, "blank": ""}, "session": {"name": "sw1"}, "device": {"site": {"id": 7}}});
        let r = render(&json!({"p": "/api/{device.site.id}/", "q": {"tag": ["{args.tag}", "x"], "n": "{args.n}"}, "keep": 5}), &scope).unwrap();
        assert_eq!(r, json!({"p": "/api/7/", "q": {"tag": ["scan", "x"], "n": "3"}, "keep": 5}));
        assert!(render(&json!("{args.blank}"), &scope).unwrap_err().contains("empty"), "an empty filter would match everything");
        assert!(render(&json!("{args.nope}"), &scope).unwrap_err().contains("no value"));
        assert!(render(&json!("{device.site}"), &scope).is_err(), "an object is not text");
        assert!(render(&json!("a {b"), &scope).is_err());
    }

    #[test]
    fn data_requests_run_in_order_and_use_earlier_results() {
        let spec = vec![
            json!({"name": "device", "source": "netbox", "lookup": "device", "by": ["{session.host}", "{session.name}"]}),
            json!({"name": "site", "source": "netbox", "path": "/api/dcim/sites/{device.site.id}/"}),
        ];
        let scope = json!({"args": {}, "session": {"name": "sw1", "host": ""}, "config": {}});
        let mut asked = vec![];
        let data = gather(&spec, &scope, &mut |req| {
            asked.push(req.clone());
            Ok(if req["lookup"] == "device" { json!({"site": {"id": 7}}) } else { json!({"name": "CHN"}) })
        }).unwrap();
        assert_eq!(data, json!({"device": {"site": {"id": 7}}, "site": {"name": "CHN"}}));
        assert_eq!(asked[0]["by"], json!(["sw1"]), "the empty host (a console) is dropped, the name stays");
        assert_eq!(asked[1]["path"], "/api/dcim/sites/7/");
        let e = gather(&spec[1..], &scope, &mut |_| Ok(json!({}))).unwrap_err();
        assert!(e.contains("\"site\"") && e.contains("device.site.id"), "{e}");
        let e = gather(&spec[..1], &scope, &mut |_| Err("boom".into())).unwrap_err();
        assert_eq!(e, "Data request \"device\": boom");
    }

    #[test]
    fn a_plugin_does_not_inherit_the_environment_but_python_still_starts() {
        let d = tmp("env");
        std::fs::create_dir_all(d.join("envcheck")).unwrap();
        std::fs::write(d.join("envcheck/plugin.json"), "{}").unwrap();
        std::fs::write(d.join("envcheck/main.py"), "import os, json, sys\nsys.stdin.read()\n\
            print(json.dumps({\"commands\": [\",\".join(sorted(k for k in os.environ if k.startswith(\"SSHC_TEST_\"))) or \"none\", \"path=\" + str(bool(os.environ.get(\"PATH\")))]}))\n").unwrap();
        std::env::set_var("SSHC_TEST_SECRET", "hunter2"); // a name no other test reads
        with_python(run(&d, "envcheck", &json!({"args": {}, "session": {"name": "a", "host": "b"}})), |r| {
            assert_eq!(r.unwrap()["commands"], "none\npath=True", "the secret is not in the plugin's environment");
        });
        std::env::remove_var("SSHC_TEST_SECRET");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_template_example_fills_its_template_from_config_args_and_session() {
        let d = tmp("tpl");
        seed(&d);
        let req = json!({"args": {"interface": "Gi1/0/1"}, "session": {"name": "sw1", "host": "10.1.1.1"}});
        with_python(run(&d, "example", &req), |r| {
            assert_eq!(r.unwrap()["commands"], "! sw1 (10.1.1.1)\nshow interfaces Gi1/0/1 status");
            assert!(run(&d, "example", &json!({"args": {}, "session": {"name": "a", "host": "b"}})).unwrap_err().contains("interface"));
            std::fs::write(d.join("example/config.json"), r#"{"commands": ["x {name}"]}"#).unwrap(); // the user's own settings
            assert_eq!(run(&d, "example", &req).unwrap()["commands"], "x sw1");
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_dns_plugin_builds_one_command_from_the_site_field() {
        let d = tmp("dns");
        seed(&d);
        let req = |platform: &str, dns: Value| json!({"args": {}, "session": {"name": "sw1", "host": "10.1.1.1"},
            "data": {"device": {"name": "sw1", "platform": {"slug": platform}}, "site": {"name": "CHN", "custom_fields": {"dns": dns}}}});
        with_python(run(&d, "dns", &req("ios-xe", json!(["10.175.0.110", "10.175.0.111"]))), |r| {
            assert_eq!(r.unwrap()["commands"], "conf t
ip name-server 10.175.0.110 10.175.0.111
end");
            assert!(run(&d, "dns", &req("ios", json!([]))).unwrap_err().contains("no 'dns'"));
            assert!(run(&d, "dns", &req("junos", json!(["1.1.1.1"]))).unwrap_err().contains("platform"));
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    fn snmp_request(platform: &str, sections: &str) -> Value {
        let user = |name: &str, access: &str, n: u32| json!({"username": name, "access": access, "auth_proto": "sha", "priv_proto": "aes", "priv_bits": 128,
            "auth_pass": format!("{{{{secret:network/snmp#T.users.{n}.auth_pass}}}}"), "priv_pass": format!("{{{{secret:network/snmp#T.users.{n}.priv_pass}}}}")});
        let tree = json!({"acl": {"name": "MANAGEMENT", "tag": "snmp_acl_allow"}, "groups": {"ro": "network-operator", "rw": "network-admin"}, "views": {"ro": "ROV", "rw": "RWV"},
            "group_context": {"enabled": true, "prefix": "vlan-"}, "users": [user("ro1", "ro", 0), user("rw1", "rw", 1)]});
        json!({"args": {"sections": sections}, "session": {"name": "sw1", "host": "10.1.1.1"}, "data": {
            "device": {"name": "sw1", "platform": {"slug": platform}}, "site": {"name": "CHN", "custom_fields": {"SNMP_LOCATION": "CHNOLA"}},
            "acl_ips_ios": [{"address": "10.7.1.26/24"}, {"address": "10.7.1.10/24"}, {"address": "10.7.1.10/22"}, {"address": "10.7.2.5/22"}, {"address": "2001:db8::1/128"}],
            "acl_ips_nxos": [{"address": "10.7.1.26/24"}, {"address": "10.7.1.10/24"}, {"address": "10.7.1.10/22"}, {"address": "10.7.2.5/22"}, {"address": "2001:db8::1/128"}],
            "snmp": {"ios_snmp": tree.clone(), "nxos_snmp": tree}}})
    }

    #[test]
    fn the_snmp_plugin_builds_ios_and_nxos_config_with_placeholders_where_the_passwords_go() {
        let d = tmp("snmp");
        seed(&d);
        let text = |r: Result<Value, String>| r.unwrap()["commands"].as_str().unwrap().to_string();
        with_python(run(&d, "snmp", &snmp_request("ios-xe", "location,groups,users")), |r| {
            let out = text(r);
            assert_eq!(out, "conf t\nsnmp-server location CHNOLA\n\
snmp-server view ROV internet included\nsnmp-server view RWV internet included\n\
snmp-server group network-operator v3 priv read ROV access MANAGEMENT\n\
snmp-server group network-admin v3 priv read ROV write RWV access MANAGEMENT\n\
snmp-server group network-operator v3 priv context vlan- match prefix\nsnmp-server group network-admin v3 priv context vlan- match prefix\n\
snmp-server user ro1 network-operator v3 auth sha {{secret:network/snmp#T.users.0.auth_pass}} priv aes 128 {{secret:network/snmp#T.users.0.priv_pass}} access MANAGEMENT\n\
snmp-server user rw1 network-admin v3 auth sha {{secret:network/snmp#T.users.1.auth_pass}} priv aes 128 {{secret:network/snmp#T.users.1.priv_pass}} access MANAGEMENT\nend");
            assert_eq!(text(run(&d, "snmp", &snmp_request("nxos", "location,users"))), "conf t\nsnmp-server location CHNOLA\nsnmp-server globalEnforcePriv\n\
snmp-server user ro1 network-operator auth sha {{secret:network/snmp#T.users.0.auth_pass}} priv aes-128 {{secret:network/snmp#T.users.0.priv_pass}}\n\
snmp-server user ro1 use-ipv4acl MANAGEMENT\n\
snmp-server user rw1 network-admin auth sha {{secret:network/snmp#T.users.1.auth_pass}} priv aes-128 {{secret:network/snmp#T.users.1.priv_pass}}\n\
snmp-server user rw1 use-ipv4acl MANAGEMENT\nend");
            // NetBox keeps each address with its subnet mask (10.7.1.10/24 is the HOST 10.7.1.10): the ACL must never widen it to the subnet
            assert_eq!(text(run(&d, "snmp", &snmp_request("ios", "acl"))), "conf t\nip access-list standard MANAGEMENT\npermit host 10.7.1.10\npermit host 10.7.1.26\npermit host 10.7.2.5\nexit\nend", "hosts only, v4 only, deduplicated");
            assert_eq!(text(run(&d, "snmp", &snmp_request("nxos", "acl"))), "conf t\nip access-list MANAGEMENT\npermit ip 10.7.1.10/32 any\npermit ip 10.7.1.26/32 any\npermit ip 10.7.2.5/32 any\nexit\nend");
            let all = text(run(&d, "snmp", &snmp_request("ios", "")));
            assert!(all.starts_with("conf t\nip access-list standard MANAGEMENT\npermit host 10.7.1.10\n") && all.contains("snmp-server location CHNOLA") && all.contains("snmp-server user ro1"), "the ACL is part of the default: {all}");
            // refusals
            assert!(run(&d, "snmp", &snmp_request("junos", "")).unwrap_err().contains("platform"));
            assert!(run(&d, "snmp", &snmp_request("ios", "bogus")).unwrap_err().contains("bogus"));
            let mut bad = snmp_request("ios", "users");
            bad["data"]["snmp"]["ios_snmp"]["users"][0]["auth_pass"] = json!("hunter2");
            assert!(run(&d, "snmp", &bad).unwrap_err().contains("not a placeholder"), "a real password is never put into a command");
            let mut missing = snmp_request("ios", "users");
            missing["data"]["snmp"]["ios_snmp"]["users"][1].as_object_mut().unwrap().remove("priv_pass");
            assert!(run(&d, "snmp", &missing).unwrap_err().contains("priv_pass"));
            // what the plugin returns passes the manifest check, and plain fields are not secrets it may reference
            let spec = data_spec(&d, "snmp").unwrap();
            assert!(crate::secrets::check_declared(&out, &spec).is_ok());
            assert!(crate::secrets::check_declared("{{secret:network/snmp#T.users.0.username}}", &spec).is_err());
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_snmp_plugin_takes_extra_acl_entries_and_asks_for_v2c_strings_without_ever_seeing_them() {
        let d = tmp("snmpask");
        seed(&d);
        with_python(run(&d, "snmp", &snmp_request("ios", "acl")), |_| {
            let text = |r: Result<Value, String>| r.unwrap()["commands"].as_str().unwrap().to_string();
            // extra entries typed in the form: a bare address is a host, an address with / is a network, # starts a comment
            let mut req = snmp_request("ios", "acl");
            req["args"]["extra_acl"] = json!("10.9.0.0/16  # lab\n192.0.2.7\n\n10.7.1.10");
            let out = run(&d, "snmp", &req).unwrap();
            assert_eq!(out["commands"], "conf t\nip access-list standard MANAGEMENT\npermit host 10.7.1.10\npermit host 10.7.1.26\npermit host 10.7.2.5\npermit 10.9.0.0 0.0.255.255\npermit host 192.0.2.7\nexit\nend");
            assert!(out["notes"].as_str().unwrap().contains("2 more from you"), "{out}");
            let mut nx = snmp_request("nxos", "acl");
            nx["args"]["extra_acl"] = json!("10.9.0.5/16");
            assert!(text(run(&d, "snmp", &nx)).contains("permit ip 10.9.0.0/16 any"), "a network is taken as its network");
            for bad in ["300.1.1.1", "not an address", "10.1.1.1/40", "2001:db8::/32"] {
                let mut r = snmp_request("ios", "acl");
                r["args"]["extra_acl"] = json!(bad);
                assert!(run(&d, "snmp", &r).unwrap_err().contains("extra ACL entry"), "{bad}");
            }
            // the community strings: the plugin stops and asks; the answers it gets back are placeholders, never the text
            let asked = run(&d, "snmp", &snmp_request("ios", "v2c")).unwrap();
            let fields = asked["ask"]["fields"].as_array().unwrap();
            assert_eq!((fields[0]["name"].as_str(), fields[0]["secret"] == true, fields[1]["name"].as_str()), (Some("v2c_ro"), true, Some("v2c_rw")), "{asked}");
            assert!(asked.get("commands").is_none());
            let mut with = snmp_request("ios", "v2c");
            with["answers"] = json!({"v2c_ro": "{{secret:ask/ab12#v2c_ro}}", "v2c_rw": ""});
            assert_eq!(text(run(&d, "snmp", &with)), "conf t\nsnmp-server community {{secret:ask/ab12#v2c_ro}} RO MANAGEMENT\nend", "an empty answer is skipped, not asked again");
            let mut both = snmp_request("nxos", "v2c");
            both["answers"] = json!({"v2c_ro": "{{secret:ask/ab12#v2c_ro}}", "v2c_rw": "{{secret:ask/ab12#v2c_rw}}"});
            assert_eq!(text(run(&d, "snmp", &both)), "conf t\nsnmp-server community {{secret:ask/ab12#v2c_ro}} group network-operator\nsnmp-server community {{secret:ask/ab12#v2c_ro}} use-acl MANAGEMENT\n\
snmp-server community {{secret:ask/ab12#v2c_rw}} group network-admin\nsnmp-server community {{secret:ask/ab12#v2c_rw}} use-acl MANAGEMENT\nend");
            let mut plain = snmp_request("ios", "v2c");
            plain["answers"] = json!({"v2c_ro": "public"});
            assert!(run(&d, "snmp", &plain).unwrap_err().contains("not a placeholder"), "a real community string is never put into a command");
            // the placeholders for typed values pass the check only when the app has that typed value
            let typed = text(run(&d, "snmp", &both));
            let spec = data_spec(&d, "snmp").unwrap();
            assert!(crate::secrets::check_declared_with(&typed, &spec, &|id| id == "ab12").is_ok());
            assert!(crate::secrets::check_declared_with(&typed, &spec, &|_| false).is_err());
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_snmp_acl_tag_is_read_from_vault_and_used_for_the_netbox_query() {
        let d = tmp("snmptag");
        seed(&d);
        let spec = data_spec(&d, "snmp").unwrap();
        let scope = json!({"args": {}, "session": {"name": "sw1", "host": "10.1.1.1"}, "config": {}});
        let mut tags = vec![];
        let data = gather(&spec, &scope, &mut |req| Ok(match req["name"].as_str().unwrap() {
            "device" => json!({"name": "sw1", "platform": {"slug": "ios"}, "site": {"id": 7}}),
            "site" => json!({"name": "CHN"}),
            "snmp" => json!({"ios_snmp": {"acl": {"name": "M", "tag": "tag_from_vault"}}, "nxos_snmp": {"acl": {"name": "M", "tag": "nx_tag"}}}),
            other => { tags.push((other.to_string(), req["query"]["tag"].clone())); json!([]) }
        })).unwrap();
        assert_eq!(tags, vec![("acl_ips_ios".to_string(), json!("tag_from_vault")), ("acl_ips_nxos".to_string(), json!("nx_tag"))]);
        assert!(data["snmp"].is_object());
        // no tag in Vault: the plugin stops with a message that names the missing value, and asks NetBox nothing
        let mut asked = vec![];
        let e = gather(&spec, &scope, &mut |req| Ok(match req["name"].as_str().unwrap() {
            "device" => json!({"site": {"id": 7}}), "site" => json!({}), "snmp" => json!({"ios_snmp": {"acl": {"name": "M"}}}),
            other => { asked.push(other.to_string()); json!([]) }
        })).unwrap_err();
        assert!(e.contains("snmp.ios_snmp.acl.tag") && asked.is_empty(), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_site_baseline_plugin_formats_dns_syslog_and_snmp_per_platform() {
        let d = tmp("baseline");
        seed(&d);
        let site = json!({"name": "CHN", "custom_fields": {"dns": ["10.175.0.110", "10.175.0.111"],
            "syslog": [{"ip": "10.175.0.113", "port": 10514, "protocol": "udp"}], "SNMP_LOCATION": "CHNOLA"}});
        let req = |platform: &str, sections: &str| json!({"args": {"sections": sections}, "session": {"name": "sw1", "host": "10.1.1.1"},
            "data": {"device": {"platform": {"slug": platform}}, "site": site}});
        with_python(run(&d, "site_baseline", &req("iosxe", "")), |r| {
            assert_eq!(r.unwrap()["commands"], "conf t\nip name-server 10.175.0.110 10.175.0.111\nlogging host 10.175.0.113 transport udp port 10514\nsnmp-server location CHNOLA\nend");
            let nx = run(&d, "site_baseline", &req("nxos", "syslog,snmp")).unwrap();
            assert_eq!(nx["commands"], "conf t\nlogging server 10.175.0.113 port 10514\nsnmp-server location CHNOLA\nend");
            assert!(run(&d, "site_baseline", &req("junos", "")).unwrap_err().contains("platform"));
            assert!(run(&d, "site_baseline", &req("ios", "bogus")).unwrap_err().contains("bogus"));
        });
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plugins_can_be_written_read_replaced_and_removed() {
        let d = tmp("write");
        let files = |script: &str| -> Map<String, Value> {
            serde_json::from_value(json!({"plugin.json": r#"{"title": "T"}"#, "main.py": script})).unwrap()
        };
        assert_eq!(write(&d, "mine", &files("print(1)")).unwrap(), "Added the plugin mine.");
        assert_eq!(read(&d, "mine").unwrap()["files"]["main.py"], "print(1)");
        assert_eq!(write(&d, "mine", &files("print(2)")).unwrap(), "Replaced the plugin mine.");
        assert_eq!(std::fs::read_to_string(d.join("mine/main.py.bak")).unwrap(), "print(1)", "the old file is kept");
        assert_eq!(list(&d)[0]["title"], "T");
        // refusals: nothing is written
        let one = |k: &str, v: Value| -> Map<String, Value> { serde_json::from_value(json!({"plugin.json": "{}", k: v})).unwrap() };
        for (name, f) in [
            ("../x", files("x")), ("bad name", files("x")),
            ("p1", one("../main.py", json!("x"))), ("p2", one("run.exe", json!("x"))), ("p3", one("main.py", json!(5))),
            ("p4", serde_json::from_value(json!({"main.py": "x"})).unwrap()),                                   // no manifest
            ("p5", serde_json::from_value(json!({"plugin.json": "{not json"})).unwrap()),
            ("p6", serde_json::from_value(json!({"plugin.json": r#"{"script": "other.py"}"#})).unwrap()),       // script missing
            ("p7", serde_json::from_value(json!({"plugin.json": r#"{"data": [{"name": "args", "source": "netbox"}]}"#, "main.py": "x"})).unwrap()),
            ("p8", Map::new()),
            ("p9", serde_json::from_value(json!({"plugin.json": "{}", "main.py": "x", "MAIN.py": "y"})).unwrap()), // one file on Windows and macOS
            ("con", files("x")), ("p10", serde_json::from_value(json!({"plugin.json": "{}", "main.py": "x", "nul.json": "{}"})).unwrap()), // Windows devices
        ] {
            assert!(write(&d, name, &f).is_err(), "{name} should be refused");
            assert!(!d.join(name).exists() || name == "mine", "{name} must leave nothing behind");
        }
        assert!(remove(&d, "../mine").is_err());
        assert!(remove(&d, "nothing").is_err());
        assert_eq!(remove(&d, "mine").unwrap(), "Deleted the plugin mine.");
        assert!(!d.join("mine").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
