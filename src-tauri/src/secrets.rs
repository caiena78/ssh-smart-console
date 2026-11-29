// Secrets for plugins, kept away from the plugins (and from the AI).
//
// A plugin never receives a secret. Its "vault" data request returns the structure of a secret with every secret value
// replaced by a placeholder, {{secret:network/snmp#ios_snmp.users.0.auth_pass}}; the plugin copies the placeholder into the
// commands it builds. The app swaps the real value in only when the user pastes (resolve), from HashiCorp Vault if the user is
// signed in, else from a copy in the local vault. So the review box, the plugin and the AI only ever see placeholders.
//
// Sign-in uses the `vault` CLI (OIDC, in a private browser window). The token lives in memory only, for at most MAX_HOURS.
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_HOURS: u64 = 8;
const LOGIN_WAIT: Duration = Duration::from_secs(300);
const OPEN: &str = "{{secret:";

#[derive(Clone)]
pub struct HcSession {
    pub addr: String,
    pub ns: String,
    token: Zeroizing<String>,
    pub who: String,
    pub expires: Instant,
}

impl HcSession {
    pub fn valid(&self) -> bool {
        Instant::now() < self.expires
    }
    pub fn minutes_left(&self) -> u64 {
        self.expires.saturating_duration_since(Instant::now()).as_secs() / 60
    }
}

/// A Vault secret path: plain segments joined by /.
pub fn valid_path(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && p.split('/').all(|s| !s.is_empty() && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)))
}

/// A mount name or role.
fn valid_word(s: &str) -> bool {
    s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "_./-".contains(c))
}

pub fn valid_addr(a: &str) -> bool {
    (a.starts_with("https://") || a.starts_with("http://")) && !a.contains(char::is_whitespace) && a.len() < 200 && !a.chars().any(|c| c.is_control())
}

// ---------- talking to HashiCorp Vault ----------

fn call(s: &HcSession, method: &str, path: &str) -> Result<Value, String> {
    let agent = crate::netbox::agent()?;
    let mut req = agent.request(method, &format!("{}{}", s.addr, path)).set("X-Vault-Token", &s.token).set("Accept", "application/json");
    if !s.ns.is_empty() {
        req = req.set("X-Vault-Namespace", &s.ns);
    }
    match req.call() {
        Ok(r) => r.into_json::<Value>().or_else(|_| Ok(json!({}))),
        Err(ureq::Error::Status(401, _)) => Err("HashiCorp Vault refused the login (it may have expired). Sign in again.".into()),
        Err(ureq::Error::Status(403, _)) => Err(format!("HashiCorp Vault denied {path}: your policy does not allow it.")),
        Err(ureq::Error::Status(404, _)) => Err(format!("HashiCorp Vault has nothing at {path}.")),
        Err(ureq::Error::Status(c, _)) => Err(format!("HashiCorp Vault answered HTTP {c} for {path}.")),
        Err(ureq::Error::Transport(t)) => Err(format!("Could not reach HashiCorp Vault at {}: {t}", s.addr)),
    }
}

/// The data of a KV version 2 secret, as JSON.
pub fn kv_read(s: &HcSession, kv: &str, path: &str) -> Result<Value, String> {
    if !valid_word(kv) || kv.is_empty() || !valid_path(path) {
        return Err(format!("{kv:?}/{path:?} is not a valid secret location."));
    }
    let v = call(s, "GET", &format!("/v1/{kv}/data/{path}"))?;
    match &v["data"]["data"] {
        d if d.is_object() => Ok(d.clone()),
        _ => Err(format!("{kv}/{path} is not a KV version 2 secret (or was deleted).")),
    }
}

pub fn revoke(s: &HcSession) {
    let _ = call(s, "POST", "/v1/auth/token/revoke-self");
}

/// The first https:// link on a line of the CLI's output.
fn first_https(line: &str) -> Option<String> {
    let i = line.find("https://")?;
    let url = line[i..].split_whitespace().next()?;
    (!url.chars().any(|c| c.is_control())).then(|| url.to_string())
}

/// Open `url` in a private window of `browser` (edge, chrome, firefox) or the default browser.
fn open_private(browser: &str, url: &str) -> Result<(), String> {
    let (flag, names): (&str, &[&str]) = match (browser, cfg!(windows)) {
        ("edge", true) => ("--inprivate", &["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"]),
        ("chrome", true) => ("--incognito", &["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"]),
        ("firefox", true) => ("-private-window", &["C:\\Program Files\\Mozilla Firefox\\firefox.exe", "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe"]),
        ("edge", false) => ("--inprivate", &["microsoft-edge", "microsoft-edge-stable"]),
        ("chrome", false) => ("--incognito", &["google-chrome", "chromium", "chromium-browser"]),
        ("firefox", false) => ("-private-window", &["firefox"]),
        _ => ("", &[]),
    };
    if names.is_empty() {
        // the default browser (not private): the user asked for it by name
        let (exe, args): (&str, Vec<&str>) = if cfg!(windows) { ("rundll32", vec!["url.dll,FileProtocolHandler", url]) } else if cfg!(target_os = "macos") { ("open", vec![url]) } else { ("xdg-open", vec![url]) };
        return Command::new(exe).args(args).spawn().map(|_| ()).map_err(|e| format!("Could not open the browser: {e}"));
    }
    for n in names {
        if Command::new(n).args([flag, url]).spawn().is_ok() {
            return Ok(());
        }
    }
    Err(format!("Could not find {browser} to open a private window. Choose another browser in the HashiCorp Vault settings."))
}

/// Sign in with `vault login -method=oidc` (the CLI must be installed). Opens the login link in a private browser window, waits
/// for the user to finish (up to 5 minutes), and keeps the token in memory only (-no-store: nothing is written to ~/.vault-token).
pub fn login(addr: &str, ns: &str, mount: &str, role: &str, browser: &str) -> Result<HcSession, String> {
    let addr = addr.trim().trim_end_matches('/').to_string();
    if !valid_addr(&addr) {
        return Err("The HashiCorp Vault address must look like https://vault.example.com:8200".into());
    }
    if !valid_word(mount) || !valid_word(role) || !valid_word(ns) {
        return Err("The namespace, OIDC mount and role may only use letters, digits and _ . / -".into());
    }
    let mut cmd = Command::new("vault");
    cmd.arg("login").arg("-method=oidc");
    if !mount.is_empty() {
        cmd.arg(format!("-path={mount}"));
    }
    cmd.args(["-no-store", "-token-only", "skip_browser=true"]); // flags first: the CLI stops parsing flags at the first key=value
    if !role.is_empty() {
        cmd.arg(format!("role={role}"));
    }
    cmd.env("VAULT_ADDR", &addr).env_remove("VAULT_TOKEN").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if ns.is_empty() { cmd.env_remove("VAULT_NAMESPACE"); } else { cmd.env("VAULT_NAMESPACE", ns); }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| format!("Could not run the vault command ({e}). Install the HashiCorp Vault CLI and put it on the PATH."))?;
    let (mut so, se) = (child.stdout.take().ok_or("no stdout")?, child.stderr.take().ok_or("no stderr")?);
    let out = std::thread::spawn(move || { let mut s = String::new(); let _ = so.read_to_string(&mut s); s });
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || { for l in BufReader::new(se).lines().map_while(Result::ok) { let _ = tx.send(l); } });
    let (start, mut opened, mut said) = (Instant::now(), false, Vec::<String>::new());
    let status = loop {
        while let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
            if !opened {
                if let Some(url) = first_https(&line) {
                    if let Err(e) = open_private(browser, &url) {
                        let _ = child.kill();
                        return Err(e);
                    }
                    opened = true;
                    continue;
                }
            }
            said.push(line);
        }
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if start.elapsed() > LOGIN_WAIT {
            let _ = child.kill();
            return Err("The sign-in was not finished within 5 minutes.".into());
        }
    };
    let token = out.join().unwrap_or_default().trim().to_string();
    if !status.success() || token.is_empty() || token.len() > 500 || token.chars().any(|c| !c.is_ascii_graphic()) {
        let why: Vec<String> = said.iter().filter(|l| !l.trim().is_empty()).rev().take(3).cloned().collect();
        return Err(format!("The sign-in failed. {}", why.into_iter().rev().collect::<Vec<_>>().join(" ")).trim().to_string());
    }
    open_session(addr, ns, token)
}

/// A token, checked with Vault (who it is, how long it lasts). Kept for at most MAX_HOURS whatever Vault says.
fn open_session(addr: String, ns: &str, token: String) -> Result<HcSession, String> {
    let mut s = HcSession { addr, ns: ns.to_string(), token: Zeroizing::new(token), who: String::new(), expires: Instant::now() + Duration::from_secs(MAX_HOURS * 3600) };
    let me = call(&s, "GET", "/v1/auth/token/lookup-self")?;
    s.who = me["data"]["display_name"].as_str().unwrap_or("").to_string();
    if let Some(ttl) = me["data"]["ttl"].as_u64().filter(|t| *t > 0) {
        s.expires = Instant::now() + Duration::from_secs(ttl.min(MAX_HOURS * 3600));
    }
    Ok(s)
}

/// Use the login the user already made in a terminal (`vault login -method=oidc`): asks the vault CLI for its token
/// (`vault print token`), checks it, and keeps a copy in memory only. Nothing is written anywhere.
pub fn use_cli_login(addr: &str, ns: &str) -> Result<HcSession, String> {
    let addr = addr.trim().trim_end_matches('/').to_string();
    if !valid_addr(&addr) || !valid_word(ns) {
        return Err("The HashiCorp Vault address must look like https://vault.example.com:8200".into());
    }
    let mut cmd = Command::new("vault");
    cmd.args(["print", "token"]).env("VAULT_ADDR", &addr).env_remove("VAULT_TOKEN").stdin(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let out = cmd.output().map_err(|e| format!("Could not run the vault command ({e}). Install the HashiCorp Vault CLI and put it on the PATH."))?;
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || token.is_empty() || token.len() > 500 || token.chars().any(|c| !c.is_ascii_graphic()) {
        return Err("The vault command has no login to use. Run `vault login -method=oidc` in a terminal first, or use Sign in.".into());
    }
    open_session(addr, ns, token)
}

// ---------- the placeholders ----------

pub fn reference(path: &str, field: &str) -> String {
    format!("{OPEN}{path}#{field}}}}}")
}

/// `*` matches exactly one segment of a dotted field path: "*.users.*.auth_pass".
fn seg_match(pat: &str, path: &str) -> bool {
    let (p, q): (Vec<&str>, Vec<&str>) = (pat.split('.').collect(), path.split('.').collect());
    p.len() == q.len() && p.iter().zip(&q).all(|(a, b)| *a == "*" || a == b)
}

fn matches_any(pats: &[String], path: &str) -> bool {
    pats.iter().any(|p| seg_match(p, path))
}

fn walk(v: &Value, path: &str, at: &str, plain: &[String], secret: &[String]) -> Option<Value> {
    let child = |k: &str| if path.is_empty() { k.to_string() } else { format!("{path}.{k}") };
    match v {
        Value::Object(o) => {
            let out: Map<String, Value> = o.iter().filter_map(|(k, x)| walk(x, &child(k), at, plain, secret).map(|r| (k.clone(), r))).collect();
            (!out.is_empty()).then(|| Value::Object(out))
        }
        Value::Array(a) => {
            let items: Vec<Option<Value>> = a.iter().enumerate().map(|(i, x)| walk(x, &child(&i.to_string()), at, plain, secret)).collect();
            // a dropped item stays as null, so the indexes in the placeholders still point at the right entries
            items.iter().any(|x| x.is_some()).then(|| Value::Array(items.into_iter().map(|x| x.unwrap_or(Value::Null)).collect()))
        }
        leaf if matches_any(secret, path) => { let _ = leaf; Some(Value::String(reference(at, path))) } // secret wins if a field is listed twice
        leaf if matches_any(plain, path) => Some(leaf.clone()),
        _ => None,
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

/// What a plugin gets for a "vault" data request: the secret at `path`, trimmed to the fields the manifest lists. "plain" fields
/// come as real values (names, protocols); "secret" fields come as placeholders. Everything not listed is left out entirely.
pub fn shape(doc: &Value, path: &str, entry: &Value) -> Value {
    walk(doc, "", path, &strings(&entry["plain"]), &strings(&entry["secret"])).unwrap_or_else(|| json!({}))
}

pub struct Ref {
    pub whole: String,
    pub path: String,
    pub field: String,
}

pub fn find_refs(text: &str) -> Result<Vec<Ref>, String> {
    let (mut out, mut rest) = (vec![], text);
    while let Some(i) = rest.find(OPEN) {
        let after = &rest[i + OPEN.len()..];
        let j = after.find("}}").ok_or("A {{secret:...}} placeholder has no closing }}.")?;
        let (path, field) = after[..j].split_once('#').ok_or_else(|| format!("{{{{secret:{}}}}} needs a # between the path and the field.", &after[..j]))?;
        if !valid_path(path) || field.is_empty() || !field.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
            return Err(format!("{{{{secret:{path}#{field}}}}} is not a valid placeholder."));
        }
        out.push(Ref { whole: format!("{OPEN}{path}#{field}}}}}"), path: path.into(), field: field.into() });
        rest = &after[j + 2..];
    }
    Ok(out)
}

#[cfg(test)]
pub fn has_refs(text: &str) -> bool {
    text.contains(OPEN)
}

/// A plugin may only emit placeholders for fields its own manifest lists as "secret" in a "vault" data request.
#[cfg(test)]
pub fn check_declared(text: &str, spec: &[Value]) -> Result<(), String> {
    check_declared_with(text, spec, &|_| false)
}

/// The same, and also placeholders for values the user typed into a form (ask/<id>), when `typed` says that id exists.
pub fn check_declared_with(text: &str, spec: &[Value], typed: &dyn Fn(&str) -> bool) -> Result<(), String> {
    for r in find_refs(text)? {
        if let Some(id) = r.path.strip_prefix("ask/") {
            if typed(id) {
                continue;
            }
            return Err(format!("The plugin used {{{{secret:{}#{}}}}}, which is not something you typed in. Nothing was returned.", r.path, r.field));
        }
        let ok = spec.iter().any(|e| e["source"] == "vault" && e["path"].as_str() == Some(r.path.as_str()) && matches_any(&strings(&e["secret"]), &r.field));
        if !ok {
            return Err(format!("The plugin used {{{{secret:{}#{}}}}}, which its plugin.json does not list under \"secret\" in a vault request. Nothing was returned.", r.path, r.field));
        }
    }
    Ok(())
}

/// The shape of a secret with every value replaced by its type: what an AI is shown when the user lets it see the layout.
pub fn layout(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), layout(x))).collect()),
        Value::Array(a) => {
            let mut items: Vec<Value> = a.iter().take(5).map(layout).collect();
            if a.len() > 5 {
                items.push(Value::String(format!("... {} more like these", a.len() - 5)));
            }
            Value::Array(items)
        }
        Value::String(_) => json!("<string>"),
        Value::Number(_) => json!("<number>"),
        Value::Bool(_) => json!("<true/false>"),
        Value::Null => json!("<null>"),
    }
}

/// What the user typed into a plugin's password fields, kept in memory only. The plugin gets {{secret:ask/<id>#<field>}} instead of the
/// text, so a plugin (or the AI that ran it) never holds what was typed; the app fills it in when the review box opens.
#[derive(Default)]
pub struct Typed(Vec<(String, Instant, Map<String, Value>)>);

const TYPED_KEEP: Duration = Duration::from_secs(2 * 3600);

impl Typed {
    /// Remember one form's secret values; returns the id to use in the placeholders.
    pub fn put(&mut self, values: &Map<String, Value>) -> Result<String, String> {
        for (k, v) in values {
            if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("{k:?} is not a field name."));
            }
            match v.as_str() {
                Some(s) if !s.is_empty() && s.chars().count() <= 5000 && !s.chars().any(|c| c.is_control()) => {}
                _ => return Err(format!("{k}: type a value (one line, up to 5000 characters).")),
            }
        }
        self.0.retain(|(_, t, _)| t.elapsed() < TYPED_KEEP);
        while self.0.len() >= 100 {
            self.0.remove(0);
        }
        let mut b = [0u8; 8];
        chacha20poly1305::aead::rand_core::RngCore::fill_bytes(&mut chacha20poly1305::aead::OsRng, &mut b);
        let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
        self.0.push((id.clone(), Instant::now(), values.clone()));
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<Value> {
        self.0.iter().find(|(i, t, _)| i == id && t.elapsed() < TYPED_KEEP).map(|(_, _, m)| Value::Object(m.clone()))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub path: String,
    pub from: String, // "hashicorp" or "local"
    pub synced: String,
}

#[derive(Debug)]
pub struct Resolved {
    pub text: String,
    pub sources: Vec<Source>,
    pub values: Vec<String>, // what was filled in, so the app can keep it out of what the AI reads
}

fn under(allowed: &[String], path: &str) -> bool {
    allowed.iter().map(|a| a.trim().trim_matches('/')).any(|a| !a.is_empty() && (path == a || path.starts_with(&format!("{a}/"))))
}

/// Fill every placeholder in `text`. `allowed` are the path prefixes the user permits; `fetch` gets a secret by path (HashiCorp
/// Vault first, then the local copy). All or nothing: a placeholder that cannot be filled stops everything, so a half-filled
/// command is never pasted. A value with a line break or other control character is refused: it would run extra commands.
pub fn resolve(text: &str, allowed: &[String], fetch: &mut dyn FnMut(&str) -> Result<(Value, Source), String>) -> Result<Resolved, String> {
    let (mut out, mut docs, mut sources, mut values) = (text.to_string(), HashMap::<String, Value>::new(), Vec::<Source>::new(), Vec::<String>::new());
    for r in find_refs(text)? {
        if !r.path.starts_with("ask/") && !under(allowed, &r.path) { // what the user typed in a form is theirs: no path to allow
            return Err(format!("{} is not in the allowed paths (HashiCorp Vault settings), so it was not filled in.", r.path));
        }
        if !docs.contains_key(&r.path) {
            let (doc, src) = fetch(&r.path)?;
            docs.insert(r.path.clone(), doc);
            sources.push(src);
        }
        let v = crate::plugins::lookup(&docs[&r.path], &r.field).ok_or_else(|| format!("{}#{} does not exist in the secret.", r.path, r.field))?;
        let value = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => return Err(format!("{}#{} is not a single value.", r.path, r.field)),
        };
        if value.is_empty() || value.chars().any(|c| c.is_control()) {
            return Err(format!("{}#{} is empty or has a control character (such as a line break), so it was not used.", r.path, r.field));
        }
        out = out.replace(&r.whole, &value);
        if !values.contains(&value) {
            values.push(value);
        }
    }
    Ok(Resolved { text: out, sources, values })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn snmp() -> Value {
        json!({"ios_snmp": {"acl": {"name": "MANAGEMENT"}, "views": {"ro": "ROV"}, "extra": "hide",
            "users": [{"username": "u0", "access": "ro", "auth_pass": "A0", "priv_pass": "P0"},
                      {"username": "u1", "access": "rw", "auth_pass": "A1", "priv_pass": "P1"}]}})
    }
    fn entry() -> Value {
        json!({"plain": ["*.acl.*", "*.users.*.username", "*.users.*.access"], "secret": ["*.users.*.auth_pass", "*.users.*.priv_pass"]})
    }
    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

    #[test]
    fn a_plugin_gets_placeholders_for_secrets_values_for_plain_fields_and_nothing_else() {
        let got = shape(&snmp(), "network/snmp", &entry());
        assert_eq!(got["ios_snmp"]["acl"]["name"], "MANAGEMENT");
        assert_eq!(got["ios_snmp"]["users"][1]["username"], "u1");
        assert_eq!(got["ios_snmp"]["users"][1]["auth_pass"], "{{secret:network/snmp#ios_snmp.users.1.auth_pass}}");
        assert!(got["ios_snmp"].get("views").is_none() && got["ios_snmp"].get("extra").is_none(), "unlisted fields are not even shown");
        assert!(!got.to_string().contains("A0") && !got.to_string().contains("P1"), "no secret value anywhere");
        assert_eq!(shape(&snmp(), "p", &json!({})), json!({}), "no listed fields, nothing");
        // a field listed both ways is a secret
        let both = shape(&json!({"k": "v"}), "p", &json!({"plain": ["k"], "secret": ["k"]}));
        assert_eq!(both["k"], "{{secret:p#k}}");
        // an unlisted array item stays null so the indexes in the placeholders stay right
        let arr = shape(&json!({"l": [{"a": 1}, {"b": 2, "a": 3}]}), "p", &json!({"plain": ["l.1.a"]}));
        assert_eq!(arr, json!({"l": [null, {"a": 3}]}));
    }

    #[test]
    fn placeholders_are_found_and_bad_ones_are_refused() {
        let r = find_refs("x {{secret:network/snmp#a.b.0.c}} y {{secret:p#k}}").unwrap();
        assert_eq!((r[0].path.as_str(), r[0].field.as_str(), r[1].whole.as_str()), ("network/snmp", "a.b.0.c", "{{secret:p#k}}"));
        assert!(find_refs("no placeholders").unwrap().is_empty());
        for bad in ["{{secret:p#k", "{{secret:nohash}}", "{{secret:../x#k}}", "{{secret:p#}}", "{{secret:p#a b}}", "{{secret:#k}}", "{{secret:a//b#k}}"] {
            assert!(find_refs(bad).is_err(), "{bad}");
        }
        assert!(has_refs("a {{secret:p#k}}") && !has_refs("a {{x}}"));
    }

    #[test]
    fn a_plugin_may_only_use_placeholders_its_manifest_lists() {
        let spec = vec![json!({"name": "snmp", "source": "vault", "path": "network/snmp", "secret": ["*.users.*.auth_pass"]})];
        assert!(check_declared("a {{secret:network/snmp#ios_snmp.users.0.auth_pass}}", &spec).is_ok());
        assert!(check_declared("plain text", &spec).is_ok());
        for bad in ["{{secret:network/snmp#ios_snmp.users.0.priv_pass}}", "{{secret:network/device#netbox_token}}", "{{secret:network/snmp#ios_snmp.users.0.auth_pass.x}}"] {
            assert!(check_declared(bad, &spec).unwrap_err().contains("does not list"), "{bad}");
        }
        assert!(check_declared("{{secret:network/snmp#x}}", &[]).is_err(), "no vault request at all");
    }

    fn fetcher(doc: Value, calls: &mut Vec<String>) -> impl FnMut(&str) -> Result<(Value, Source), String> + '_ {
        move |p| { calls.push(p.to_string()); Ok((doc.clone(), Source { path: p.into(), from: "hashicorp".into(), synced: String::new() })) }
    }

    #[test]
    fn placeholders_are_filled_only_inside_allowed_paths_and_a_secret_is_fetched_once() {
        let mut calls = vec![];
        let t = "u {{secret:network/snmp#ios_snmp.users.0.auth_pass}} {{secret:network/snmp#ios_snmp.users.1.priv_pass}} {{secret:network/snmp#ios_snmp.users.0.auth_pass}}";
        let r = resolve(t, &s(&["network/snmp"]), &mut fetcher(snmp(), &mut calls)).unwrap();
        assert_eq!(r.text, "u A0 P1 A0");
        assert_eq!((calls.len(), r.sources.len(), r.values), (1, 1, s(&["A0", "P1"])));
        let mut c2 = vec![];
        let e = resolve(t, &s(&["network/other", "net"]), &mut fetcher(snmp(), &mut c2)).unwrap_err();
        assert!(e.contains("not in the allowed paths") && c2.is_empty(), "nothing is fetched for a path that is not allowed: {e}");
        assert!(resolve(t, &[], &mut fetcher(snmp(), &mut vec![])).is_err(), "no allowed paths, nothing is filled");
        assert!(resolve(t, &s(&["network/snmp/"]), &mut fetcher(snmp(), &mut vec![])).is_ok(), "a trailing slash is fine");
        assert_eq!(resolve("no refs", &[], &mut fetcher(snmp(), &mut vec![])).unwrap().text, "no refs");
    }

    #[test]
    fn a_value_that_could_inject_commands_or_does_not_exist_stops_everything() {
        let ok = s(&["p"]);
        let one = |doc: Value, t: &str| resolve(t, &ok, &mut fetcher(doc, &mut vec![])).map(|r| r.text);
        assert!(one(json!({"k": "a\nreload"}), "{{secret:p#k}}").unwrap_err().contains("control character"), "a line break would run a second command");
        assert!(one(json!({"k": "a\u{1b}b"}), "{{secret:p#k}}").is_err());
        assert!(one(json!({"k": ""}), "{{secret:p#k}}").is_err());
        assert!(one(json!({"k": {"x": 1}}), "{{secret:p#k}}").unwrap_err().contains("single value"));
        assert!(one(json!({"k": 1}), "{{secret:p#nope}}").unwrap_err().contains("does not exist"));
        assert_eq!(one(json!({"k": 7}), "n={{secret:p#k}}").unwrap(), "n=7");
        // all or nothing: the second placeholder fails, so no partly filled text comes back
        assert!(one(json!({"a": "x"}), "{{secret:p#a}} {{secret:p#b}}").is_err());
    }

    #[test]
    fn what_the_user_types_is_kept_in_memory_and_reached_only_through_its_placeholder() {
        let mut t = Typed::default();
        let vals = |v: Value| v.as_object().unwrap().clone();
        let id = t.put(&vals(json!({"community": "s3cr3t-string", "other": "x y"}))).unwrap();
        assert_eq!(id.len(), 16);
        assert_eq!(t.get(&id).unwrap()["community"], "s3cr3t-string");
        assert!(t.get("nope").is_none());
        for bad in [json!({"a b": "x"}), json!({"a": ""}), json!({"a": "line\nbreak"}), json!({"a": 5}), json!({"": "x"})] {
            assert!(t.put(&vals(bad.clone())).is_err(), "{bad}");
        }
        for i in 0..150 { t.put(&vals(json!({"k": format!("v{i}")}))).unwrap(); }
        assert!(t.0.len() <= 100, "the store is capped");
        assert!(t.get(&id).is_none(), "the oldest is dropped first");
        // the typed value is filled in through its placeholder, without any allowed path
        let ph = reference("ask/abc123", "community");
        assert_eq!(ph, "{{secret:ask/abc123#community}}");
        let mut f = |p: &str| -> Result<(Value, Source), String> { assert_eq!(p, "ask/abc123"); Ok((json!({"community": "s3cr3t-string"}), Source { path: p.into(), from: "typed".into(), synced: String::new() })) };
        let r = resolve(&format!("snmp-server community {ph} RO"), &[], &mut f).unwrap();
        assert_eq!((r.text.as_str(), r.values), ("snmp-server community s3cr3t-string RO", vec!["s3cr3t-string".to_string()]));
        // and a plugin may use a placeholder for something typed, but not invent one
        assert!(check_declared_with(&ph, &[], &|id| id == "abc123").is_ok());
        assert!(check_declared_with(&ph, &[], &|_| false).unwrap_err().contains("not something you typed"));
        assert!(check_declared(&ph, &[]).is_err());
    }

    #[test]
    fn the_layout_shows_names_and_types_never_values() {
        let l = layout(&json!({"a": {"name": "MGMT", "n": 128, "on": true, "none": null}, "users": [1, 2, 3, 4, 5, 6, 7]}));
        assert_eq!(l["a"], json!({"name": "<string>", "n": "<number>", "on": "<true/false>", "none": "<null>"}));
        assert_eq!(l["users"].as_array().unwrap().len(), 6);
        assert_eq!(l["users"][5], "... 2 more like these");
        assert!(!l.to_string().contains("MGMT") && !l.to_string().contains("128"));
    }

    #[test]
    fn paths_and_addresses_are_checked() {
        for ok in ["network/snmp", "a", "a-b/c_d.e"] { assert!(valid_path(ok), "{ok}"); }
        for bad in ["", "/a", "a/", "a//b", "../a", "a/../b", "a b", "a?x=1", "a#b"] { assert!(!valid_path(bad), "{bad}"); }
        assert!(valid_addr("https://vault.example.com:8200") && !valid_addr("vault.example.com") && !valid_addr("https://a b"));
        assert_eq!(first_https("Open: https://login.example.com/x?a=1&b=2 now").as_deref(), Some("https://login.example.com/x?a=1&b=2"));
        assert_eq!(first_https("Waiting for OIDC authentication to complete..."), None);
    }

    #[test]
    fn a_secret_is_read_from_the_right_url_with_the_token_and_namespace() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut st) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = st.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("").to_string();
                *log.lock().unwrap() += &format!("{first}|{}\n", req.to_lowercase());
                let (code, body) = if first.contains("/v1/secret/data/network/snmp") { (200, r#"{"data":{"data":{"k":"v"},"metadata":{}}}"#) }
                    else if first.contains("/v1/secret/data/denied") { (403, "{}") } else { (404, "{}") };
                let _ = write!(st, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let sess = HcSession { addr, ns: "team".into(), token: Zeroizing::new("tok123".into()), who: "me".into(), expires: Instant::now() + Duration::from_secs(60) };
        assert_eq!(kv_read(&sess, "secret", "network/snmp").unwrap(), json!({"k": "v"}));
        let log = seen.lock().unwrap().clone();
        assert!(log.contains("get /v1/secret/data/network/snmp") && log.contains("x-vault-token: tok123") && log.contains("x-vault-namespace: team"), "{log}");
        assert!(kv_read(&sess, "secret", "denied").unwrap_err().contains("does not allow"));
        assert!(kv_read(&sess, "secret", "missing").unwrap_err().contains("nothing at"));
        assert!(kv_read(&sess, "secret", "../x").is_err(), "refused before any request");
        assert!(sess.valid() && sess.minutes_left() <= 1);
    }
}
