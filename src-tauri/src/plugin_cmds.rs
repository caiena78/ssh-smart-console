// The plugin commands: list, run (with its data requests and the policy check), read, write and remove. (The plugin files and the
// Python runner are plugins.rs.)
use crate::*;

// ---------- plugins (Python scripts in <config>/plugins; see plugins.rs) ----------

pub fn plugin_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let d = config_dir(app)?.join("plugins");
    let _ = std::fs::create_dir_all(&d);
    Ok(d)
}

#[tauri::command]
pub fn plugin_list(app: tauri::AppHandle) -> Result<Value, String> {
    Ok(plugins::list(&plugin_dir(&app)?))
}

/// Runs one plugin for one session. Its manifest's data requests are fetched here (the NetBox token and every vault secret
/// stay in this process; a plugin gets placeholders for secrets, see secrets.rs).
#[tauri::command]
pub async fn plugin_run(app: tauri::AppHandle, st: State<'_, App>, name: String, args: Value, session: String, host: String, kv: Option<String>,
                    answers: Option<Value>, secrets: Option<Value>, into_args: Option<bool>) -> Result<Value, String> {
    let dir = plugin_dir(&app)?;
    let spec = plugins::data_spec(&dir, &name)?;
    let conn = if spec.iter().any(|e| e["source"] == "netbox") {
        Some(netbox_conn(&st).map_err(|e| format!("Plugin {name} reads NetBox: {e}"))?)
    } else { None };
    // a vault request's path can come from the arguments (which the AI picks): only the user's allowed paths are read
    let allowed = if spec.iter().any(|e| e["source"] == "vault") { hc_from_config(&config_load(app.clone())?).0 } else { vec![] };
    let (hc, vault, kv, typed, hub) = (st.hc.clone(), st.vault.clone(), kv.unwrap_or_else(|| "secret".into()), st.typed.clone(), st.hub.clone());
    let who = scope::viewer(); // the blocking thread has no viewer of its own: without this a "blocked" notice would read as the desktop's
    tauri::async_runtime::spawn_blocking(move || scope::VIEWER.sync_scope(who, || {
        // What the user typed into password fields never reaches the plugin: it gets a placeholder and the app keeps the text.
        let (mut args, mut answers) = (if args.is_object() { args } else { json!({}) }, answers.filter(|v| v.is_object()).unwrap_or_else(|| json!({})));
        if let Some(sec) = secrets.as_ref().and_then(|v| v.as_object()).filter(|m| !m.is_empty()) {
            let id = typed.lock().unwrap().put(sec)?;
            let target = if into_args.unwrap_or(false) { &mut args } else { &mut answers };
            for k in sec.keys() {
                target[k] = json!(secrets::reference(&format!("ask/{id}"), k));
            }
        }
        let scope = json!({"args": args, "answers": answers, "session": {"name": session, "host": host}, "config": plugins::config(&dir, &name)});
        let data = plugins::gather(&spec, &scope, &mut |e| match (e["source"].as_str(), &conn) {
            (Some("netbox"), Some(c)) => netbox::fetch_entry(c, e),
            (Some("vault"), _) => {
                let path = e["path"].as_str().unwrap_or("");
                if !secrets::under(&allowed, path) {
                    return Err(format!("{path} is not in the allowed paths (HashiCorp Vault settings), so it was not read."));
                }
                Ok(secrets::shape(&secret_doc(&hc, &vault, &kv, path)?.0, path, e, &secret_cmds::vault_secret_fields(&vault, path)))
            }
            (Some(other), _) => Err(format!("unknown source {other:?}. The ones that exist are \"netbox\" and \"vault\".")),
            _ => Err("no source".into()),
        })?;
        let mut request = scope;
        request["data"] = data;
        let mut out = plugins::run(&dir, &name, &request)?;
        if out.get("ask").is_some() { // the plugin wants a form filled in: the window shows it and runs the plugin again
            return Ok(json!({"ask": out["ask"], "args": args, "answers": answers}));
        }
        // only placeholders the manifest lists, or that stand for something the user typed
        secrets::check_declared_with(out["commands"].as_str().unwrap_or(""), &spec, &|id| typed.lock().unwrap().get(id).is_some())?;
        // what the plugin built is held to the policy like anything else sent to a device; a block stops it here, with the rule shown
        let engine = hub.policy();
        let lines: Vec<String> = out["commands"].as_str().unwrap_or("").lines().map(String::from).collect();
        let set = engine.evaluate_set(&lines, policy::Source::Plugin);
        if set.action == policy::Action::Block {
            let hits: Vec<&policy::Item> = set.items.iter().filter(|i| i.verdict.action == policy::Action::Block).collect();
            hub.bridge.notify("policy_blocked", json!({"source": "plugin", "session": session, "plugin": name, "lines": hits.iter().map(|i| json!({"line": i.line, "rule": i.verdict.rule, "why": engine.describe(&i.verdict)})).collect::<Vec<_>>()}));
            return Err(format!("Blocked by the user's policy: `{}` matched {}. Nothing was shown to send.", hits[0].line, engine.describe(&hits[0].verdict)));
        }
        out["policy"] = engine.json(&set);
        out["args"] = args;
        out["answers"] = answers;
        Ok(out)
    })).await.map_err(|e| e.to_string())?
}

/// The files of a plugin (so the AI can base a change on them).
#[tauri::command]
pub fn plugin_read(app: tauri::AppHandle, name: String) -> Result<Value, String> {
    plugins::read(&plugin_dir(&app)?, &name)
}

/// Create or replace a plugin. The window only calls this after the user approved the code.
#[tauri::command]
pub fn plugin_write(app: tauri::AppHandle, name: String, files: serde_json::Map<String, Value>) -> Result<String, String> {
    plugins::write(&plugin_dir(&app)?, &name, &files)
}

#[tauri::command]
pub fn plugin_remove(app: tauri::AppHandle, name: String) -> Result<String, String> {
    plugins::remove(&plugin_dir(&app)?, &name)
}


/// Where the shared plugins come from.
const SHARED_REPO: &str = "https://github.com/caiena78/ssh-smart-console-plugins.git";

/// Copies the shared plugins into the plugins folder (see plugins::sync_from: the user's own plugins are never touched).
#[tauri::command]
pub async fn plugin_sync(app: tauri::AppHandle) -> Result<Value, String> {
    let (dir, cache) = (plugin_dir(&app)?, config_dir(&app)?.join("plugin-repo"));
    tauri::async_runtime::spawn_blocking(move || plugins::sync_repo(SHARED_REPO, &cache, &dir)).await.map_err(|e| e.to_string())?
}
