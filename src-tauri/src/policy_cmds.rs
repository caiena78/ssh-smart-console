// The policy: where it is saved, and the commands that read, change and test it.
#![allow(unused_imports)]
use super::*;

/// The policy file, next to the other settings.
pub fn policy_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(config_dir(app)?.join("policy.json"))
}

/// Read the saved policy. No file means the built-in review policy; a file that cannot be used is reported and the built-in one is used.
pub fn load_policy(app: &tauri::AppHandle) -> (policy::Policy, Option<String>) {
    let Ok(path) = policy_path(app) else { return (policy::Policy::review(), None) };
    match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (policy::Policy::review(), None),
        Err(e) => (policy::Policy::review(), Some(format!("policy.json could not be read ({e}); the built-in policy is in use."))),
        Ok(bytes) => match serde_json::from_slice::<policy::Policy>(&bytes).map_err(|e| e.to_string()).and_then(|p| p.compile().map(|_| p)) {
            Ok(p) => (p, None),
            Err(e) => (policy::Policy::review(), Some(format!("policy.json is not usable ({e}); the built-in policy is in use. Saving a policy replaces the file."))),
        },
    }
}

/// The rules the AI and plugins are held to, in order, with the default for anything no rule matches.
#[tauri::command]
pub fn policy_get(st: State<App>) -> Value {
    let mut v = serde_json::to_value(&*st.policy.lock().unwrap()).unwrap_or(Value::Null);
    v["problem"] = json!(st.policy_problem.lock().unwrap().clone());
    v
}

/// Save a new policy (the whole list, in order). Refused if a pattern is wrong, or if the policy was changed elsewhere since it was read.
#[tauri::command]
pub fn policy_set(app: tauri::AppHandle, st: State<App>, policy: Value) -> Result<Value, String> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(()); // the revision check and the save are one step
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut p: policy::Policy = serde_json::from_value(policy).map_err(|e| format!("That is not a policy: {e}"))?;
    let current = st.policy.lock().unwrap().rev;
    if p.rev != current {
        return Err("The policy was changed in another window. It is being reloaded; make your change again.".into());
    }
    p.rev = current + 1;
    let engine = p.compile()?;
    p.rules = engine.rules(); // with the ids that were made
    let dir = config_dir(&app)?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    vault::write_atomic(&dir.join("policy.json"), &serde_json::to_vec_pretty(&p).map_err(|e| e.to_string())?)?;
    st.hub.set_policy(engine);
    *st.policy.lock().unwrap() = p.clone();
    *st.policy_problem.lock().unwrap() = None;
    emit_all(&app, "policy-changed", json!({"rev": p.rev}));
    serde_json::to_value(&p).map_err(|e| e.to_string())
}

/// What the policy would do with these lines, as the AI or a plugin: the "test a command" box, and the check before text from a plugin
/// or an AI is pasted into a session.
#[tauri::command]
pub fn policy_test(st: State<App>, text: String, source: String, policy: Option<Value>) -> Result<Value, String> {
    let source = policy::Source::parse(&source).ok_or("The source is ai or plugin.")?;
    // not trimmed: a paste sends the text as it is, so a control character at the end of a line must reach the rules
    let lines: Vec<String> = text.replace('\r', "\n").split('\n').map(String::from).collect();
    // a draft being edited can be tried before it is saved
    let engine = match policy {
        Some(v) if v.is_object() => Arc::new(serde_json::from_value::<policy::Policy>(v).map_err(|e| format!("That is not a policy: {e}"))?.compile()?),
        _ => st.hub.policy(),
    };
    Ok(engine.json(&engine.evaluate_set(&lines, source)))
}

/// The enabled rules in plain words, for the AI (app_control policy_get): so it can avoid asking for what would be refused.
#[tauri::command]
pub fn policy_summary(st: State<App>) -> Value {
    st.hub.policy().summary()
}

/// One of the starting policies (review, readonly, readwrite), for the window to load into the editor. Nothing is saved.
#[tauri::command]
pub fn policy_preset(name: String) -> Result<Value, String> {
    serde_json::to_value(policy::Policy::preset(&name).ok_or("The presets are review, readonly and readwrite.")?).map_err(|e| e.to_string())
}
