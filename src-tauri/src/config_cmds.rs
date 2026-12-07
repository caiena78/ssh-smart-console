// The saved sessions and settings file (config.json), importing and exporting them, and quitting.
#![allow(unused_imports)]
use super::*;

#[tauri::command]
pub fn config_load(app: tauri::AppHandle) -> Result<Value, String> {
    match std::fs::read(config_dir(&app)?.join("config.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("config.json is damaged: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
pub fn config_save(app: tauri::AppHandle, config: Value) -> Result<u64, String> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(()); // the revision check and the write are one step, or two windows could both pass the check
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = config_dir(&app)?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("config.json");
    // several windows (the desktop one and web pages) share this file: a save made from an out-of-date copy is refused, not merged
    let current = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["rev"].as_u64()).unwrap_or(0);
    let mut config = config;
    if config["rev"].as_u64().is_some_and(|r| r != current + 1) {
        return Err("The saved sessions were changed in another window. They are being reloaded; make your change again.".into());
    }
    config["rev"] = json!(current + 1);
    vault::write_atomic(&path, &serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?)?;
    emit_all(&app, "config-changed", json!({"rev": current + 1}));
    Ok(current + 1)
}

/// Save dialog opened here (not by the UI), so the UI never hands us an arbitrary path to write.
#[tauri::command]
pub async fn export_sessions(app: tauri::AppHandle, sessions: Value) -> Result<bool, String> {
    let Some(file) = app.dialog().file().add_filter("JSON", &["json"]).set_file_name("ssh-claude-sessions.json").blocking_save_file() else {
        return Ok(false);
    };
    let doc = json!({"format": "ssh-claude-sessions", "version": 1, "sessions": sessions});
    let path = file.into_path().map_err(|e| e.to_string())?;
    std::fs::write(path, serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Open dialog opened here; returns the parsed JSON, or null if cancelled.
#[tauri::command]
pub async fn import_sessions(app: tauri::AppHandle) -> Result<Value, String> {
    let Some(file) = app.dialog().file().add_filter("JSON", &["json"]).blocking_pick_file() else {
        return Ok(Value::Null);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| format!("That file is not valid JSON: {e}"))
}

/// Pick a SecureCRT Sessions folder (by default %APPDATA%\VanDyke\Config\Sessions) and read the sessions in it. The folder is chosen
/// in this dialog, not sent by the UI. Returns {sessions, notSessions}, or null if cancelled.
#[tauri::command]
pub async fn import_securecrt(app: tauri::AppHandle) -> Result<Value, String> {
    let mut dlg = app.dialog().file().set_title("Choose SecureCRT's Sessions folder");
    if let Some(d) = std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("VanDyke").join("Config").join("Sessions")).filter(|d| d.is_dir()) {
        dlg = dlg.set_directory(d);
    }
    let Some(dir) = dlg.blocking_pick_folder() else { return Ok(Value::Null) };
    let dir = dir.into_path().map_err(|e| e.to_string())?;
    let (sessions, skipped) = tokio::task::spawn_blocking(move || securecrt::read_tree(&dir)).await.map_err(|e| e.to_string())?;
    Ok(json!({"sessions": sessions, "notSessions": skipped}))
}

#[tauri::command]
pub fn quit(app: tauri::AppHandle) {
    app.exit(0);
}
