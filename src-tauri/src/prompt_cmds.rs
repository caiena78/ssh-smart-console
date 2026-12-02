// The instructions Claude gets: an editable file, and the commands that choose, read and write it.
#![allow(unused_imports)]
use super::*;

// ---------- the instructions Claude gets (an editable file) ----------

/// The prompt file to use now, created from the built-in text if it does not exist yet.
pub fn prompt_file(app: &tauri::AppHandle, st: &App) -> Result<PathBuf, String> {
    let chosen = st.prompt_path.lock().unwrap().clone();
    let (path, problem) = prompt::resolve(&config_dir(app)?, chosen.as_deref(), CLAUDE_PROMPT);
    if let Some(p) = problem {
        eprintln!("{p}");
        emit_all(&app, "prompt-problem", json!(p));
    }
    Ok(path)
}

pub fn prompt_info_of(app: &tauri::AppHandle, st: &App) -> Result<Value, String> {
    let path = prompt_file(app, st)?;
    let default = config_dir(app)?.join(prompt::FILE);
    Ok(json!({"path": path.display().to_string(), "isDefault": path == default, "default": default.display().to_string()}))
}

/// Where the prompt is, and make sure it exists. The UI reports its saved choice at startup.
#[tauri::command]
pub fn prompt_info(app: tauri::AppHandle, st: State<App>, path: Option<String>) -> Result<Value, String> {
    if path.is_some() {
        *st.prompt_path.lock().unwrap() = path.filter(|p| !p.trim().is_empty());
    }
    prompt_info_of(&app, &st)
}

/// "Choose location": a save dialog opened here, so the UI never hands us an arbitrary path to write.
/// The file is created with the built-in text if it does not exist, and an existing file is kept as it is.
#[tauri::command]
pub async fn prompt_choose(app: tauri::AppHandle, st: State<'_, App>) -> Result<Value, String> {
    let start = prompt_file(&app, &st)?;
    let mut d = app.dialog().file().add_filter("Text", &["md", "txt"]).set_file_name(start.file_name().and_then(|n| n.to_str()).unwrap_or(prompt::FILE));
    if let Some(dir) = start.parent() {
        d = d.set_directory(dir);
    }
    let Some(file) = d.blocking_save_file() else { return Ok(Value::Null) };
    let path = file.into_path().map_err(|e| e.to_string())?;
    prompt::ensure(&path, CLAUDE_PROMPT).map_err(|e| format!("Could not create {}: {e}", path.display()))?;
    *st.prompt_path.lock().unwrap() = Some(path.display().to_string());
    prompt_info_of(&app, &st)
}

/// "Use the default location" (prompt.md in the config folder).
#[tauri::command]
pub fn prompt_use_default(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    *st.prompt_path.lock().unwrap() = None;
    prompt_info_of(&app, &st)
}

/// Put the built-in instructions back in the file in use. The old copy is kept as <name>.bak.
#[tauri::command]
pub fn prompt_reset(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    let path = prompt_file(&app, &st)?;
    prompt::reset(&path, CLAUDE_PROMPT).map_err(|e| e.to_string())?;
    prompt_info_of(&app, &st)
}

/// The prompt file's path and text, for the window (which hands them to an AI that asked with app_control prompt_get).
#[tauri::command]
pub fn prompt_read(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    let path = prompt_file(&app, &st)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    Ok(json!({"path": path.display().to_string(), "text": text}))
}

/// Replace the prompt file's text (the window calls this only after the user approved). The old text is kept as <name>.bak.
#[tauri::command]
pub fn prompt_write(app: tauri::AppHandle, st: State<App>, text: String) -> Result<Value, String> {
    let path = prompt_file(&app, &st)?;
    prompt::reset(&path, &text).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    Ok(json!({"path": path.display().to_string()}))
}

/// Open the prompt file in the system's default editor.
#[tauri::command]
pub fn prompt_open(app: tauri::AppHandle, st: State<App>) -> Result<(), String> {
    let path = prompt_file(&app, &st)?;
    let mut c = if cfg!(windows) {
        std::process::Command::new("explorer")
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    c.arg(&path).spawn().map(|_| ()).map_err(|e| format!("Could not open {}: {e}", path.display()))
}
