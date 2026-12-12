// Local terminals in the window (your shell, an AI CLI), and the shell and start-folder choices.
#![allow(unused_imports)]
use super::*;

// ---------- local terminals (your shell, an AI CLI, ...) ----------

#[tauri::command]
pub fn pty_start(app: tauri::AppHandle, st: State<App>, rows: u16, cols: u16, command: String, shell: String, dir: Option<String>) -> Result<u32, String> {
    let id = st.next_pty.fetch_add(1, Ordering::SeqCst);
    // The owner is whoever starts it (the desktop window, or the web user). A web user's terminal gets an AI token of its own.
    let owner = scope::viewer();
    st.hub.scope.register(scope::Kind::Pty, id, &owner.name);
    let (token, mcp_cfg) = if owner.is_desktop() { (st.token.clone(), st.mcp_cfg.clone()) } else { user_token(&st, id, &owner)? };
    let r = pty_spawn(&app, &st, id, rows, cols, command, shell, dir, &owner, &token, &mcp_cfg);
    if r.is_err() {
        drop_user_token(&st.hub, id);
    }
    r.map(|_| id)
}

#[allow(clippy::too_many_arguments)]
pub fn pty_spawn(app: &tauri::AppHandle, st: &App, id: u32, rows: u16, cols: u16, command: String, shell: String, dir: Option<String>,
             owner: &scope::Viewer, token: &str, mcp_cfg: &str) -> Result<(), String> {
    let (rows, cols) = (rows.min(ssh::SIZE_MAX), cols.min(ssh::SIZE_MAX)); // a huge size would allocate a huge screen
    // `shell` empty = the OS default (PowerShell on Windows, $SHELL on macOS and Linux).
    let shell = if shell.trim().is_empty() { shell::default_shell() } else { shell.trim().to_string() };
    let typed = command.clone();
    // Placeholders become literals quoted for that shell, so paths with spaces are safe.
    let command = command
        .replace("{mcp}", &shell::quote(&shell, mcp_cfg))
        .replace("{prompt}", &shell::quote(&shell, &prompt_file(app, st)?.display().to_string()));
    let pair = native_pty_system().openpty(size(rows, cols)).map_err(|e| e.to_string())?;
    let mut cmd = shell::build_command(&shell, &command);
    cmd.env("SSH_CLAUDE_PROMPT", prompt_file(app, st)?); // where Claude's instructions are, so an AI can find and edit them
    cmd.env("TERM", "xterm-256color");
    cmd.env("SSH_CLAUDE_PORT", MCP_PORT.load(std::sync::atomic::Ordering::SeqCst).to_string());
    cmd.env("SSH_CLAUDE_TOKEN", token);
    cmd.env("SSH_CLAUDE_MCP", mcp_cfg); // the MCP config path, for launching an AI CLI by hand
    // The chosen start folder, else the home folder (like a normal terminal; never this project's folder).
    if let Some(d) = start_dir(dir.as_deref(), home_dir()) {
        cmd.cwd(d);
    }
    // Put sshctl (built next to this exe) on PATH so any shell-capable AI CLI can call it.
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        shell::put_on_path(&mut cmd, &dir);
    }
    let mut child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    let (mut reader, writer) = match pair.master.try_clone_reader().and_then(|r| Ok((r, pair.master.take_writer()?))) {
        Ok(rw) => rw,
        Err(e) => { let _ = child.kill(); let _ = child.wait(); return Err(e.to_string()); } // not left running with nothing to read it
    };
    let nz = |n: u16| std::num::NonZeroU16::new(n.max(1)).unwrap();
    let parser = Arc::new(Mutex::new(vt100::Parser::new(nz(rows), nz(cols), 2000)));
    let dead = Arc::new(AtomicBool::new(false));
    st.ptys.lock().unwrap().insert(id, Pty { master: pair.master, writer, child, parser: parser.clone(), command: typed.clone(), dead: dead.clone(), shell: shell.clone() });

    let (app_t, hub) = (app.clone(), st.hub.clone());
    std::thread::spawn(move || {
        let (mut buf, mut carry) = ([0u8; 8192], Vec::<u8>::new());
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            carry.extend_from_slice(&buf[..n]);
            let ok = log::utf8_ready(&carry);
            parser.lock().unwrap().process(&carry[..ok]);
            let s = String::from_utf8_lossy(&carry[..ok]).into_owned();
            carry.drain(..ok);
            if !s.is_empty() {
                emit_all(&app_t, "pty-data", json!({"id": id, "data": s}));
            }
        }
        dead.store(true, Ordering::SeqCst);
        drop_user_token(&hub, id); // the terminal is gone: so is its AI token
        emit_all(&app_t, "pty-exit", json!({"id": id}));
    });
    // every other window that may see it opens it too
    emit_all(&app, "pty-opened", json!({"id": id, "command": typed, "shell": shell, "rows": rows, "cols": cols, "owner": owner.name}));
    Ok(())
}

pub fn home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(Into::into)
}

/// Where a new terminal starts: the requested folder (`~` means home) if it exists, otherwise the home folder.
pub fn start_dir(requested: Option<&str>, home: Option<std::path::PathBuf>) -> Option<std::path::PathBuf> {
    let want = requested.map(str::trim).filter(|d| !d.is_empty());
    let path = match (want, &home) {
        (Some("~"), Some(h)) => Some(h.clone()),
        (Some(d), Some(h)) if d.starts_with("~/") || d.starts_with("~\\") => Some(h.join(&d[2..])),
        (Some(d), _) => Some(d.into()),
        (None, _) => None,
    };
    // A "~/folder" that does not exist yet is created (that is how the Claude folder appears the first time).
    if let (Some(p), Some(d)) = (&path, want) {
        if d.starts_with("~/") || d.starts_with("~\\") { let _ = std::fs::create_dir_all(p); }
    }
    path.filter(|p| p.is_dir()).or(home)
}

#[cfg(test)]
mod start_dir_tests {
    use super::*;
    #[test]
    fn falls_back_to_home() {
        let home = std::env::temp_dir();
        let some = |p: &std::path::Path| Some(p.to_path_buf());
        assert_eq!(start_dir(None, some(&home)), some(&home), "nothing chosen means home");
        assert_eq!(start_dir(Some("  "), some(&home)), some(&home));
        assert_eq!(start_dir(Some("/no/such/folder/xyz"), some(&home)), some(&home), "a missing folder means home");
        assert_eq!(start_dir(Some("~"), some(&home)), some(&home));
        let sub = home.join("ssh-claude-startdir-test");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(start_dir(Some(sub.to_str().unwrap()), some(&home)), some(&sub), "an existing folder is used");
        assert_eq!(start_dir(Some("~/ssh-claude-startdir-test"), some(&home)), some(&sub), "~/ is home");
        std::fs::remove_dir(&sub).unwrap();
        let fresh = home.join("ssh-claude-fresh-test");
        let _ = std::fs::remove_dir(&fresh);
        assert_eq!(start_dir(Some("~/ssh-claude-fresh-test"), some(&home)), some(&fresh), "a missing ~/folder is created");
        assert!(fresh.is_dir());
        std::fs::remove_dir(&fresh).unwrap();
        assert_eq!(start_dir(None, None), None);
    }
}

/// What the UI needs to label and offer shells: the OS default, the installed shells, and the OS name.
#[tauri::command]
pub fn shells() -> Value {
    json!({"default": shell::default_shell(), "list": shell::list_shells(), "os": std::env::consts::OS})
}

#[tauri::command]
pub fn pty_write(st: State<App>, id: u32, data: String) {
    if !st.hub.scope.visible_now(scope::Kind::Pty, id) {
        return;
    }
    if let Some(p) = st.ptys.lock().unwrap().get_mut(&id) {
        let _ = p.writer.write_all(data.as_bytes());
    }
}

#[tauri::command]
pub fn pty_resize(st: State<App>, id: u32, rows: u16, cols: u16) {
    if !st.hub.scope.visible_now(scope::Kind::Pty, id) {
        return;
    }
    let (rows, cols) = (rows.min(ssh::SIZE_MAX), cols.min(ssh::SIZE_MAX));
    if let Some(p) = st.ptys.lock().unwrap().get(&id) {
        let _ = p.master.resize(size(rows, cols));
        if let (Some(r), Some(c)) = (std::num::NonZeroU16::new(rows), std::num::NonZeroU16::new(cols)) {
            p.parser.lock().unwrap().screen_mut().set_size(r, c);
        }
    }
}

#[tauri::command]
pub fn pty_kill(st: State<App>, id: u32) {
    if !st.hub.scope.visible_now(scope::Kind::Pty, id) {
        return;
    }
    end_pty(&st, id);
}

/// Take terminal `id` out of the list and end its process (pty_kill, and a web user who is gone).
pub fn end_pty(st: &App, id: u32) {
    let p = st.ptys.lock().unwrap().remove(&id); // out of the list first: the waiting below must not hold up the other terminals
    if let Some(mut p) = p {
        // dropping the master also closes the pseudo console. On Unix, kill() reaps a child that quits on SIGHUP but not one it
        // then has to SIGKILL; wait so that one is not left a zombie until the app quits.
        if p.child.kill().is_ok() { let _ = p.child.wait(); }
    }
}

/// The terminals the asker may see, so a window can open the ones another window started.
#[tauri::command]
pub fn pty_list(st: State<App>) -> Value {
    let mut list: Vec<Value> = st.ptys.lock().unwrap().iter().filter(|(id, _)| st.hub.scope.visible_now(scope::Kind::Pty, **id)).map(|(id, p)| {
        let (rows, cols) = p.parser.lock().unwrap().screen().size();
        json!({"id": id, "command": p.command, "shell": p.shell, "rows": rows.get(), "cols": cols.get(), "dead": p.dead.load(Ordering::SeqCst), "owner": st.hub.scope.owner(scope::Kind::Pty, *id)})
    }).collect();
    list.sort_by_key(|v| v["id"].as_u64());
    Value::Array(list)
}

/// A terminal's screen as it is now, so a window that joins it starts from that and then follows the live output.
#[tauri::command]
pub fn pty_snapshot(st: State<App>, id: u32) -> Result<Value, String> {
    let gone = || "That terminal is gone.".to_string();
    if !st.hub.scope.visible_now(scope::Kind::Pty, id) {
        return Err(gone());
    }
    let ptys = st.ptys.lock().unwrap();
    let p = ptys.get(&id).ok_or_else(gone)?;
    let parser = p.parser.lock().unwrap();
    let screen = parser.screen();
    let (rows, cols) = screen.size();
    Ok(json!({"data": String::from_utf8_lossy(&screen.state_formatted().into_bytes()), "rows": rows.get(), "cols": cols.get()}))
}
