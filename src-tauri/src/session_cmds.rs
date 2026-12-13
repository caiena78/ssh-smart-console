// The SSH and serial session commands (one tab each), and the list of what is open.
#![allow(unused_imports)]
use super::*;
use base64::Engine as _;

// ---------- SSH sessions (one per tab) ----------

/// What a saved session adds to a plain SSH connection. Absent (an older page) means a direct connection with a password or key.
#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConnOpts {
    pub agent: bool,          // log in with the keys in the SSH agent
    pub jump: String,         // the name of a saved session to go through (ProxyJump); its address and login are read from config.json
    pub jump_password: String,
    pub term: String,         // the terminal type to ask the device for (default xterm-256color)
    pub forwards: String,     // local port forwards, one `listen:host:port` per line
    pub proxy: String,        // socks5://host:port or http://host:port, for the first hop
}

/// A saved session's login, the way `ssh_connect` would use it: its vault login, key file or agent. `password` is typed by the user.
fn saved_login(st: &App, s: &Value, password: String) -> Result<(String, ssh::Auth), String> {
    let text = |k: &str| s[k].as_str().unwrap_or("").to_string();
    let (user, auth) = resolve_login(st, &text("credential"), text("user"), &text("key"), password)?;
    Ok((user, if s["agent"] == true { ssh::Auth::Agent } else { auth }))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn ssh_connect(
    app: tauri::AppHandle, st: State<'_, App>,
    name: String, host: String, port: u16, user: String, key: String, password: String, credential: String,
    poff: String, pon: String, rows: u16, cols: u16, log: Option<log::Opts>, opts: Option<ConnOpts>,
) -> Result<Value, String> {
    let opts = opts.unwrap_or_default();
    let (user, auth) = resolve_login(&st, &credential, user, &key, password)?;
    let auth = if opts.agent { ssh::Auth::Agent } else { auth };
    let cfg = config_load(app.clone()).unwrap_or(Value::Null);
    let id = st.hub.alloc_id();
    let label = if name.trim().is_empty() { host.clone() } else { name.trim().to_string() };
    let (a1, a2, logs) = (app.clone(), app.clone(), st.logs.clone());
    let logs2 = logs.clone();
    // Host keys are checked unless the saved setting says false. Read here, not taken from the caller, so a web page cannot switch it off.
    let verify = cfg["settings"]["verifyHostKeys"] != false;
    let known = config_dir(&app)?.join("known_hosts.json");
    let host_keys = |h: &str, p: u16| verify.then(|| hostkeys::HostKeys { file: known.clone(), id: hostkeys::id(h, p) });
    let keys = host_keys(&host, port);
    // Keepalive: every 30 s unless the setting says otherwise (0 = off). A device that ignores them would be dropped after three misses.
    let secs = cfg["settings"]["keepalive"].as_u64().unwrap_or(30);
    let mut net = ssh::Net { keepalive: (secs > 0).then(|| Duration::from_secs(secs)), jump: None, term: Some(opts.term.trim().to_string()).filter(|t| !t.is_empty()), forwards: ssh::parse_forwards(&opts.forwards)?, proxy: crate::proxy::parse(&opts.proxy)? };
    if !opts.jump.trim().is_empty() {
        let j = cfg["sessions"].as_array().and_then(|l| l.iter().find(|s| s["name"] == opts.jump.trim() && is_ssh(s)))
            .ok_or_else(|| format!("The jump host \"{}\" is not a saved SSH session.", opts.jump))?;
        let (jport, (juser, jauth)) = (j["port"].as_str().and_then(|p| p.parse().ok()).or(j["port"].as_u64().map(|p| p as u16)).unwrap_or(22), saved_login(&st, j, opts.jump_password)?);
        let jhost = j["host"].as_str().unwrap_or("").to_string();
        net.jump = Some(ssh::Jump { keys: host_keys(&jhost, jport), host: jhost, port: jport, user: juser, auth: jauth });
    }
    // opened last, so a setting refused above leaves no log file held open
    let log_path = match &log { Some(o) => Some(start_log(&st, id, o, &label, &host)?), None => None };
    let s = ssh::Session::connect(
        &host, port, &user, auth, rows, cols, keys, net,
        feeder(a1, logs, id),
        move || { logs2.lock().unwrap().remove(&id); emit_all(&a2, "ssh-closed", json!({"id": id})); },
    )
    .await
    .map_err(|e| { st.logs.lock().unwrap().remove(&id); e.to_string() })?;
    let s = Arc::new(s);
    let name = st.hub.add(id, &label, format!("{user}@{host}:{port}"), s.clone(), (poff.trim().into(), pon.trim().into()));
    emit_all(&app, "ssh-opened", json!({"id": id, "name": name})); // every other window shows the new tab
    watch_health(app, id, &s);
    Ok(json!({"id": id, "name": name, "log": log_path}))
}

/// Read a session's TCP counters every few seconds for as long as it is open, and tell the windows when its link light or the numbers
/// behind it change ("ssh-health": yellow or not, and the hover text). Nothing for a serial console, which has no socket.
fn watch_health(app: tauri::AppHandle, id: u32, s: &Arc<ssh::Session>) {
    if s.probe().is_none() {
        return;
    }
    let (weak, started) = (Arc::downgrade(s), Instant::now());
    tokio::spawn(async move {
        let mut health = None;
        let mut last: Option<crate::netstat::Report> = None;
        loop {
            tokio::time::sleep(crate::netstat::TICK).await;
            // hold the session only for the reading, so closing the tab is never held up by this
            let Some(s) = weak.upgrade() else { break };
            let Some(probe) = s.probe().filter(|_| !s.is_closed()) else { break };
            let Some(c) = probe.read() else { break };
            let h = health.get_or_insert_with(|| crate::netstat::Health::new(probe.what.clone(), started));
            let r = h.update(Instant::now(), c);
            s.set_health(r.clone());
            drop((s, probe));
            if last.as_ref() != Some(&r) {
                emit_all(&app, "ssh-health", json!({"id": id, "warn": r.warn, "text": r.text}));
                last = Some(r);
            }
        }
    });
}

/// Forget the saved key of a host, after the user confirmed a changed key is expected (a replaced or reset device).
#[tauri::command]
pub fn ssh_forget_host_key(app: tauri::AppHandle, host: String, port: u16) -> Result<bool, String> {
    hostkeys::forget(&config_dir(&app)?.join("known_hosts.json"), &hostkeys::id(&host, port))
}

pub fn session(st: &App, id: u32) -> Option<Arc<ssh::Session>> {
    st.hub.get(id)
}

#[tauri::command]
pub async fn ssh_write(st: State<'_, App>, id: u32, data: String) -> Result<(), String> {
    if let Some(s) = session(&st, id) {
        s.send(&data).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Type a saved login's username or password into an open session, for the auto-login rules. The secret goes from the vault straight to the
/// device and never reaches the window. Admin only over the web: a lower role could otherwise aim a vault password at any session it can open.
#[tauri::command]
pub async fn ssh_send_login(st: State<'_, App>, id: u32, credential: String, field: String) -> Result<(), String> {
    let text = with_vault(&st, |v| {
        let c = v.content.credentials.iter().find(|c| c.id == credential).ok_or("That login is no longer in the vault.")?;
        match field.as_str() {
            "username" => Ok(c.username.clone()),
            "password" => Ok(c.password.clone()),
            _ => Err("The field must be username or password.".to_string()),
        }
    })?;
    let s = session(&st, id).ok_or("That session is gone.")?;
    if field == "password" {
        st.hub.add_secrets(vec![text.clone()]); // a device that echoes it (or a wrong prompt) must not show it to the AI
    }
    s.send(&text).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ssh_resize(st: State<'_, App>, id: u32, rows: u16, cols: u16) -> Result<(), String> {
    if let Some(s) = session(&st, id) {
        s.resize(rows, cols).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Open the log file for a new session (before it connects, so the login banner is saved too) and register it.
pub fn start_log(st: &App, id: u32, o: &log::Opts, name: &str, host: &str) -> Result<String, String> {
    let path = log::resolve(o, name, host, home_dir().as_deref(), &chrono::Local::now());
    let logger = log::Logger::open(&path, o).map_err(|e| format!("Could not open the log file {}: {e}", path.display()))?;
    st.logs.lock().unwrap().insert(id, logger);
    Ok(path.display().to_string())
}

/// The data callback for a session: sends it to the window and, if the session is being logged, to its file.
pub fn feeder(app: tauri::AppHandle, logs: Arc<Mutex<HashMap<u32, log::Logger>>>, id: u32) -> impl Fn(&[u8]) + Send + 'static {
    move |d: &[u8]| {
        emit_all(&app, "ssh-data", json!({"id": id, "data": base64::engine::general_purpose::STANDARD.encode(d)})); // base64: far smaller than a JSON number list
        let mut g = logs.lock().unwrap();
        if let Some(l) = g.get_mut(&id) {
            if let Err(e) = l.write(d) { // disk full, drive gone: stop logging and say so, the session itself carries on
                let path = l.path.display().to_string();
                g.remove(&id);
                emit_all(&app, "log-error", json!({"id": id, "error": format!("Logging to {path} stopped: {e}")}));
            }
        }
    }
}

/// Start saving an open session to a file (the tab menu's "Start logging").
#[tauri::command]
pub fn log_start(st: State<App>, id: u32, name: String, host: String, opts: log::Opts) -> Result<String, String> {
    if st.hub.get(id).is_none() {
        return Err("That session is not open.".into());
    }
    if st.logs.lock().unwrap().contains_key(&id) {
        return Err("This session is already being logged.".into());
    }
    let path = start_log(&st, id, &opts, &name, &host)?;
    if st.hub.get(id).is_none() { // closed while the file was opening: ssh_close has already cleared the logs, so this one would stay
        st.logs.lock().unwrap().remove(&id);
        return Err("That session is not open.".into());
    }
    Ok(path)
}

/// Stop saving a session to a file; the last unfinished line is written first.
#[tauri::command]
pub fn log_stop(st: State<App>, id: u32) -> Option<String> {
    if !st.hub.scope.visible_now(scope::Kind::Ssh, id) {
        return None;
    }
    st.logs.lock().unwrap().remove(&id).map(|l| l.path.display().to_string())
}

#[tauri::command]
pub fn ssh_close(app: tauri::AppHandle, st: State<App>, id: u32) {
    if !st.hub.scope.visible_now(scope::Kind::Ssh, id) {
        return; // not yours to close
    }
    st.hub.remove(id); // dropping the session closes the connection (or frees the serial port)
    st.logs.lock().unwrap().remove(&id); // finishes the log file; after the hub, so a log_start in between is caught by its re-check
    emit_all(&app, "ssh-closed", json!({"id": id}));
}

/// Rename an open tab. The AI addresses sessions by name, so the name changes there too. Returns the final name.
#[tauri::command]
pub fn ssh_rename(app: tauri::AppHandle, st: State<App>, id: u32, name: String) -> Result<String, String> {
    let name = st.hub.rename(id, &name)?;
    emit_all(&app, "ssh-renamed", json!({"id": id, "name": name}));
    Ok(name)
}

// ---------- serial consoles (the same tabs, screens and AI access as SSH) ----------

#[tauri::command]
pub fn serial_ports() -> Vec<Value> {
    serial::list_ports().into_iter().map(|(name, label)| json!({"name": name, "label": label})).collect()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn serial_connect(
    app: tauri::AppHandle, st: State<'_, App>,
    name: String, port: String, baud: u32, data_bits: u8, parity: String, stop_bits: u8, flow: String,
    poff: String, pon: String, rows: u16, cols: u16, log: Option<log::Opts>,
) -> Result<Value, String> {
    let port = port.trim().to_string();
    if port.is_empty() {
        return Err("Choose a serial port.".into());
    }
    let settings = serial::Settings { baud, data_bits, parity, stop_bits, flow };
    let id = st.hub.alloc_id();
    let label = if name.trim().is_empty() { port.clone() } else { name.trim().to_string() };
    let log_path = match &log { Some(o) => Some(start_log(&st, id, o, &label, &port)?), None => None };
    let (a1, a2, logs) = (app.clone(), app.clone(), st.logs.clone());
    let logs2 = logs.clone();
    let s = serial::open(
        &port, &settings, rows, cols,
        feeder(a1, logs, id), // same events as SSH: the UI treats both alike
        move || { logs2.lock().unwrap().remove(&id); emit_all(&a2, "ssh-closed", json!({"id": id})); },
    )
    .map_err(|e| { st.logs.lock().unwrap().remove(&id); e.to_string() })?;
    let name = st.hub.add(id, &label, format!("{port} {}", settings.framing()), Arc::new(s), (poff.trim().into(), pon.trim().into()));
    emit_all(&app, "ssh-opened", json!({"id": id, "name": name})); // every other window shows the new tab
    Ok(json!({"id": id, "name": name, "log": log_path}))
}

/// A telnet or raw TCP console: the same tab, screen and AI access as SSH. Telnet has no login of its own here: the device asks at its prompt.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn tcp_connect(
    app: tauri::AppHandle, st: State<'_, App>,
    name: String, host: String, port: u16, telnet: bool,
    poff: String, pon: String, rows: u16, cols: u16, log: Option<log::Opts>, term: Option<String>,
) -> Result<Value, String> {
    let host = host.trim().to_string();
    if host.is_empty() {
        return Err("Enter a host.".into());
    }
    let id = st.hub.alloc_id();
    let label = if name.trim().is_empty() { host.clone() } else { name.trim().to_string() };
    let log_path = match &log { Some(o) => Some(start_log(&st, id, o, &label, &host)?), None => None };
    let (a1, a2, logs) = (app.clone(), app.clone(), st.logs.clone());
    let logs2 = logs.clone();
    let h2 = host.clone();
    let s = tokio::task::spawn_blocking(move || tcp::open(&h2, port, telnet, term.as_deref().unwrap_or("").trim(), rows, cols, feeder(a1, logs, id),
        move || { logs2.lock().unwrap().remove(&id); emit_all(&a2, "ssh-closed", json!({"id": id})); }))
        .await.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| e.to_string()))
        .map_err(|e| { st.logs.lock().unwrap().remove(&id); e })?;
    let s = Arc::new(s);
    let name = st.hub.add(id, &label, format!("{host}:{port} {}", if telnet { "telnet" } else { "tcp" }), s.clone(), (poff.trim().into(), pon.trim().into()));
    emit_all(&app, "ssh-opened", json!({"id": id, "name": name}));
    watch_health(app.clone(), id, &s);
    Ok(json!({"id": id, "name": name, "log": log_path}))
}

/// Open another window of the app that takes over some open tabs (Move to a new window). The window gets the tabs' ids and their settings;
/// the sessions themselves stay where they are. Closing the window gives the tabs back to the main window. Desktop only.
#[tauri::command]
pub async fn window_open(app: tauri::AppHandle, st: State<'_, App>, ids: Vec<u32>, cfgs: Value) -> Result<String, String> {
    let label = format!("win-{}", st.next_remote.fetch_add(1, Ordering::SeqCst));
    let init = format!("window.__DETACHED = {};", json!({"label": label, "ids": ids, "cfgs": cfgs}));
    let win = tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("index.html".into()))
        .title("Smart SSH Console").inner_size(1100.0, 760.0).initialization_script(&init)
        .build().map_err(|e| e.to_string())?;
    let (a, l) = (app.clone(), label.clone());
    win.on_window_event(move |ev| {
        if matches!(ev, tauri::WindowEvent::Destroyed) {
            let _ = a.emit("tabs-returned", json!({"label": l})); // the main window shows its tabs again, as joined tabs
        }
    });
    Ok(label)
}

/// For the user's own "Send break" button. The AI has no tool for this.
#[tauri::command]
pub async fn serial_break(st: State<'_, App>, id: u32) -> Result<(), String> {
    let s = session(&st, id).ok_or("That session is gone.")?;
    s.send_break().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_active(st: State<App>, id: u32) {
    st.hub.set_active(id);
}

#[tauri::command]
pub fn set_pager(st: State<App>, id: u32, off: String, on: String) {
    st.hub.set_pager(id, off.trim().to_string(), on.trim().to_string());
}

#[tauri::command]
pub fn mcp_status(st: State<App>) -> u16 { // the port the AI server listens on, or 0 when it is not running
    if st.mcp_ready.load(Ordering::SeqCst) { MCP_PORT.load(Ordering::SeqCst) } else { 0 }
}


#[tauri::command]
pub fn ssh_list(st: State<App>) -> Value {
    Value::Array(st.hub.sessions_info())
}

/// The screen of a running session, so a second window (the desktop one or a browser) can join it.
#[tauri::command]
pub fn ssh_snapshot(st: State<App>, id: u32) -> Result<Value, String> {
    st.hub.snapshot(id).map(|(data, rows, cols)| json!({"data": data, "rows": rows, "cols": cols})).ok_or_else(|| "That session is gone.".to_string())
}
