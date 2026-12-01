// ssh-claude: SSH session tabs on top, VS Code-style terminals (PowerShell, an AI CLI, ...) below.
// The AI drives every SSH session through MCP (/mcp) or the `sshctl` helper (see mcp.rs).

// Release builds on Windows are a GUI program: double-clicking the exe must not open a console window behind it.
// (Debug builds keep the console, so `npm run dev` still shows log output.)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;
mod cli;
mod discovery;
mod lock;
mod log;
mod mcp;
mod netbox;
mod plugins;
mod policy;
mod prompt;
mod remote;
mod secrets;
mod serial;
mod shell;
mod ssh;
mod tftp;
mod vault;
mod web;

use portable_pty::{native_pty_system, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering}, Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

const PORT: u16 = 8765;

// Appended to Claude's system prompt by the "Claude" button (via --append-system-prompt-file).
const CLAUDE_PROMPT: &str = r#"You are running inside the user's ssh-claude app. The user has one or more live SSH sessions, usually to network devices such as Cisco switches, open as tabs in the app. You are connected to those same sessions through the MCP server named "ssh", which gives you three tools:
- ssh_list_sessions(): lists the open sessions (name, user@host:port, connected or disconnected, which tab is active). Call this first.
- ssh_send(text, session): types a command plus Enter into that session and returns everything it printed.
- ssh_read_screen(session): returns that session's current screen without typing anything.
Use them to inspect the devices and answer the user's questions. The user can see every command you run in the session's tab.

Rules:
- Always pass the session argument by name, so a command can never land on the wrong device. Never rely on the active-tab default when more than one session is open.
- The app turns each device's pager off before a command and restores it afterwards, so output is not paged. Do not send terminal length or paging commands yourself.
- The user's POLICY decides what you may send: a list of rules checked from the top down for every line (the first match wins), each one allow, confirm or block, with a default for anything no rule matches. Call app_control policy_get to read it, and avoid what it would refuse. Allowed commands run at once. A command that needs confirmation is not sent straight to the device: the app shows it to the user in a box where they can edit it and send it, or cancel; say plainly what you want to run and why before you call it, note it if the result says the user edited the command, and if they cancel accept that and ask what they want instead. A blocked command is refused outright and the error names the rule: do not retry it, rephrase it or look for another way around the rule; tell the user what you were trying to do and let them decide, since the policy is theirs to change (you cannot change it).
- Never run commands that change configuration, reload, or erase anything unless the user explicitly asked for it, and say which device and what you are about to change before you do it.
- Send read-only (show) commands one at a time and read each result before the next.
- For configuration or any other change, send the WHOLE set in one ssh_send_commands call (for example conf t, interface gi1/0/1, description test, end), so the user reviews every line at once in a single box and can edit them before they are sent. Never send configuration lines one at a time. Do not include terminal length, width or pager commands: the app handles paging, and they are invalid in configuration mode, so they are removed. If the result says a line was rejected, the rest were not sent; tell the user.
- If a tool reports that a session is disconnected or missing, tell the user.
- Some sessions are serial consoles: their entry shows a port such as COM3 or /dev/ttyUSB0 and line settings instead of user@host. A console can be sitting at a login prompt, a boot menu, or a bootloader such as ROMMON, where ordinary commands do nothing or do something unexpected. Read the screen first. Never type a username, password or boot command into a console on your own; ask the user. You cannot send a serial break; the user does that from the app.
- TFTP: the app has a built-in TFTP server for copying configs and code. It is OFF until the user turns it on, and you cannot turn it on or off; app_control tftp_status tells you whether it is on, its UDP port and folder, and which address each open session should use to reach this computer. Check it before you rely on it. When it is on and the user asks you to back up a config or load a file, send the device's own copy command with ssh_send (for example `copy running-config tftp://<address>/<name>` or `copy tftp://<address>/<name> flash:`), using a plain file name; the usual policy applies. When it is off, say so and ask the user to turn it on (View, TFTP server).
- If the MCP tools are unavailable, the shell commands `sshctl sessions`, `sshctl send --session <name> "<command>"` and `sshctl screen --session <name>` do the same thing.

You can also look at and change the app itself with the tool app_control(action, args), or `sshctl app <action> '<json args>'` from a shell. Start with action "status" or "sessions" to see what is saved. Actions that only look answer at once. Every change (open, close, add, edit, delete, apply_login, netbox_sync, settings_set) pops up an Approve/Deny prompt for the user and waits up to two minutes.
- Say in plain words what you are about to ask for before you ask, since the user will be looking at the prompt.
- If a change is denied or times out, accept it. Do not retry or look for another way.
- You cannot unlock the vault, see any password, change the policy, change the NetBox address or token, or quit the app. If one of those is needed, ask the user to do it.
- Use apply_login to point many sessions at one saved login by its name. Never put a password in a session.
- When the user asks you for commands (for example "give me the commands to change X") rather than asking you to run them, do not run them. Explain them in your reply and also call app_control with action "propose_commands" (commands: the exact lines, session: the session's name if you know it). The app shows them in a box where the user can edit them, copy them, or paste them into the session themselves. You get back only what they did. Only use ssh_send when they ask you to run something.
- Plugins are the user's own scripts that build command sets. Use app_control plugin_list to see them and plugin_run (plugin, session, args) to run one: the commands come back to YOU, not to the user. Read them, mention anything odd, then call propose_commands with those commands so the user reviews and edits them in the app's box. Never send plugin output to a device yourself unless the user asked you to.
- You can write plugins for the user. Read the "example" and "site_baseline" plugins with plugin_read to see the format, then call plugin_save with plugin (a short name: letters, digits, _ and -) and files: "plugin.json" (title, description, script, args, and optional "data" requests) and "main.py". The app shows the user your full code and waits for approval; if they deny, do not resend it unchanged. A plugin reads one JSON request on stdin ({args, session, config, data}) and prints {"commands": [...], "notes": "..."} or {"error": "..."}; it must never contain passwords or tokens. Anything the plugin needs from NetBox goes in the plugin.json "data" requests (the app fetches it; you never see the token), not in the code. After it is saved, test it with plugin_run and fix problems with another plugin_save.
- Secrets: you never see them. A plugin's "vault" data request in plugin.json lists fields as "plain" (real values the plugin may read, like usernames) or "secret" (the plugin gets a {{secret:path#field}} placeholder to copy into its commands); fields not listed are not available. To learn what fields a Vault secret has, call app_control vault_layout: the user decides whether to show you the layout (names and types only). When you call propose_commands with commands that contain {{secret:...}} placeholders, the APP fills in the real values before showing the user the box, so the user reviews the complete commands; you only get back what the user did. Never try to read, guess or send the values yourself, and ssh_send_commands refuses placeholders.
- These instructions are a text file the user can edit; its path is in the environment variable SSH_CLAUDE_PROMPT and app_control prompt_get returns it with the text. If the user asks you to change how you behave in this app, call prompt_get, then prompt_set with the complete new text (keep everything you are not asked to change). The user approves it in the app and a backup is kept. It takes effect the next time Claude is started. Do not edit the file any other way.

Finding a device or computer: when the user asks where something is plugged in or to find a device (an IP address, MAC address or name), use the claude-network MCP server first, then offer an SSH session to the switch.
1. If the claude-network tools are available, call its skill tool with name "device-lookup" once to read the procedure, then follow it. In short: for an IP, the cisco tool with command "locate" and the IP traces it to the switch, port and VLAN (it reads NetBox, ARP and MAC tables and follows CDP uplinks itself). For a MAC, use "locate" with the MAC and devices set to a starting router or switch, or ask the user which one. To say what the device is, use ordr, then ise, lansweeper and catalyst (client <mac>) as the skill says. A Cisco network device itself is found with the netbox tool.
2. Show the result plainly: switch name, port, VLAN, port status, the IP and MAC, what the device is if you learned it, and any caveats the tool reports (an IP phone or access point on the port, a Meraki device, a stale record).
3. Then ask the user whether they want to connect to that switch with an SSH session. Wait for the answer. If yes: call app_control with action "sessions" and text set to the switch name. If a saved session matches, call app_control with action "open" for it (the user approves in the app). If none matches, get its management IP with the netbox tool, tell the user, and offer to add a session with app_control add; ask which saved login to use and never ask for or type a password.
4. Once connected, offer to look at the port (for example show interfaces <port> status), and use the session by name.
5. If the claude-network tools are missing or fail (for example the user is off the network), say so and fall back to the open sessions: get the MAC with show ip arp on a gateway or core session the user has open (ask which one), run show mac address-table address <mac>, and if the port is an uplink, a trunk or a port-channel follow show cdp neighbors <port> detail to the next switch, up to about six hops. Report the same details and ask the same question.
Everything here is read-only. Never go through all the saved sessions."#;

struct Pty {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}
struct App {
    ptys: Mutex<HashMap<u32, Pty>>,
    next_pty: AtomicU32,
    hub: Arc<mcp::Hub>,
    logs: Arc<Mutex<HashMap<u32, log::Logger>>>, // sessions that are being saved to a file, by session id
    mcp_ready: Arc<AtomicBool>, // true once the AI-facing server is listening
    token: String,       // bearer token for the local AI server, given to the app's own terminals only
    mcp_cfg: String,     // path of the generated MCP config json, substituted for {mcp} in a terminal command
    prompt_path: Mutex<Option<String>>, // the prompt file the user chose (None = prompt.md in the config folder), substituted for {prompt}
    vault: Arc<Mutex<Option<vault::Unlocked>>>, // Some = unlocked; dropping it wipes the secrets from memory
    last_touch: Arc<Mutex<Instant>>,            // last vault use or user activity, for auto-lock
    idle_mins: Arc<AtomicU64>,                  // auto-lock after this many idle minutes; 0 = never
    hc: Arc<Mutex<Option<secrets::HcSession>>>, // the HashiCorp Vault sign-in (memory only)
    typed: Arc<Mutex<secrets::Typed>>,          // what the user typed into plugin password fields (memory only)
    policy: Mutex<policy::Policy>,               // the saved policy (the hub holds it compiled)
    policy_problem: Mutex<Option<String>>,       // why the saved policy file was not used, if so
    remotes: Mutex<HashMap<u32, RemoteEntry>>,   // open windows on other computers' sessions, by id
    discovery: discovery::Discovery,             // CDP/LLDP listener (off until the user starts it)
    next_remote: AtomicU32,
}

/// Tell the desktop window and every connected web page.
fn emit_all(app: &tauri::AppHandle, event: &str, payload: Value) {
    web::publish(event, &payload);
    let _ = app.emit(event, payload);
}

fn touch(st: &App) {
    *st.last_touch.lock().unwrap() = Instant::now();
}

/// Run `f` on the open vault, or fail with "locked". Counts as activity.
fn with_vault<T>(st: &App, f: impl FnOnce(&mut vault::Unlocked) -> Result<T, String>) -> Result<T, String> {
    let mut guard = st.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("The vault is locked.")?;
    touch(st);
    f(v)
}

/// Username and auth for a connection. A vault login, when chosen, overrides the typed username and password;
/// the secret never leaves this process.
fn resolve_login(st: &App, credential: &str, user: String, key: &str, password: String) -> Result<(String, ssh::Auth), String> {
    if credential.is_empty() {
        let auth = if key.is_empty() { ssh::Auth::Password(password) } else { ssh::Auth::Key { path: key.into(), passphrase: None } };
        return Ok((user, auth));
    }
    with_vault(st, |v| login_from(&v.content, credential, key))
}

/// What a vault login means for one connection. Sessions hold only the login's id, so this runs on every connect and
/// always sees the current username, password and passphrase: change the login once and every session using it follows.
fn login_from(content: &vault::Content, credential: &str, key: &str) -> Result<(String, ssh::Auth), String> {
    let c = content.credentials.iter().find(|c| c.id == credential).ok_or("That login is no longer in the vault.")?;
    let auth = if key.is_empty() {
        ssh::Auth::Password(c.password.clone())
    } else {
        ssh::Auth::Key { path: key.into(), passphrase: Some(c.passphrase.clone()).filter(|p| !p.is_empty()) }
    };
    Ok((c.username.clone(), auth))
}

#[cfg(test)]
mod login_tests {
    use super::*;

    fn cred(id: &str, user: &str, pw: &str, pass: &str) -> vault::Credential {
        vault::Credential { id: id.into(), name: "n".into(), username: user.into(), password: pw.into(), passphrase: pass.into(), notes: String::new() }
    }
    fn content(creds: Vec<vault::Credential>) -> vault::Content {
        vault::Content { credentials: creds, netbox: None, variables: vec![] }
    }
    fn password(a: &ssh::Auth) -> Option<&str> {
        if let ssh::Auth::Password(p) = a { Some(p) } else { None }
    }

    #[test]
    fn a_login_gives_its_username_and_password() {
        let c = content(vec![cred("a", "netadmin", "pw-1", "")]);
        let (user, auth) = login_from(&c, "a", "").unwrap();
        assert_eq!((user.as_str(), password(&auth)), ("netadmin", Some("pw-1")));
    }

    #[test]
    fn changing_the_login_once_changes_what_every_session_using_it_gets() {
        let mut c = content(vec![cred("shared", "netadmin", "old-password", ""), cred("other", "someone", "x", "")]);
        // Two different sessions use the same login; neither stores the password.
        let before: Vec<_> = (0..2).map(|_| login_from(&c, "shared", "").unwrap()).collect();
        assert!(before.iter().all(|(u, a)| u == "netadmin" && password(a) == Some("old-password")));
        // The user edits the login in the vault.
        c.credentials[0].password = "new-password".into();
        c.credentials[0].username = "renamed-admin".into();
        let after: Vec<_> = (0..2).map(|_| login_from(&c, "shared", "").unwrap()).collect();
        assert!(after.iter().all(|(u, a)| u == "renamed-admin" && password(a) == Some("new-password")), "every session follows the edit");
        // A session using a different login is untouched.
        let (u, a) = login_from(&c, "other", "").unwrap();
        assert_eq!((u.as_str(), password(&a)), ("someone", Some("x")));
    }

    #[test]
    fn a_key_file_uses_the_passphrase_and_not_the_password() {
        let c = content(vec![cred("k", "u", "pw", "key-passphrase"), cred("k2", "u", "pw", "")]);
        match login_from(&c, "k", "/keys/id_ed25519").unwrap().1 {
            ssh::Auth::Key { path, passphrase } => assert_eq!((path.as_str(), passphrase.as_deref()), ("/keys/id_ed25519", Some("key-passphrase"))),
            _ => panic!("a key path must select key authentication"),
        }
        match login_from(&c, "k2", "/keys/id").unwrap().1 {
            ssh::Auth::Key { passphrase, .. } => assert_eq!(passphrase, None, "an empty passphrase means none"),
            _ => panic!(),
        }
    }

    #[test]
    fn a_deleted_login_is_reported_not_guessed() {
        let c = content(vec![cred("a", "u", "pw", "")]);
        assert_eq!(login_from(&c, "gone", "").err().as_deref(), Some("That login is no longer in the vault."));
    }
}

fn config_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    match std::env::var("SSH_CLAUDE_CONFIG_DIR") { // lets a server (or a container) choose where everything is kept; cli.rs follows the same rule
        Ok(d) if !d.is_empty() => Ok(PathBuf::from(d)),
        _ => app.path().app_config_dir().map_err(|e| e.to_string()).inspect(|d| cli::adopt_old_dir(d)),
    }
}

/// A Windows release build has no console, so a command-line run would print nowhere: attach to the one it was started from.
#[cfg(windows)]
fn attach_console() {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(pid: u32) -> i32;
        fn SetStdHandle(which: u32, handle: *mut core::ffi::c_void) -> i32;
    }
    // SAFETY: plain Win32 calls with valid arguments; the opened console handles are kept for the life of the program.
    unsafe {
        if AttachConsole(u32::MAX) != 0 {
            for (which, name, write) in [(0xFFFF_FFF5u32, "CONOUT$", true), (0xFFFF_FFF4, "CONOUT$", true), (0xFFFF_FFF6, "CONIN$", false)] {
                if let Ok(f) = std::fs::OpenOptions::new().read(!write).write(write).open(name) {
                    SetStdHandle(which, f.as_raw_handle() as *mut _);
                    std::mem::forget(f);
                }
            }
        }
    }
}

/// Wait for Ctrl+C (or, on Unix, a termination signal): how a headless server is stopped.
async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn size(rows: u16, cols: u16) -> PtySize {
    PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }
}

// ---------- SSH sessions (one per tab) ----------

#[tauri::command]
async fn ssh_connect(
    app: tauri::AppHandle, st: State<'_, App>,
    name: String, host: String, port: u16, user: String, key: String, password: String, credential: String,
    poff: String, pon: String, rows: u16, cols: u16, log: Option<log::Opts>,
) -> Result<Value, String> {
    let (user, auth) = resolve_login(&st, &credential, user, &key, password)?;
    let id = st.hub.alloc_id();
    let label = if name.trim().is_empty() { host.clone() } else { name.trim().to_string() };
    let log_path = match &log { Some(o) => Some(start_log(&st, id, o, &label, &host)?), None => None };
    let (a1, a2, logs) = (app.clone(), app.clone(), st.logs.clone());
    let logs2 = logs.clone();
    // shortcut: raw bytes go to the UI as a JSON number array; fine for a PoC, switch to a binary channel if slow.
    let s = ssh::Session::connect(
        &host, port, &user, auth, rows, cols,
        feeder(a1, logs, id),
        move || { logs2.lock().unwrap().remove(&id); emit_all(&a2, "ssh-closed", json!({"id": id})); },
    )
    .await
    .map_err(|e| { st.logs.lock().unwrap().remove(&id); e.to_string() })?;
    let name = st.hub.add(id, &label, format!("{user}@{host}:{port}"), Arc::new(s), (poff.trim().into(), pon.trim().into()));
    emit_all(&app, "ssh-opened", json!({"id": id, "name": name})); // every other window shows the new tab
    Ok(json!({"id": id, "name": name, "log": log_path}))
}

fn session(st: &App, id: u32) -> Option<Arc<ssh::Session>> {
    st.hub.get(id)
}

#[tauri::command]
async fn ssh_write(st: State<'_, App>, id: u32, data: String) -> Result<(), String> {
    if let Some(s) = session(&st, id) {
        s.send(&data).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn ssh_resize(st: State<'_, App>, id: u32, rows: u16, cols: u16) -> Result<(), String> {
    if let Some(s) = session(&st, id) {
        s.resize(rows, cols).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Open the log file for a new session (before it connects, so the login banner is saved too) and register it.
fn start_log(st: &App, id: u32, o: &log::Opts, name: &str, host: &str) -> Result<String, String> {
    let path = log::resolve(o, name, host, home_dir().as_deref(), &chrono::Local::now());
    let logger = log::Logger::open(&path, o).map_err(|e| format!("Could not open the log file {}: {e}", path.display()))?;
    st.logs.lock().unwrap().insert(id, logger);
    Ok(path.display().to_string())
}

/// The data callback for a session: sends it to the window and, if the session is being logged, to its file.
fn feeder(app: tauri::AppHandle, logs: Arc<Mutex<HashMap<u32, log::Logger>>>, id: u32) -> impl Fn(&[u8]) + Send + 'static {
    move |d: &[u8]| {
        emit_all(&app, "ssh-data", json!({"id": id, "data": d}));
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
fn log_start(st: State<App>, id: u32, name: String, host: String, opts: log::Opts) -> Result<String, String> {
    if st.hub.get(id).is_none() {
        return Err("That session is not open.".into());
    }
    if st.logs.lock().unwrap().contains_key(&id) {
        return Err("This session is already being logged.".into());
    }
    start_log(&st, id, &opts, &name, &host)
}

/// Stop saving a session to a file; the last unfinished line is written first.
#[tauri::command]
fn log_stop(st: State<App>, id: u32) -> Option<String> {
    st.logs.lock().unwrap().remove(&id).map(|l| l.path.display().to_string())
}

#[tauri::command]
fn ssh_close(app: tauri::AppHandle, st: State<App>, id: u32) {
    st.logs.lock().unwrap().remove(&id); // finishes the log file
    st.hub.remove(id); // dropping the session closes the connection (or frees the serial port)
    emit_all(&app, "ssh-closed", json!({"id": id}));
}

/// Rename an open tab. The AI addresses sessions by name, so the name changes there too. Returns the final name.
#[tauri::command]
fn ssh_rename(app: tauri::AppHandle, st: State<App>, id: u32, name: String) -> Result<String, String> {
    let name = st.hub.rename(id, &name)?;
    emit_all(&app, "ssh-renamed", json!({"id": id, "name": name}));
    Ok(name)
}

// ---------- serial consoles (the same tabs, screens and AI access as SSH) ----------

#[tauri::command]
fn serial_ports() -> Vec<Value> {
    serial::list_ports().into_iter().map(|(name, label)| json!({"name": name, "label": label})).collect()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn serial_connect(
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

/// For the user's own "Send break" button. The AI has no tool for this.
#[tauri::command]
async fn serial_break(st: State<'_, App>, id: u32) -> Result<(), String> {
    let s = session(&st, id).ok_or("That session is gone.")?;
    s.send_break().await.map_err(|e| e.to_string())
}

#[tauri::command]
fn set_active(st: State<App>, id: u32) {
    st.hub.set_active(id);
}

#[tauri::command]
fn set_pager(st: State<App>, id: u32, off: String, on: String) {
    st.hub.set_pager(id, off.trim().to_string(), on.trim().to_string());
}

#[tauri::command]
fn mcp_status(st: State<App>) -> bool {
    st.mcp_ready.load(Ordering::SeqCst)
}

/// The policy file, next to the other settings.
fn policy_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(config_dir(app)?.join("policy.json"))
}

/// Read the saved policy. No file means the built-in review policy; a file that cannot be used is reported and the built-in one is used.
fn load_policy(app: &tauri::AppHandle) -> (policy::Policy, Option<String>) {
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
fn policy_get(st: State<App>) -> Value {
    let mut v = serde_json::to_value(&*st.policy.lock().unwrap()).unwrap_or(Value::Null);
    v["problem"] = json!(st.policy_problem.lock().unwrap().clone());
    v
}

/// Save a new policy (the whole list, in order). Refused if a pattern is wrong, or if the policy was changed elsewhere since it was read.
#[tauri::command]
fn policy_set(app: tauri::AppHandle, st: State<App>, policy: Value) -> Result<Value, String> {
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
fn policy_test(st: State<App>, text: String, source: String, policy: Option<Value>) -> Result<Value, String> {
    let source = policy::Source::parse(&source).ok_or("The source is ai or plugin.")?;
    let lines: Vec<String> = text.replace('\r', "\n").split('\n').map(|l| l.trim().to_string()).collect();
    // a draft being edited can be tried before it is saved
    let engine = match policy {
        Some(v) if v.is_object() => Arc::new(serde_json::from_value::<policy::Policy>(v).map_err(|e| format!("That is not a policy: {e}"))?.compile()?),
        _ => st.hub.policy(),
    };
    Ok(engine.json(&engine.evaluate_set(&lines, source)))
}

/// The enabled rules in plain words, for the AI (app_control policy_get): so it can avoid asking for what would be refused.
#[tauri::command]
fn policy_summary(st: State<App>) -> Value {
    st.hub.policy().summary()
}

/// One of the starting policies (review, readonly, readwrite), for the window to load into the editor. Nothing is saved.
#[tauri::command]
fn policy_preset(name: String) -> Result<Value, String> {
    serde_json::to_value(policy::Policy::preset(&name).ok_or("The presets are review, readonly and readwrite.")?).map_err(|e| e.to_string())
}

#[tauri::command]
fn config_load(app: tauri::AppHandle) -> Result<Value, String> {
    match std::fs::read(config_dir(&app)?.join("config.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("config.json is damaged: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn config_save(app: tauri::AppHandle, config: Value) -> Result<u64, String> {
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
async fn export_sessions(app: tauri::AppHandle, sessions: Value) -> Result<bool, String> {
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
async fn import_sessions(app: tauri::AppHandle) -> Result<Value, String> {
    let Some(file) = app.dialog().file().add_filter("JSON", &["json"]).blocking_pick_file() else {
        return Ok(Value::Null);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| format!("That file is not valid JSON: {e}"))
}

#[tauri::command]
fn quit(app: tauri::AppHandle) {
    app.exit(0);
}

// ---------- vault ----------

#[tauri::command]
fn vault_status(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    Ok(json!({"exists": config_dir(&app)?.join("vault.json").exists(), "unlocked": st.vault.lock().unwrap().is_some()}))
}

const SHORT_PASSWORD: &str = "Use at least 12 characters. Four or five random words work well.";

// Async so the (deliberately slow) key derivation does not freeze the window.
#[tauri::command]
async fn vault_create(app: tauri::AppHandle, st: State<'_, App>, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    if password.chars().count() < 12 {
        return Err(SHORT_PASSWORD.into());
    }
    let v = vault::create(&config_dir(&app)?.join("vault.json"), &password, vault::DEFAULT_COST)?;
    *st.vault.lock().unwrap() = Some(v);
    touch(&st);
    Ok(())
}

#[tauri::command]
async fn vault_unlock(app: tauri::AppHandle, st: State<'_, App>, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    let v = vault::unlock(&config_dir(&app)?.join("vault.json"), &password)?;
    *st.vault.lock().unwrap() = Some(v);
    touch(&st);
    Ok(())
}

#[tauri::command]
fn vault_lock(st: State<App>) {
    *st.vault.lock().unwrap() = None; // dropping wipes the secrets
}

#[tauri::command]
async fn vault_change_password(app: tauri::AppHandle, st: State<'_, App>, old: String, new: String) -> Result<(), String> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    if new.chars().count() < 12 {
        return Err(SHORT_PASSWORD.into());
    }
    vault::unlock(&config_dir(&app)?.join("vault.json"), &old).map_err(|_| "The current password is wrong.".to_string())?;
    with_vault(&st, |v| v.change_password(&new))
}

/// The UI only ever sees names and usernames, never a password.
#[tauri::command]
fn vault_list(st: State<App>) -> Result<Vec<Value>, String> {
    with_vault(&st, |v| {
        Ok(v.content.credentials.iter().map(|c| json!({
            "id": c.id, "name": c.name, "username": c.username, "notes": c.notes,
            "hasPassword": !c.password.is_empty(), "hasPassphrase": !c.passphrase.is_empty(),
        })).collect())
    })
}

#[derive(serde::Deserialize)]
struct CredIn {
    id: Option<String>,
    name: String,
    username: String,
    password: Option<String>,   // None = keep the stored one
    passphrase: Option<String>, // None = keep the stored one
    #[serde(default)]
    notes: String,
}

#[tauri::command]
fn vault_save_credential(st: State<App>, cred: CredIn) -> Result<String, String> {
    if cred.name.trim().is_empty() || cred.username.trim().is_empty() {
        return Err("Enter a name and a username.".into());
    }
    with_vault(&st, |v| {
        let id = cred.id.clone().unwrap_or_else(vault::new_id);
        match v.content.credentials.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.name = cred.name.trim().into();
                c.username = cred.username.trim().into();
                if let Some(p) = cred.password { c.password = p; }
                if let Some(p) = cred.passphrase { c.passphrase = p; }
                c.notes = cred.notes;
            }
            None => v.content.credentials.push(vault::Credential {
                id: id.clone(), name: cred.name.trim().into(), username: cred.username.trim().into(),
                password: cred.password.unwrap_or_default(), passphrase: cred.passphrase.unwrap_or_default(), notes: cred.notes,
            }),
        }
        v.save()?;
        Ok(id)
    })
}

#[tauri::command]
fn vault_delete_credential(st: State<App>, id: String) -> Result<(), String> {
    with_vault(&st, |v| {
        v.content.credentials.retain(|c| c.id != id);
        v.save()
    })
}

/// For the user's own "show" and "copy" buttons. Nothing the AI can call ever reaches this.
#[tauri::command]
fn vault_reveal(st: State<App>, id: String, field: String) -> Result<String, String> {
    with_vault(&st, |v| {
        let c = v.content.credentials.iter().find(|c| c.id == id).ok_or("That login is not in the vault.")?;
        match field.as_str() {
            "password" => Ok(c.password.clone()),
            "passphrase" => Ok(c.passphrase.clone()),
            _ => Err("Unknown field.".into()),
        }
    })
}

#[tauri::command]
fn vault_netbox_get(st: State<App>) -> Result<Value, String> {
    with_vault(&st, |v| {
        Ok(match &v.content.netbox {
            Some(n) => json!({"url": n.url, "hasToken": !n.token.is_empty()}),
            None => json!({"url": "", "hasToken": false}),
        })
    })
}

/// An empty URL removes the entry. `token` None keeps the stored token; the token is never sent back to the UI.
#[tauri::command]
fn vault_netbox_set(st: State<App>, url: String, token: Option<String>) -> Result<(), String> {
    with_vault(&st, |v| {
        let url = url.trim().trim_end_matches('/').to_string();
        if url.is_empty() {
            v.content.netbox = None;
        } else {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err("The NetBox address must start with https://".into());
            }
            let old = v.content.netbox.take();
            let token = token.filter(|t| !t.is_empty()).or_else(|| old.as_ref().map(|n| n.token.clone())).unwrap_or_default();
            v.content.netbox = Some(vault::NetBox { url, token });
        }
        v.save()
    })
}

// ---------- NetBox (read-only; the address and token come from the vault and never reach the window) ----------

fn netbox_conn(st: &App) -> Result<netbox::Conn, String> {
    with_vault(st, |v| {
        let n = v.content.netbox.as_ref().ok_or("Add your NetBox address and token first, on the Connection tab.")?;
        if n.token.is_empty() {
            return Err("Add your NetBox API token first, on the Connection tab.".into());
        }
        Ok(netbox::Conn { url: n.url.clone(), token: n.token.clone() })
    })
}

/// "Test connection": NetBox's version, which proves the address and the token both work.
#[tauri::command]
async fn netbox_test(st: State<'_, App>) -> Result<String, String> {
    let conn = netbox_conn(&st)?;
    tauri::async_runtime::spawn_blocking(move || netbox::version(&conn)).await.map_err(|e| e.to_string())?
}

/// The inventory as flat records. Filtering, templating and the comparison with saved sessions happen in the window,
/// so editing a rule updates the preview at once without asking NetBox again.
#[tauri::command]
async fn netbox_fetch(st: State<'_, App>, query: String, include_vms: bool, vm_query: String) -> Result<Value, String> {
    let conn = netbox_conn(&st)?;
    tauri::async_runtime::spawn_blocking(move || netbox::fetch(&conn, &query, include_vms, &vm_query)).await.map_err(|e| e.to_string())?
}

// ---------- plugins (Python scripts in <config>/plugins; see plugins.rs) ----------

fn plugin_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let d = config_dir(app)?.join("plugins");
    let _ = std::fs::create_dir_all(&d);
    Ok(d)
}

#[tauri::command]
fn plugin_list(app: tauri::AppHandle) -> Result<Value, String> {
    Ok(plugins::list(&plugin_dir(&app)?))
}

/// Runs one plugin for one session. Its manifest's data requests are fetched here (the NetBox token and every vault secret
/// stay in this process; a plugin gets placeholders for secrets, see secrets.rs).
#[tauri::command]
async fn plugin_run(app: tauri::AppHandle, st: State<'_, App>, name: String, args: Value, session: String, host: String, kv: Option<String>,
                    answers: Option<Value>, secrets: Option<Value>, into_args: Option<bool>) -> Result<Value, String> {
    let dir = plugin_dir(&app)?;
    let spec = plugins::data_spec(&dir, &name)?;
    let conn = if spec.iter().any(|e| e["source"] == "netbox") {
        Some(netbox_conn(&st).map_err(|e| format!("Plugin {name} reads NetBox: {e}"))?)
    } else { None };
    let (hc, vault, kv, typed, hub) = (st.hc.clone(), st.vault.clone(), kv.unwrap_or_else(|| "secret".into()), st.typed.clone(), st.hub.clone());
    tauri::async_runtime::spawn_blocking(move || {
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
                Ok(secrets::shape(&secret_doc(&hc, &vault, &kv, path)?.0, path, e))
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
    }).await.map_err(|e| e.to_string())?
}

/// The files of a plugin (so the AI can base a change on them).
#[tauri::command]
fn plugin_read(app: tauri::AppHandle, name: String) -> Result<Value, String> {
    plugins::read(&plugin_dir(&app)?, &name)
}

/// Create or replace a plugin. The window only calls this after the user approved the code.
#[tauri::command]
fn plugin_write(app: tauri::AppHandle, name: String, files: serde_json::Map<String, Value>) -> Result<String, String> {
    plugins::write(&plugin_dir(&app)?, &name, &files)
}

#[tauri::command]
fn plugin_remove(app: tauri::AppHandle, name: String) -> Result<String, String> {
    plugins::remove(&plugin_dir(&app)?, &name)
}

// ---------- remote servers (see remote.rs): another computer's sessions, in a window of their own ----------

struct RemoteEntry {
    conn: Arc<remote::Conn>,
    stop: tokio::sync::watch::Sender<bool>,
}

const REMOTE_SHIM: &str = include_str!("../web/remote-shim.js");

/// The certificate a server presents, for the first look before it is trusted. Sends nothing to the server.
#[tauri::command]
async fn remote_probe(host: String, port: u16) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || remote::probe(host.trim(), port)).await.map_err(|e| e.to_string())?
}

/// Sign in to a server (its password comes from this app's vault; only a server with the confirmed certificate is trusted) and open a
/// window with the normal UI whose calls and events go to that server.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn remote_open(app: tauri::AppHandle, st: State<'_, App>, name: String, host: String, port: u16, user: String, credential: String, fingerprint: String) -> Result<Value, String> {
    let (login_user, password) = with_vault(&st, |v| {
        let c = v.content.credentials.iter().find(|c| c.id == credential).ok_or("That saved login is gone. Edit the server and enter its password again.")?;
        Ok((c.username.clone(), Zeroizing::new(c.password.clone())))
    })?;
    let user = if user.trim().is_empty() { login_user } else { user.trim().to_string() };
    let host = host.trim().to_string();
    let conn = Arc::new(tauri::async_runtime::spawn_blocking(move || remote::connect(&host, port, &fingerprint, &user, &password)).await.map_err(|e| e.to_string())??);
    let id = st.next_remote.fetch_add(1, Ordering::SeqCst);
    let label = format!("remote-{id}");
    let shim = REMOTE_SHIM.replace("/*CONFIG*/null", &json!({"id": id, "user": conn.user, "role": conn.role(), "name": name}).to_string());
    let win = tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("index.html".into()))
        .title(format!("{name} (remote) - Smart SSH Console")).inner_size(1400.0, 900.0).initialization_script(&shim)
        .build().map_err(|e| e.to_string())?;
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let (a, l) = (app.clone(), label.clone());
    tauri::async_runtime::spawn(remote::follow(conn.clone(), move |event, payload| {
        let _ = a.emit_to(l.as_str(), "remote-event", json!({"event": event, "payload": payload}));
    }, stop_rx));
    st.remotes.lock().unwrap().insert(id, RemoteEntry { conn, stop });
    let a = app.clone();
    win.on_window_event(move |ev| {
        if matches!(ev, tauri::WindowEvent::Destroyed) { // closing the window ends the connection; the server's sessions keep running
            if let Some(e) = a.state::<App>().remotes.lock().unwrap().remove(&id) {
                let _ = e.stop.send(true);
            }
        }
    });
    Ok(json!({"id": id, "label": label}))
}

/// One call from a remote window, sent to its server.
#[tauri::command]
async fn remote_invoke(st: State<'_, App>, id: u32, cmd: String, args: Value) -> Result<Value, String> {
    let conn = st.remotes.lock().unwrap().get(&id).map(|r| r.conn.clone()).ok_or("This connection is closed.")?;
    tauri::async_runtime::spawn_blocking(move || conn.invoke(&cmd, args)).await.map_err(|e| e.to_string())?
}

// ---------- the web interface (see web.rs): the same commands, behind a sign-in and a role check ----------

macro_rules! arg {
    ($a:expr, $k:literal) => {
        serde_json::from_value($a.get($k).cloned().unwrap_or(Value::Null)).map_err(|e| format!("Bad argument {}: {e}", $k))?
    };
}

fn jv<T: serde::Serialize>(v: T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

/// Run one command for a web client. web.rs has already checked the caller's role against required_role(); a command named
/// there but missing here simply fails. Arguments use the names the page sends (camelCase, as the desktop window sends them).
/// Is this connection one of the saved sessions in `cfg` (the saved config)? The host, port, user, saved login and key file must all match.
fn is_saved_session(cfg: &Value, cmd: &str, a: &Value) -> bool {
    let text = |v: &Value| match v { Value::String(s) => s.trim().to_string(), Value::Number(n) => n.to_string(), _ => String::new() };
    let port = |v: &Value| Some(text(v)).filter(|p| !p.is_empty()).unwrap_or_else(|| "22".into());
    cfg["sessions"].as_array().is_some_and(|list| list.iter().any(|s| {
        if cmd == "serial_connect" {
            return s["type"] == "serial" && !text(&a["port"]).is_empty() && text(&s["port"]) == text(&a["port"]);
        }
        s["type"] != "serial" && !text(&a["host"]).is_empty() && text(&s["host"]) == text(&a["host"]) && port(&s["port"]) == port(&a["port"])
            && text(&s["user"]) == text(&a["user"]) && text(&s["credential"]) == text(&a["credential"]) && text(&s["key"]) == text(&a["key"])
    }))
}

/// An operator may only open sessions an admin has saved. Otherwise they could reach any address from this computer, with any saved login.
fn saved_session_allows(app: &tauri::AppHandle, cmd: &str, a: &Value) -> Result<(), String> {
    if is_saved_session(&config_load(app.clone())?, cmd, a) { Ok(()) } else { Err("Operators can only open sessions an admin has saved. Ask an admin to save this one.".into()) }
}

async fn web_dispatch(app: tauri::AppHandle, cmd: &str, a: Value, role: web::Role) -> Result<Value, String> {
    if matches!(cmd, "ssh_connect" | "serial_connect") && role < web::Role::Admin {
        saved_session_allows(&app, cmd, &a)?;
    }
    let st = app.state::<App>();
    match cmd {
        "ssh_list" => jv(ssh_list(st)),
        "ssh_snapshot" => ssh_snapshot(st, arg!(a, "id")),
        "ssh_connect" => jv(ssh_connect(app.clone(), st, arg!(a, "name"), arg!(a, "host"), arg!(a, "port"), arg!(a, "user"), arg!(a, "key"), arg!(a, "password"),
            arg!(a, "credential"), arg!(a, "poff"), arg!(a, "pon"), arg!(a, "rows"), arg!(a, "cols"), arg!(a, "log")).await?),
        "serial_connect" => jv(serial_connect(app.clone(), st, arg!(a, "name"), arg!(a, "port"), arg!(a, "baud"), arg!(a, "dataBits"), arg!(a, "parity"), arg!(a, "stopBits"),
            arg!(a, "flow"), arg!(a, "poff"), arg!(a, "pon"), arg!(a, "rows"), arg!(a, "cols"), arg!(a, "log")).await?),
        "serial_ports" => jv(serial_ports()),
        "serial_break" => jv(serial_break(st, arg!(a, "id")).await?),
        "ssh_write" => jv(ssh_write(st, arg!(a, "id"), arg!(a, "data")).await?),
        "ssh_resize" => jv(ssh_resize(st, arg!(a, "id"), arg!(a, "rows"), arg!(a, "cols")).await?),
        "ssh_close" => { ssh_close(app.clone(), st, arg!(a, "id")); Ok(Value::Null) }
        "ssh_rename" => jv(ssh_rename(app.clone(), st, arg!(a, "id"), arg!(a, "name"))?),
        "log_start" => jv(log_start(st, arg!(a, "id"), arg!(a, "name"), arg!(a, "host"), arg!(a, "opts"))?),
        "log_stop" => jv(log_stop(st, arg!(a, "id"))),
        "set_active" => { set_active(st, arg!(a, "id")); Ok(Value::Null) }
        "set_pager" => { set_pager(st, arg!(a, "id"), arg!(a, "off"), arg!(a, "on")); Ok(Value::Null) }
        "mcp_status" => jv(mcp_status(st)),
        "policy_get" => Ok(policy_get(st)),
        "policy_set" => policy_set(app.clone(), st, arg!(a, "policy")),
        "policy_test" => policy_test(st, arg!(a, "text"), arg!(a, "source"), arg!(a, "policy")),
        "policy_summary" => Ok(policy_summary(st)),
        "policy_preset" => policy_preset(arg!(a, "name")),
        "set_app_control" => { set_app_control(st, arg!(a, "on")); Ok(Value::Null) }
        "app_reply" => { app_reply(st, arg!(a, "id"), arg!(a, "ok"), arg!(a, "value")); Ok(Value::Null) }
        "config_load" => config_load(app.clone()),
        "config_save" => jv(config_save(app.clone(), arg!(a, "config"))?),
        "vault_status" => vault_status(app.clone(), st),
        "vault_create" => jv(vault_create(app.clone(), st, arg!(a, "password")).await?),
        "vault_unlock" => jv(vault_unlock(app.clone(), st, arg!(a, "password")).await?),
        "vault_lock" => { vault_lock(st); Ok(Value::Null) }
        "vault_change_password" => jv(vault_change_password(app.clone(), st, arg!(a, "old"), arg!(a, "new")).await?),
        "vault_list" => jv(vault_list(st)?),
        "vault_save_credential" => jv(vault_save_credential(st, arg!(a, "cred"))?),
        "vault_delete_credential" => jv(vault_delete_credential(st, arg!(a, "id"))?),
        "vault_reveal" => jv(vault_reveal(st, arg!(a, "id"), arg!(a, "field"))?),
        "vault_netbox_get" => vault_netbox_get(st),
        "vault_netbox_set" => jv(vault_netbox_set(st, arg!(a, "url"), arg!(a, "token"))?),
        "vault_set_idle" => { vault_set_idle(st, arg!(a, "minutes")); Ok(Value::Null) }
        "vault_touch" => { vault_touch(st); Ok(Value::Null) }
        "netbox_test" => jv(netbox_test(st).await?),
        "netbox_fetch" => netbox_fetch(st, arg!(a, "query"), arg!(a, "includeVms"), arg!(a, "vmQuery")).await,
        "plugin_list" => plugin_list(app.clone()),
        "plugin_run" => plugin_run(app.clone(), st, arg!(a, "name"), arg!(a, "args"), arg!(a, "session"), arg!(a, "host"), arg!(a, "kv"), arg!(a, "answers"), arg!(a, "secrets"), arg!(a, "intoArgs")).await,
        "plugin_read" => plugin_read(app.clone(), arg!(a, "name")),
        "plugin_write" => jv(plugin_write(app.clone(), arg!(a, "name"), arg!(a, "files"))?),
        "plugin_remove" => jv(plugin_remove(app.clone(), arg!(a, "name"))?),
        "hc_defaults" => Ok(hc_defaults()),
        "hc_status" => Ok(hc_status(st)),
        "hc_login" => hc_login(st, arg!(a, "addr"), arg!(a, "namespace"), arg!(a, "mount"), arg!(a, "role"), arg!(a, "browser")).await,
        "hc_use_cli" => hc_use_cli(st, arg!(a, "addr"), arg!(a, "namespace")).await,
        "hc_logout" => jv(hc_logout(st).await?),
        "secret_resolve" => secret_resolve(st, arg!(a, "text"), arg!(a, "allowed"), arg!(a, "kv")).await,
        "secret_list" => secret_list(st),
        "secret_set" => jv(secret_set(st, arg!(a, "path"), arg!(a, "json"))?),
        "secret_delete" => jv(secret_delete(st, arg!(a, "path"))?),
        "secret_sync" => jv(secret_sync(st, arg!(a, "kv"), arg!(a, "paths")).await?),
        "secret_layout" => secret_layout(st, arg!(a, "kv"), arg!(a, "paths")).await,
        "prompt_info" => prompt_info(app.clone(), st, arg!(a, "path")),
        "prompt_use_default" => prompt_use_default(app.clone(), st),
        "prompt_reset" => prompt_reset(app.clone(), st),
        "prompt_read" => prompt_read(app.clone(), st),
        "prompt_write" => prompt_write(app.clone(), st, arg!(a, "text")),
        "pty_start" => jv(pty_start(app.clone(), st, arg!(a, "rows"), arg!(a, "cols"), arg!(a, "command"), arg!(a, "shell"), arg!(a, "dir"))?),
        "pty_write" => { pty_write(st, arg!(a, "id"), arg!(a, "data")); Ok(Value::Null) }
        "pty_resize" => { pty_resize(st, arg!(a, "id"), arg!(a, "rows"), arg!(a, "cols")); Ok(Value::Null) }
        "pty_kill" => { pty_kill(st, arg!(a, "id")); Ok(Value::Null) }
        "shells" => Ok(shells()),
        "app_info" => Ok(app_info()),
        other => Err(format!("The web interface has no command {other:?}.")),
    }
}

struct WebBackend(tauri::AppHandle);

impl web::Backend for WebBackend {
    fn invoke(&self, cmd: &str, args: Value, role: web::Role) -> web::Fut {
        let (app, cmd) = (self.0.clone(), cmd.to_string());
        Box::pin(async move { web_dispatch(app, &cmd, args, role).await })
    }

    fn asset(&self, path: &str) -> Option<(Vec<u8>, String)> {
        let r = self.0.asset_resolver();
        r.get(path.to_string()).or_else(|| r.get(format!("/{path}"))).map(|a| (a.bytes.to_vec(), a.mime_type))
    }
}

#[tauri::command]
fn ssh_list(st: State<App>) -> Value {
    Value::Array(st.hub.sessions_info())
}

/// The screen of a running session, so a second window (the desktop one or a browser) can join it.
#[tauri::command]
fn ssh_snapshot(st: State<App>, id: u32) -> Result<Value, String> {
    st.hub.snapshot(id).map(|(data, rows, cols)| json!({"data": data, "rows": rows, "cols": cols})).ok_or_else(|| "That session is gone.".to_string())
}

// The settings of the web interface: only the desktop window can reach these (they are not in web_dispatch, so no web user can
// turn it off, widen who may connect, or create users through them).

#[tauri::command]
fn web_status(web: State<Arc<web::Web>>) -> Value {
    web.status()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn web_configure(web: State<'_, Arc<web::Web>>, enabled: bool, bind: String, port: u16, open: bool, allow: Vec<String>,
                       admin_name: Option<String>, admin_password: Option<String>) -> Result<Value, String> {
    let first = match (admin_name, admin_password) { (Some(n), Some(p)) if !n.trim().is_empty() => Some((n.trim().to_string(), p)), _ => None };
    web.configure(web::Settings { enabled, bind, port, open, allow }, first).await?;
    Ok(web.status())
}

#[tauri::command]
fn web_users_list(web: State<Arc<web::Web>>) -> Value {
    web.users_list()
}

#[tauri::command]
fn web_users_add(web: State<Arc<web::Web>>, name: String, password: String, role: String) -> Result<(), String> {
    web.users_add(&name, &password, web::Role::parse(&role).ok_or("The role must be admin, operator or viewer.")?)
}

#[tauri::command]
fn web_users_set(web: State<Arc<web::Web>>, name: String, role: Option<String>, disabled: Option<bool>, password: Option<String>) -> Result<(), String> {
    let role = match role { Some(r) => Some(web::Role::parse(&r).ok_or("The role must be admin, operator or viewer.")?), None => None };
    web.users_set(&name, role, disabled, password.as_deref())
}

#[tauri::command]
fn web_users_delete(web: State<Arc<web::Web>>, name: String) -> Result<(), String> {
    web.users_delete(&name)
}

#[tauri::command]
fn web_audit(web: State<Arc<web::Web>>) -> Vec<String> {
    web.audit_tail(200)
}

// ---------- HashiCorp Vault and secret placeholders (see secrets.rs) ----------

/// A secret by path: HashiCorp Vault if signed in and reachable, else the copy in the local vault.
fn secret_doc(hc: &Mutex<Option<secrets::HcSession>>, vault: &Mutex<Option<vault::Unlocked>>, kv: &str, path: &str) -> Result<(Value, secrets::Source), String> {
    if !secrets::valid_path(path) {
        return Err(format!("{path:?} is not a valid secret path."));
    }
    let session = hc.lock().unwrap().as_ref().filter(|s| s.valid()).cloned();
    let why = match &session {
        Some(s) => match secrets::kv_read(s, kv, path) {
            Ok(d) => return Ok((d, secrets::Source { path: path.into(), from: "hashicorp".into(), synced: String::new() })),
            Err(e) => e,
        },
        None => "You are not signed in to HashiCorp Vault in this app (Vault → HashiCorp Vault...; a login made in a terminal counts once you press \"Use my vault CLI login\").".to_string(),
    };
    let guard = vault.lock().unwrap();
    match guard.as_ref() {
        None => Err(format!("{why} The local vault is locked, so its copy cannot be used either.")),
        Some(v) => match v.content.variables.iter().find(|x| x.path == path) {
            Some(x) => Ok((serde_json::from_str(&x.data).map_err(|e| format!("The local copy of {path} is damaged: {e}"))?,
                           secrets::Source { path: path.into(), from: "local".into(), synced: x.synced.clone() })),
            None => Err(format!("{why} The local vault has no copy of {path}.")),
        },
    }
}

/// Non-secret defaults for the settings window, from the environment.
#[tauri::command]
fn hc_defaults() -> Value {
    let get = |k: &str| std::env::var(k).unwrap_or_default();
    json!({"addr": get("VAULT_ADDR"), "namespace": get("VAULT_NAMESPACE"), "kv": Some(get("VAULT_MOUNT")).filter(|m| !m.is_empty()).unwrap_or_else(|| "secret".into()), "path": get("VAULT_PATH")})
}

fn hc_state(st: &App) -> Value {
    match st.hc.lock().unwrap().as_ref().filter(|s| s.valid()) {
        Some(s) => json!({"signedIn": true, "who": s.who, "addr": s.addr, "minutesLeft": s.minutes_left()}),
        None => json!({"signedIn": false}),
    }
}

#[tauri::command]
fn hc_status(st: State<App>) -> Value {
    hc_state(&st)
}

/// Sign in with the vault CLI (OIDC) in a private browser window. Waits for the user to finish.
#[tauri::command]
async fn hc_login(st: State<'_, App>, addr: String, namespace: String, mount: String, role: String, browser: String) -> Result<Value, String> {
    let s = tauri::async_runtime::spawn_blocking(move || secrets::login(&addr, &namespace, &mount, &role, &browser)).await.map_err(|e| e.to_string())??;
    *st.hc.lock().unwrap() = Some(s);
    Ok(hc_state(&st))
}

/// Use the login the user made with `vault login` in a terminal.
#[tauri::command]
async fn hc_use_cli(st: State<'_, App>, addr: String, namespace: String) -> Result<Value, String> {
    let s = tauri::async_runtime::spawn_blocking(move || secrets::use_cli_login(&addr, &namespace)).await.map_err(|e| e.to_string())??;
    *st.hc.lock().unwrap() = Some(s);
    Ok(hc_state(&st))
}

#[tauri::command]
async fn hc_logout(st: State<'_, App>) -> Result<(), String> {
    let old = st.hc.lock().unwrap().take();
    if let Some(s) = old {
        let _ = tauri::async_runtime::spawn_blocking(move || secrets::revoke(&s)).await;
    }
    Ok(())
}

/// Fill the {{secret:...}} placeholders in text the user is about to paste. The values go to the terminal and nowhere else:
/// they are also remembered so the AI never reads them back off the screen.
#[tauri::command]
async fn secret_resolve(st: State<'_, App>, text: String, allowed: Vec<String>, kv: String) -> Result<Value, String> {
    let (hc, vault, hub, typed) = (st.hc.clone(), st.vault.clone(), st.hub.clone(), st.typed.clone());
    let r = tauri::async_runtime::spawn_blocking(move || secrets::resolve(&text, &allowed, &mut |p| match p.strip_prefix("ask/") {
        Some(id) => typed.lock().unwrap().get(id).map(|d| (d, secrets::Source { path: p.into(), from: "typed".into(), synced: String::new() }))
            .ok_or_else(|| "What you typed in for this has expired. Run the plugin again.".to_string()),
        None => secret_doc(&hc, &vault, &kv, p),
    })).await.map_err(|e| e.to_string())??;
    hub.add_secrets(r.values.clone());
    Ok(json!({"text": r.text, "sources": r.sources.iter().map(|s| json!({"path": s.path, "from": s.from, "synced": s.synced})).collect::<Vec<_>>()}))
}

/// The local copies: path, the top-level names inside, when copied. Never the values.
#[tauri::command]
fn secret_list(st: State<App>) -> Result<Value, String> {
    with_vault(&st, |v| Ok(Value::Array(v.content.variables.iter().map(|x| {
        let keys: Vec<String> = serde_json::from_str::<Value>(&x.data).ok().and_then(|d| d.as_object().map(|o| o.keys().cloned().collect())).unwrap_or_default();
        json!({"path": x.path, "keys": keys, "synced": x.synced})
    }).collect())))
}

/// Add or replace a local copy from JSON typed in by the user.
#[tauri::command]
fn secret_set(st: State<App>, path: String, json: String) -> Result<(), String> {
    let path = path.trim().to_string();
    if !secrets::valid_path(&path) {
        return Err("The path may use letters, digits and _ . - with / between parts, for example network/snmp.".into());
    }
    if json.len() > 200_000 || !serde_json::from_str::<Value>(&json).is_ok_and(|v| v.is_object()) {
        return Err("The contents must be one JSON object, such as {\"users\": [...]}.".into());
    }
    with_vault(&st, |v| {
        let item = vault::Variable { path: path.clone(), data: json.clone(), synced: "manual".into() };
        match v.content.variables.iter_mut().find(|x| x.path == path) { Some(x) => *x = item, None => v.content.variables.push(item) }
        v.save()
    })
}

#[tauri::command]
fn secret_delete(st: State<App>, path: String) -> Result<(), String> {
    with_vault(&st, |v| {
        let before = v.content.variables.len();
        v.content.variables.retain(|x| x.path != path);
        if v.content.variables.len() == before { return Err("There is no such copy.".into()); }
        v.save()
    })
}

/// Copy secrets from HashiCorp Vault into the local vault (while the network is up) so they can be used when it is not.
#[tauri::command]
async fn secret_sync(st: State<'_, App>, kv: String, paths: Vec<String>) -> Result<String, String> {
    if paths.is_empty() {
        return Err("Add the paths under \"Allowed paths\" in the HashiCorp Vault settings first.".into());
    }
    let hc = st.hc.clone();
    let docs = tauri::async_runtime::spawn_blocking(move || {
        let s = hc.lock().unwrap().as_ref().filter(|s| s.valid()).cloned().ok_or("Sign in to HashiCorp Vault first.")?;
        paths.iter().map(|p| secrets::kv_read(&s, &kv, p).map(|d| (p.clone(), d))).collect::<Result<Vec<_>, String>>()
    }).await.map_err(|e| e.to_string())??;
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    with_vault(&st, |v| {
        for (p, d) in &docs {
            let item = vault::Variable { path: p.clone(), data: d.to_string(), synced: now.clone() };
            match v.content.variables.iter_mut().find(|x| &x.path == p) { Some(x) => *x = item, None => v.content.variables.push(item) }
        }
        v.save()
    })?;
    Ok(format!("Copied {} secret{} into the local vault.", docs.len(), if docs.len() == 1 { "" } else { "s" }))
}

/// The layout (names and types, no values) of the secrets at `paths`, for an AI the user has just let look.
#[tauri::command]
async fn secret_layout(st: State<'_, App>, kv: String, paths: Vec<String>) -> Result<Value, String> {
    let (hc, vault) = (st.hc.clone(), st.vault.clone());
    tauri::async_runtime::spawn_blocking(move || {
        Ok(Value::Object(paths.iter().map(|p| (p.clone(), match secret_doc(&hc, &vault, &kv, p) {
            Ok((d, _)) => secrets::layout(&d),
            Err(e) => json!({"error": e}),
        })).collect()))
    }).await.map_err(|e| e.to_string())?
}

/// Copies the encrypted vault file (still encrypted) to a place the user picks.
#[tauri::command]
async fn vault_backup(app: tauri::AppHandle) -> Result<bool, String> {
    let source = config_dir(&app)?.join("vault.json");
    if !source.exists() {
        return Err("There is no vault to back up yet.".into());
    }
    let Some(file) = app.dialog().file().add_filter("Vault", &["json"]).set_file_name("ssh-claude-vault-backup.json").blocking_save_file() else {
        return Ok(false);
    };
    std::fs::copy(source, file.into_path().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
fn vault_set_idle(st: State<App>, minutes: u64) {
    st.idle_mins.store(if minutes == 0 { 0 } else { minutes.clamp(1, 240) }, Ordering::Relaxed); // 0 = never
}

/// The UI reports user activity (throttled), so a vault you are actively using does not auto-lock.
#[tauri::command]
fn vault_touch(st: State<App>) {
    touch(&st);
}

// ---------- the instructions Claude gets (an editable file) ----------

/// The prompt file to use now, created from the built-in text if it does not exist yet.
fn prompt_file(app: &tauri::AppHandle, st: &App) -> Result<PathBuf, String> {
    let chosen = st.prompt_path.lock().unwrap().clone();
    let (path, problem) = prompt::resolve(&config_dir(app)?, chosen.as_deref(), CLAUDE_PROMPT);
    if let Some(p) = problem {
        eprintln!("{p}");
        emit_all(&app, "prompt-problem", json!(p));
    }
    Ok(path)
}

fn prompt_info_of(app: &tauri::AppHandle, st: &App) -> Result<Value, String> {
    let path = prompt_file(app, st)?;
    let default = config_dir(app)?.join(prompt::FILE);
    Ok(json!({"path": path.display().to_string(), "isDefault": path == default, "default": default.display().to_string()}))
}

/// Where the prompt is, and make sure it exists. The UI reports its saved choice at startup.
#[tauri::command]
fn prompt_info(app: tauri::AppHandle, st: State<App>, path: Option<String>) -> Result<Value, String> {
    if path.is_some() {
        *st.prompt_path.lock().unwrap() = path.filter(|p| !p.trim().is_empty());
    }
    prompt_info_of(&app, &st)
}

/// "Choose location": a save dialog opened here, so the UI never hands us an arbitrary path to write.
/// The file is created with the built-in text if it does not exist, and an existing file is kept as it is.
#[tauri::command]
async fn prompt_choose(app: tauri::AppHandle, st: State<'_, App>) -> Result<Value, String> {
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
fn prompt_use_default(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    *st.prompt_path.lock().unwrap() = None;
    prompt_info_of(&app, &st)
}

/// Put the built-in instructions back in the file in use. The old copy is kept as <name>.bak.
#[tauri::command]
fn prompt_reset(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    let path = prompt_file(&app, &st)?;
    prompt::reset(&path, CLAUDE_PROMPT).map_err(|e| e.to_string())?;
    prompt_info_of(&app, &st)
}

/// The prompt file's path and text, for the window (which hands them to an AI that asked with app_control prompt_get).
#[tauri::command]
fn prompt_read(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    let path = prompt_file(&app, &st)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    Ok(json!({"path": path.display().to_string(), "text": text}))
}

/// Replace the prompt file's text (the window calls this only after the user approved). The old text is kept as <name>.bak.
#[tauri::command]
fn prompt_write(app: tauri::AppHandle, st: State<App>, text: String) -> Result<Value, String> {
    let path = prompt_file(&app, &st)?;
    prompt::reset(&path, &text).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    Ok(json!({"path": path.display().to_string()}))
}

/// Open the prompt file in the system's default editor.
#[tauri::command]
fn prompt_open(app: tauri::AppHandle, st: State<App>) -> Result<(), String> {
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

// ---------- local terminals (your shell, an AI CLI, ...) ----------

#[tauri::command]
fn pty_start(app: tauri::AppHandle, st: State<App>, rows: u16, cols: u16, command: String, shell: String, dir: Option<String>) -> Result<u32, String> {
    // `shell` empty = the OS default (PowerShell on Windows, $SHELL on macOS and Linux).
    let shell = if shell.trim().is_empty() { shell::default_shell() } else { shell.trim().to_string() };
    // Placeholders become literals quoted for that shell, so paths with spaces are safe.
    let command = command
        .replace("{mcp}", &shell::quote(&shell, &st.mcp_cfg))
        .replace("{prompt}", &shell::quote(&shell, &prompt_file(&app, &st)?.display().to_string()));
    let pair = native_pty_system().openpty(size(rows, cols)).map_err(|e| e.to_string())?;
    let mut cmd = shell::build_command(&shell, &command);
    cmd.env("SSH_CLAUDE_PROMPT", prompt_file(&app, &st)?); // where Claude's instructions are, so an AI can find and edit them
    cmd.env("TERM", "xterm-256color");
    cmd.env("SSH_CLAUDE_PORT", PORT.to_string());
    cmd.env("SSH_CLAUDE_TOKEN", &st.token);
    cmd.env("SSH_CLAUDE_MCP", &st.mcp_cfg); // the MCP config path, for launching an AI CLI by hand
    // The chosen start folder, else the home folder (like a normal terminal; never this project's folder).
    if let Some(d) = start_dir(dir.as_deref(), home_dir()) {
        cmd.cwd(d);
    }
    // Put sshctl (built next to this exe) on PATH so any shell-capable AI CLI can call it.
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) {
        shell::put_on_path(&mut cmd, &dir);
    }
    let child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let writer = pair.master.take_writer().map_err(|e| e.to_string())?;
    let id = st.next_pty.fetch_add(1, Ordering::SeqCst);
    st.ptys.lock().unwrap().insert(id, Pty { master: pair.master, writer, child });

    std::thread::spawn(move || {
        let (mut buf, mut carry) = ([0u8; 8192], Vec::<u8>::new());
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            carry.extend_from_slice(&buf[..n]);
            // Hold back a split multi-byte char until the next read.
            let ok = match std::str::from_utf8(&carry) {
                Ok(_) => carry.len(),
                Err(e) => e.valid_up_to(),
            };
            let s = String::from_utf8_lossy(&carry[..ok]).into_owned();
            carry.drain(..ok);
            if !s.is_empty() {
                emit_all(&app, "pty-data", json!({"id": id, "data": s}));
            }
        }
        emit_all(&app, "pty-exit", json!({"id": id}));
    });
    Ok(id)
}

fn home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(Into::into)
}

/// Where a new terminal starts: the requested folder (`~` means home) if it exists, otherwise the home folder.
fn start_dir(requested: Option<&str>, home: Option<std::path::PathBuf>) -> Option<std::path::PathBuf> {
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
fn shells() -> Value {
    json!({"default": shell::default_shell(), "list": shell::list_shells(), "os": std::env::consts::OS})
}

#[tauri::command]
fn pty_write(st: State<App>, id: u32, data: String) {
    if let Some(p) = st.ptys.lock().unwrap().get_mut(&id) {
        let _ = p.writer.write_all(data.as_bytes());
    }
}

#[tauri::command]
fn pty_resize(st: State<App>, id: u32, rows: u16, cols: u16) {
    if let Some(p) = st.ptys.lock().unwrap().get(&id) {
        let _ = p.master.resize(size(rows, cols));
    }
}

#[tauri::command]
fn pty_kill(st: State<App>, id: u32) {
    if let Some(mut p) = st.ptys.lock().unwrap().remove(&id) {
        let _ = p.child.kill(); // dropping the master also closes the pseudo console
    }
}

/// The window's answer to an app-control request (see bridge.rs). Only the window can call this.
#[tauri::command]
fn app_reply(st: State<App>, id: u64, ok: bool, value: Value) {
    st.hub.bridge.reply(id, ok, value);
}

/// Help → About: the version (from Cargo.toml, the one place it is kept) and where the project lives.
#[tauri::command]
fn app_info() -> Value {
    json!({"name": "Smart SSH Console", "version": env!("CARGO_PKG_VERSION"), "repo": env!("CARGO_PKG_REPOSITORY")})
}
/// Opens the project's page in the computer's browser. It takes no address, so it can only ever open that one page.
#[tauri::command]
fn open_repo() -> Result<(), String> {
    let url = env!("CARGO_PKG_REPOSITORY");
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    r.map(|_| ()).map_err(|e| format!("Could not open the browser: {e}. The address is {url}"))
}

/// View → Neighbor discovery: listen for the CDP/LLDP of the switch this computer is plugged into. Desktop only.
#[tauri::command]
fn discovery_interfaces() -> Result<Vec<Value>, String> {
    Ok(discovery::interfaces()?.into_iter().map(|(name, description, ips)| json!({"name": name, "description": description, "ips": ips})).collect())
}
#[tauri::command]
fn discovery_status(st: State<App>) -> Value {
    st.discovery.status()
}
#[tauri::command]
fn discovery_start(st: State<App>, iface: String) -> Result<Value, String> {
    st.discovery.start(&iface)?;
    Ok(st.discovery.status())
}
#[tauri::command]
fn discovery_stop(st: State<App>) -> Value {
    st.discovery.stop();
    st.discovery.status()
}

/// View → TFTP server. Only the user can turn it on or off: the AI is only told which (app_control tftp_status).
#[tauri::command]
fn tftp_status(st: State<App>) -> Value {
    st.hub.tftp.status()
}

#[tauri::command]
async fn tftp_set(app: tauri::AppHandle, st: State<'_, App>, enabled: bool, dir: String, port: u16) -> Result<Value, String> {
    if enabled {
        let dir = if dir.trim().is_empty() { config_dir(&app)?.join("tftp") } else { PathBuf::from(dir.trim()) };
        st.hub.tftp.start(dir, port).await?;
    } else {
        st.hub.tftp.stop();
    }
    Ok(st.hub.tftp.status())
}

/// View → "AI app control": off refuses every app-control request from the AI.
#[tauri::command]
fn set_app_control(st: State<App>, on: bool) {
    st.hub.bridge.enabled.store(on, Ordering::SeqCst);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    let wants_text = matches!(args.first().map(String::as_str), Some("web" | "help" | "--help" | "-h" | "--version" | "-V")) || args.iter().any(|a| a == "--headless");
    #[cfg(windows)]
    if wants_text {
        attach_console();
    }
    match args.first().map(String::as_str) {
        Some("web") => std::process::exit(cli::web(&args[1..])),
        Some("help" | "--help" | "-h") => { print!("{}", cli::USAGE); return; }
        Some("--version" | "-V") => { println!("Smart SSH Console {}", env!("CARGO_PKG_VERSION")); return; }
        _ => {}
    }
    let headless = args.iter().any(|a| a == "--headless");
    // One running copy per settings folder: the command-line setup uses this to know not to edit users under a running server.
    let _running = match lock::hold(&cli::config_dir()) {
        Ok(g) => Some(g),
        Err(e) if headless => { eprintln!("error: {e}"); std::process::exit(3); }
        Err(_) => None, // a second desktop window is allowed; it just does not own the lock
    };
    use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
    let mut raw = [0u8; 24];
    OsRng.fill_bytes(&mut raw);
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();

    let mcp_cfg = std::env::temp_dir().join("ssh-claude-mcp.json");
    let cfg = format!(r#"{{"mcpServers":{{"ssh":{{"type":"http","url":"http://127.0.0.1:{PORT}/mcp","headers":{{"Authorization":"Bearer {token}"}}}}}}}}"#);
    std::fs::write(&mcp_cfg, cfg).expect("write mcp config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&mcp_cfg, std::fs::Permissions::from_mode(0o600)); // the token is in it
    }

    let hub = Arc::new(mcp::Hub::new(token.clone()));
    let hub_for_ui = hub.clone();
    let (h, mcp_ready) = (hub.clone(), Arc::new(AtomicBool::new(false)));
    let ready = mcp_ready.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = mcp::serve(h, PORT, ready).await {
            eprintln!("MCP server on port {PORT} failed: {e}"); // most likely another instance is running
        }
    });

    let vault = Arc::new(Mutex::new(None::<vault::Unlocked>));
    let last_touch = Arc::new(Mutex::new(Instant::now()));
    let idle_mins = Arc::new(AtomicU64::new(15));
    let (v, t, m) = (vault.clone(), last_touch.clone(), idle_mins.clone());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            // The policy: the saved one, or the built-in review policy.
            {
                let (p, problem) = load_policy(app.handle());
                if let Some(e) = &problem { eprintln!("{e}"); }
                if let Ok(engine) = p.compile() { app.state::<App>().hub.set_policy(engine); }
                *app.state::<App>().policy.lock().unwrap() = p;
                *app.state::<App>().policy_problem.lock().unwrap() = problem;
            }
            // The desktop window is made here (it is not created from the configuration) so that a headless run can leave it out.
            if !headless {
                let cfg = app.config().app.windows.first().cloned().ok_or("no window is configured")?;
                tauri::WebviewWindowBuilder::from_config(app.handle(), &cfg)?.build()?;
            }
            // Auto-lock: once idle for the configured time, drop the open vault (which wipes its secrets) and tell the UI.
            let win = app.handle().clone();
            hub_for_ui.bridge.set_emitter(move |id, action, args| {
                emit_all(&win, "app-request", json!({"id": id, "action": action, "args": args}));
            });
            // The web interface: off unless it was left on. Its settings and users are in web.json in the settings folder.
            let web = Arc::new(web::Web::new(config_dir(app.handle())?, Arc::new(WebBackend(app.handle().clone()))));
            app.manage(web.clone());
            let web_app = app.handle().clone();
            if headless && !web.enabled() {
                eprintln!("The web interface is off, so a headless server has nothing to serve. Set it up first, for example:\n  ssh-claude web add-user NAME --role admin\n  ssh-claude web enable --bind 0.0.0.0 --allow 10.0.0.0/8");
                std::process::exit(2);
            }
            let web_for_stop = web.clone();
            tauri::async_runtime::spawn(async move {
                match web.start_if_enabled().await {
                    Ok(()) if headless => {
                        let fp = web.status()["fingerprint"].as_str().unwrap_or("?").to_string();
                        println!("Smart SSH Console is serving the web interface on https://{}/", web.local_addr().map(|a| a.to_string()).unwrap_or_default());
                        println!("Certificate fingerprint (SHA-256): {fp}");
                        println!("Stop it with Ctrl+C.");
                    }
                    Ok(()) => {}
                    Err(e) if headless => { eprintln!("error: the web interface did not start: {e}"); std::process::exit(1); }
                    Err(e) => emit_all(&web_app, "web-problem", json!(format!("The web interface did not start: {e}"))),
                }
            });
            if headless {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    wait_for_stop().await;
                    println!("Stopping...");
                    web_for_stop.stop();
                    handle.exit(0);
                });
            }
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(5));
                let limit = Duration::from_secs(m.load(Ordering::Relaxed) * 60);
                let idle = t.lock().unwrap().elapsed();
                if m.load(Ordering::Relaxed) != 0 && idle >= limit && v.lock().unwrap().take().is_some() {
                    emit_all(&handle, "vault-locked", Value::Null);
                }
            });
            Ok(())
        })
        .manage(App {
            ptys: Mutex::new(HashMap::new()),
            next_pty: AtomicU32::new(1),
            hub,
            logs: Arc::new(Mutex::new(HashMap::new())),
            mcp_ready,
            token,
            mcp_cfg: mcp_cfg.display().to_string(),
            prompt_path: Mutex::new(None),
            vault,
            last_touch,
            idle_mins,
            hc: Arc::new(Mutex::new(None)),
            typed: Arc::new(Mutex::new(secrets::Typed::default())),
            policy: Mutex::new(policy::Policy::review()),
            policy_problem: Mutex::new(None),
            remotes: Mutex::new(HashMap::new()),
            discovery: Default::default(),
            next_remote: AtomicU32::new(1),
        })
        .invoke_handler(tauri::generate_handler![
            ssh_connect, ssh_write, ssh_resize, ssh_close, ssh_rename, log_start, log_stop, set_active, set_pager, mcp_status,
            serial_ports, serial_connect, serial_break, app_reply, set_app_control, tftp_status, tftp_set, app_info, open_repo, discovery_interfaces, discovery_status, discovery_start, discovery_stop,
            prompt_info, prompt_choose, prompt_use_default, prompt_reset, prompt_open, prompt_read, prompt_write,
            pty_start, pty_write, pty_resize, pty_kill, shells,
            config_load, config_save, export_sessions, import_sessions, quit,
            vault_status, vault_create, vault_unlock, vault_lock, vault_change_password, vault_list,
            vault_save_credential, vault_delete_credential, vault_reveal, vault_netbox_get, vault_netbox_set,
            vault_backup, vault_set_idle, vault_touch, netbox_test, netbox_fetch, plugin_list, plugin_run, plugin_read, plugin_write, plugin_remove,
            hc_defaults, hc_login, hc_use_cli, hc_status, hc_logout, secret_resolve, secret_list, secret_set, secret_delete, secret_sync, secret_layout,
            ssh_list, ssh_snapshot, policy_get, policy_set, policy_test, policy_summary, policy_preset, remote_probe, remote_open, remote_invoke, web_status, web_configure, web_users_list, web_users_add, web_users_set, web_users_delete, web_audit
        ])
        .build(tauri::generate_context!())
        .expect("tauri failed")
        .run(move |_app, event| {
            // With no window there is no "last window closed" to end a headless server: only the stop signal does.
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if headless && code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}

#[cfg(test)]
mod web_tests {
    use super::*;

    /// The commands the app registers, read from this file's own source.
    fn registered() -> Vec<String> {
        let src = include_str!("main.rs");
        let from = src.find("generate_handler![").unwrap() + "generate_handler![".len();
        let list = &src[from..from + src[from..].find(']').unwrap()];
        list.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect()
    }

    #[test]
    fn every_command_is_either_given_a_web_role_and_a_dispatch_arm_or_closed_to_the_web() {
        let src = include_str!("main.rs");
        let dispatch = &src[src.find("async fn web_dispatch").unwrap()..src.find("struct WebBackend").unwrap()];
        // closed on purpose: they open a dialog or an editor on this computer, end the app, or change the web interface itself
        let closed = ["quit", "export_sessions", "import_sessions", "vault_backup", "prompt_choose", "prompt_open", "web_status", "web_configure", "remote_probe", "remote_open", "remote_invoke", "tftp_status", "tftp_set", "open_repo", "discovery_interfaces", "discovery_status", "discovery_start", "discovery_stop"];
        let cmds = registered();
        assert!(cmds.len() > 60, "found only {} commands", cmds.len());
        for c in &cmds {
            if closed.contains(&c.as_str()) {
                assert_eq!(web::required_role(c), None, "{c} must stay closed to the web");
            } else if c.starts_with("web_users_") || c == "web_audit" {
                assert_eq!(web::required_role(c), Some(web::Role::Admin), "{c}: user management is for admins");
            } else {
                assert!(web::required_role(c).is_some(), "{c} has no web role: decide who may use it in web::required_role");
                assert!(dispatch.contains(&format!("\"{c}\" =>")), "{c} has a web role but no arm in web_dispatch");
            }
        }
        // and nothing closed is dispatched
        for c in closed {
            assert!(!dispatch.contains(&format!("\"{c}\" =>")), "{c} must not be in web_dispatch");
        }
    }

    #[test]
    fn an_operator_may_only_open_what_an_admin_saved() {
        let cfg = json!({"sessions": [
            {"name": "core", "host": "10.1.1.1", "port": "22", "user": "admin", "credential": "c1", "key": ""},
            {"name": "edge", "host": "10.2.2.2", "user": "ops"},
            {"name": "console", "type": "serial", "port": "COM3"}]});
        let ssh = |h: &str, p: Value, u: &str, c: &str| json!({"host": h, "port": p, "user": u, "credential": c, "key": ""});
        assert!(is_saved_session(&cfg, "ssh_connect", &ssh("10.1.1.1", json!(22), "admin", "c1")), "the page sends the port as a number");
        assert!(is_saved_session(&cfg, "ssh_connect", &ssh("10.2.2.2", json!(22), "ops", "")), "no saved port means 22");
        assert!(is_saved_session(&cfg, "serial_connect", &json!({"port": "COM3"})));
        // anything else is refused: another host, another login, another user, another port, a serial port that was not saved
        for bad in [ssh("10.9.9.9", json!(22), "admin", "c1"), ssh("10.1.1.1", json!(22), "admin", "c2"), ssh("10.1.1.1", json!(22), "root", "c1"),
                    ssh("10.1.1.1", json!(2222), "admin", "c1"), ssh("10.1.1.1", json!(22), "admin", ""), ssh("", json!(22), "", "")] {
            assert!(!is_saved_session(&cfg, "ssh_connect", &bad), "{bad}");
        }
        assert!(!is_saved_session(&cfg, "serial_connect", &json!({"port": "COM9"})) && !is_saved_session(&cfg, "serial_connect", &json!({})));
        assert!(!is_saved_session(&cfg, "ssh_connect", &json!({"host": "COM3", "port": 22})), "a serial entry is not an SSH session");
        assert!(!is_saved_session(&Value::Null, "ssh_connect", &ssh("10.1.1.1", json!(22), "admin", "c1")), "no saved sessions, nothing");
    }

    #[test]
    fn the_settings_of_the_web_interface_cannot_be_reached_from_the_web() {
        // nobody, not even an admin, can switch the server off, widen who may connect, or make users through these
        for c in ["web_status", "web_configure"] {
            assert_eq!(web::required_role(c), None, "{c}");
        }
    }
}
