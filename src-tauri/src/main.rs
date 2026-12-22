// ssh-claude: SSH session tabs on top, VS Code-style terminals (PowerShell, an AI CLI, ...) below.
// The AI drives every SSH session through MCP (/mcp) or the `sshctl` helper (see mcp.rs).

// Release builds on Windows are a GUI program: double-clicking the exe must not open a console window behind it.
// (Debug builds keep the console, so `npm run dev` still shows log output.)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge;
mod connlog;
mod cli;
mod discovery;
mod hashicorp;
mod hostkeys;
mod lock;
mod log;
mod mcp;
mod netbox;
mod netstat;
mod plugin_cmds;
mod plugins;
mod policy;
mod prompt;
mod proxy;
mod provider;
mod remote;
mod remote_cmds;
mod scope;
mod secret_cmds;
mod securecrt;
mod sftp_cmds;
mod secrets;
mod serial;
mod shell;
mod ssh;
mod tcp;
mod tftp;
mod biometric;
mod vault;
mod vault_cmds;
mod web;
mod config_cmds;
mod policy_cmds;
mod prompt_cmds;
mod pty_cmds;
mod session_cmds;
mod web_backend;

use portable_pty::{native_pty_system, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering}, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use plugin_cmds::*;
use remote_cmds::*;
use secret_cmds::*;
use vault_cmds::*;
use config_cmds::*;
use policy_cmds::*;
use prompt_cmds::*;
use pty_cmds::*;
use session_cmds::*;
use web_backend::*;

const PORT: u16 = 8765; // the port the AI server tries first
/// The port the AI server really got: PORT, or the next free one when something else holds it (see bind_mcp).
static MCP_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(PORT);

/// Listen on PORT, or the next free port after it, or any free port: a busy 8765 must not leave the AI without a server.
fn bind_mcp() -> std::io::Result<std::net::TcpListener> {
    let l = (PORT..PORT + 20).chain([0]).find_map(|p| std::net::TcpListener::bind(("127.0.0.1", p)).ok()).ok_or_else(|| std::io::Error::other("no free port on 127.0.0.1"))?;
    l.set_nonblocking(true)?;
    MCP_PORT.store(l.local_addr()?.port(), std::sync::atomic::Ordering::SeqCst);
    Ok(l)
}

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
- To run the SAME commands on all or several open sessions, call ssh_send_commands once with sessions: ["all"] (or a list of names). The user gets ONE box listing those sessions, can untick some and edit the commands, and nothing is sent before they press Send. Never loop over sessions with separate calls.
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
    parser: Arc<Mutex<vt100::Parser>>, // the screen as it is now, so a window that joins this terminal starts from it
    command: String,                   // what it was started with (as the person typed it), so a joining window can label it
    dead: Arc<AtomicBool>,             // its process has exited (the terminal stays until it is closed)
    shell: String,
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
    last_touch: Arc<Mutex<(Instant, SystemTime)>>, // last vault use or user activity, for auto-lock (the wall clock too: on macOS/Linux an Instant stops while asleep)
    idle_mins: Arc<AtomicU64>,                  // auto-lock after this many idle minutes; 0 = never
    hc: Arc<Mutex<Option<hashicorp::HcSession>>>, // the HashiCorp Vault sign-in (memory only)
    typed: Arc<Mutex<secrets::Typed>>,          // what the user typed into plugin password fields (memory only)
    policy: Mutex<policy::Policy>,               // the saved policy (the hub holds it compiled)
    policy_problem: Mutex<Option<String>>,       // why the saved policy file was not used, if so
    remotes: Mutex<HashMap<u32, RemoteEntry>>,   // open windows on other computers' sessions, by id
    discovery: discovery::Discovery,             // CDP/LLDP listener (off until the user starts it)
    next_remote: AtomicU32,
}

/// Tell the desktop window and every connected web page.
fn emit_all(app: &tauri::AppHandle, event: &str, payload: Value) {
    web::publish(event, &payload); // each web page gets only what its user may see (web::ws_h asks the backend)
    // the desktop window is a viewer like the others: in the strictest setting it does not see what web users open
    if app.try_state::<App>().map_or(true, |st| st.hub.scope.event_visible(&scope::Viewer::desktop(), event, &payload)) {
        let _ = app.emit(event, payload);
    }
}

/// The MCP config an AI CLI is started with: where the AI server is and the token that says who is asking.
fn mcp_config_text(token: &str) -> String {
    format!(r#"{{"mcpServers":{{"ssh":{{"type":"http","url":"http://127.0.0.1:{}/mcp","headers":{{"Authorization":"Bearer {token}"}}}}}}}}"#, MCP_PORT.load(std::sync::atomic::Ordering::SeqCst))
}

/// A terminal started from the web gets an AI token and MCP config of its own, tied to that user: their Claude reaches only the sessions
/// they may see. (The desktop window's terminals use the app's own token.) Returns the token and the config file's path.
fn user_token(st: &App, id: u32, owner: &scope::Viewer) -> Result<(String, String), String> {
    use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
    let mut raw = [0u8; 24];
    OsRng.fill_bytes(&mut raw);
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let path = mcp_config_path(id);
    web::write_private(&path, mcp_config_text(&token).as_bytes())?; // the token is in it: owner-only from the moment the file exists
    st.hub.add_token(token.clone(), owner.clone(), id);
    Ok((token, path.display().to_string()))
}

/// In the settings folder (private to the user), with this copy's AI port in the name so two copies never share or delete each other's file.
fn mcp_config_path(pty: u32) -> PathBuf {
    cli::config_dir().join(format!("mcp-{}-{pty}.json", MCP_PORT.load(std::sync::atomic::Ordering::SeqCst)))
}

/// The terminal is gone: its token stops working and its config file is deleted.
fn drop_user_token(hub: &mcp::Hub, pty: u32) {
    hub.remove_tokens_of(pty);
    let _ = std::fs::remove_file(mcp_config_path(pty));
}

fn touch(st: &App) {
    *st.last_touch.lock().unwrap_or_else(|e| e.into_inner()) = (Instant::now(), SystemTime::now());
}

/// One rule for the settings folder, shared with the lock and the command-line setup (SSH_CLAUDE_CONFIG_DIR overrides it for all of them).
fn config_dir(_app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(cli::config_dir())
}

/// A Windows release build has no console, so a command-line run would print nowhere: attach to the one it was started from.
#[cfg(windows)]
fn attach_console() {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(pid: u32) -> i32;
        fn SetStdHandle(which: u32, handle: *mut core::ffi::c_void) -> i32;
        fn GetStdHandle(which: u32) -> *mut core::ffi::c_void;
    }
    // SAFETY: plain Win32 calls with valid arguments; the opened console handles are kept for the life of the program.
    unsafe {
        if AttachConsole(u32::MAX) != 0 {
            for (which, name, write) in [(0xFFFF_FFF5u32, "CONOUT$", true), (0xFFFF_FFF4, "CONOUT$", true), (0xFFFF_FFF6, "CONIN$", false)] {
                // a handle that is already a pipe or file (`echo pw | ...`, `... > out.txt`) is left alone
                let cur = GetStdHandle(which) as isize;
                if cur != 0 && cur != -1 {
                    continue;
                }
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
    if tokio::signal::ctrl_c().await.is_err() {
        eprintln!("could not listen for Ctrl+C; stop this server by ending its process");
        std::future::pending::<()>().await; // a failed handler is not a request to stop
    }
}

fn size(rows: u16, cols: u16) -> PtySize {
    PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }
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

/// The window's answer to an app-control request (see bridge.rs). Only the window can call this.
#[tauri::command]
fn app_reply(st: State<App>, id: u64, ok: bool, value: Value) {
    if may_answer(&st, id) {
        st.hub.bridge.reply(id, ok, value);
    }
}

/// Before an approval prompt changes anything: whether this window is the one answering (see Bridge::claim).
#[tauri::command]
fn app_claim(st: State<App>, id: u64) -> bool {
    may_answer(&st, id) && st.hub.bridge.claim(id)
}

/// A request goes only to the people who may see its AI's owner (scope::event_visible); the ids are sequential, so the answer is held to that too.
fn may_answer(st: &App, id: u64) -> bool {
    st.hub.bridge.owner(id).map_or(true, |o| st.hub.scope.owner_visible(&scope::viewer(), &o))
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
async fn tftp_set(app: tauri::AppHandle, st: State<'_, App>, enabled: bool, dir: String, port: u16, allow: Vec<String>, log: Option<bool>) -> Result<Value, String> {
    st.hub.tftp.log.set_path(config_dir(&app)?.join("tftp-connections.log"));
    st.hub.tftp.log.set_on(log.unwrap_or(false)); // off unless the window says so
    if enabled {
        let dir = if dir.trim().is_empty() { config_dir(&app)?.join("tftp") } else { PathBuf::from(dir.trim()) };
        let nets = allow.iter().map(|a| a.trim()).filter(|a| !a.is_empty())
            .map(|a| web::parse_cidr(a).ok_or_else(|| format!("{a:?} is not an address or range such as 10.1.2.3 or 10.1.2.0/24.")))
            .collect::<Result<Vec<_>, String>>()?;
        // TFTP has no login, so the source address is the only gate: this computer, the devices of the open sessions, and what the user listed
        let hub = st.hub.clone();
        let allow: tftp::Allow = Arc::new(move |ip| {
            ip.is_loopback() || nets.iter().any(|n| web::cidr_contains(*n, ip)) || hub.session_hosts().iter().any(|h| tftp::resolves_to(h, ip))
        });
        st.hub.tftp.start(dir, port, allow).await?;
    } else {
        st.hub.tftp.stop();
    }
    Ok(st.hub.tftp.status())
}

/// The TFTP connection log: on or off at once, whether or not the server is running. Off until the user turns it on.
#[tauri::command]
fn tftp_set_log(app: tauri::AppHandle, st: State<App>, on: bool) -> Result<Value, String> {
    st.hub.tftp.log.set_path(config_dir(&app)?.join("tftp-connections.log"));
    st.hub.tftp.log.set_on(on);
    Ok(st.hub.tftp.status())
}

/// View → "AI app control": off refuses every app-control request from the AI.
#[tauri::command]
fn set_app_control(st: State<App>, on: bool) {
    st.hub.bridge.enabled.store(on, Ordering::SeqCst);
}

/// View → "AI command review timeout": seconds the review box waits for you; 0 = never.
#[tauri::command]
fn set_review_timeout(st: State<App>, secs: u64) {
    st.hub.bridge.review_secs.store(secs.min(86400), Ordering::SeqCst);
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

    let mcp_listener = bind_mcp().map_err(|e| eprintln!("The AI server could not start: {e}")).ok(); // before the config below, which holds the port
    let mcp_cfg = cli::config_dir().join(format!("mcp-{}.json", MCP_PORT.load(std::sync::atomic::Ordering::SeqCst)));
    if let Err(e) = web::write_private(&mcp_cfg, mcp_config_text(&token).as_bytes()) { // the token is in it: owner-only from the moment the file exists
        eprintln!("The AI config file could not be written ({}): {e}", mcp_cfg.display());
    }

    let hub = Arc::new(mcp::Hub::new(token.clone()));
    let hub_for_ui = hub.clone();
    let (h, mcp_ready) = (hub.clone(), Arc::new(AtomicBool::new(false)));
    let ready = mcp_ready.clone();
    tauri::async_runtime::spawn(async move {
        let Some(l) = mcp_listener else { return };
        if let Err(e) = mcp::serve(h, l, ready).await {
            eprintln!("MCP server failed: {e}");
        }
    });

    let vault = Arc::new(Mutex::new(None::<vault::Unlocked>));
    let last_touch = Arc::new(Mutex::new((Instant::now(), SystemTime::now())));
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
                emit_all(&win, "app-request", json!({"id": id, "action": action, "args": args, "owner": scope::viewer().name})); // owner: whose AI asked, so only the people who may see its sessions are asked
            });
            // The web interface: off unless it was left on. Its settings and users are in web.json in the settings folder.
            let web = Arc::new(web::Web::new(config_dir(app.handle())?, Arc::new(WebBackend(app.handle().clone()))));
            app.manage(web.clone());
            app.state::<App>().hub.scope.set_mode(web.visibility()); // who sees what, as saved
            let web_app = app.handle().clone();
            if headless && !web.enabled() && web.damaged().is_none() { // a damaged web.json is reported below, by start_if_enabled
                eprintln!("The web interface is off, so a headless server has nothing to serve. Set it up first, for example:\n  smart-ssh-console web add-user NAME --role admin\n  smart-ssh-console web enable --bind 0.0.0.0 --allow 10.0.0.0/8");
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
                let mut vault = v.lock().unwrap_or_else(|e| e.into_inner()); // held while idle is read, as with_vault does, so a use cannot slip in between
                let (since, wall) = *t.lock().unwrap_or_else(|e| e.into_inner());
                let idle = since.elapsed().max(wall.elapsed().unwrap_or_default()); // time asleep counts as idle on every OS
                if m.load(Ordering::Relaxed) != 0 && idle >= limit && vault.take().is_some() {
                    drop(vault);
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
        .invoke_handler(gate(tauri::generate_handler![
            session_cmds::ssh_connect, session_cmds::tcp_connect, session_cmds::window_open, sftp_cmds::sftp_list, sftp_cmds::sftp_download, sftp_cmds::sftp_upload, sftp_cmds::sftp_mkdir, sftp_cmds::sftp_rename, sftp_cmds::sftp_remove, session_cmds::ssh_send_login, config_cmds::import_securecrt, session_cmds::ssh_forget_host_key, session_cmds::ssh_write, session_cmds::ssh_resize, session_cmds::ssh_close, session_cmds::ssh_rename, session_cmds::log_start, session_cmds::log_stop, session_cmds::set_active, session_cmds::set_pager, session_cmds::mcp_status,
            session_cmds::serial_ports, serial_connect, session_cmds::serial_break, app_reply, app_claim, set_app_control, set_review_timeout, tftp_status, tftp_set, tftp_set_log, app_info, open_repo, discovery_interfaces, discovery_status, discovery_start, discovery_stop,
            prompt_cmds::prompt_info, prompt_cmds::prompt_choose, prompt_cmds::prompt_use_default, prompt_cmds::prompt_reset, prompt_cmds::prompt_open, prompt_cmds::prompt_read, prompt_cmds::prompt_write,
            pty_cmds::pty_start, pty_cmds::pty_write, pty_cmds::pty_resize, pty_cmds::pty_kill, pty_cmds::pty_list, pty_cmds::pty_snapshot, pty_cmds::shells,
            config_cmds::config_load, config_cmds::config_save, config_cmds::export_sessions, config_cmds::export_netbox, config_cmds::import_sessions, config_cmds::quit, config_cmds::startup_session, config_cmds::session_shortcut,
            vault_cmds::vault_status, vault_cmds::vault_create, vault_cmds::vault_unlock, vault_cmds::vault_lock, vault_cmds::vault_bio_status, vault_cmds::vault_bio_enable, vault_cmds::vault_bio_disable, vault_cmds::vault_unlock_bio, vault_cmds::vault_change_password, vault_cmds::vault_list,
            vault_cmds::vault_save_credential, vault_cmds::vault_delete_credential, vault_cmds::vault_reveal, vault_cmds::vault_netbox_get, vault_cmds::vault_netbox_set,
            vault_cmds::vault_backup, vault_cmds::vault_set_idle, vault_cmds::vault_touch, netbox_test, netbox_fetch, plugin_cmds::plugin_list, plugin_cmds::plugin_run, plugin_cmds::plugin_read, plugin_cmds::plugin_write, plugin_cmds::plugin_remove, plugin_cmds::plugin_sync,
            secret_cmds::hc_defaults, secret_cmds::hc_login, secret_cmds::hc_use_cli, secret_cmds::hc_status, secret_cmds::hc_logout, secret_cmds::secret_resolve, secret_cmds::secret_list, secret_cmds::secret_set, secret_cmds::secret_delete, secret_cmds::secret_sync, secret_cmds::secret_layout,
            session_cmds::ssh_list, session_cmds::ssh_snapshot, policy_cmds::policy_get, policy_cmds::policy_set, policy_cmds::policy_test, policy_cmds::policy_summary, policy_cmds::policy_preset, remote_cmds::remote_probe, remote_open, remote_cmds::remote_invoke, web_backend::web_status, web_configure, web_backend::web_set_visibility, web_backend::web_set_log, web_backend::web_users_list, web_backend::web_users_add, web_backend::web_users_set, web_backend::web_users_delete, web_backend::web_audit
        ]))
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
mod port_tests {
    #[test]
    fn a_busy_port_falls_back_to_another() {
        let _held = std::net::TcpListener::bind(("127.0.0.1", super::PORT)); // may already be taken by something else: also fine
        let l = super::bind_mcp().unwrap();
        let p = l.local_addr().unwrap().port();
        assert_ne!(p, 0);
        assert_eq!(super::MCP_PORT.load(std::sync::atomic::Ordering::SeqCst), p);
        if _held.is_ok() { assert_ne!(p, super::PORT, "the busy port is not handed out twice"); }
    }
}
