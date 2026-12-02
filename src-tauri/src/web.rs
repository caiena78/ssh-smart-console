// The web interface: the same UI page, served over HTTPS to a browser, driving the same sessions as the desktop window.
//
// Off unless the user turns it on in the desktop app, which also sets the first admin. The page is the app's own ui/index.html with
// a small shim (web/shim.js) that carries its invoke()/listen() calls over POST /api/invoke and a WebSocket, so nothing in the UI is
// copied. Every call passes through required_role(): a command not listed there does not exist for the web (quit, file dialogs).
// Users and roles are kept in web.json (passwords only as argon2id hashes); sign-in is rate limited; sessions are cookies
// (HttpOnly, Secure, SameSite=Strict); which client addresses may connect is the user's choice (a list, or open to all).
use crate::scope::Mode;
use argon2::{Algorithm, Argon2, Params, Version};
use axum::{
    extract::{
        ws::{Message, WebSocketUpgrade},
        ConnectInfo, DefaultBodyLimit, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

const SHIM: &str = include_str!("../web/shim.js");
const LOGIN: &str = include_str!("../web/login.html");
const COOKIE: &str = "sshc_sid";
const IDLE: Duration = Duration::from_secs(2 * 3600);
const LIFETIME: Duration = Duration::from_secs(12 * 3600);

// ---------- roles ----------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self { Role::Viewer => "viewer", Role::Operator => "operator", Role::Admin => "admin" }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s { "viewer" => Some(Role::Viewer), "operator" => Some(Role::Operator), "admin" => Some(Role::Admin), _ => None }
    }
}

/// Every command the window can send, and the least role that may send it over the web. A command that is not here is refused,
/// so a command added to the app later is closed to the web until someone decides. None = never over the web.
///  viewer   sees the sessions' output and the saved sessions
///  operator also opens sessions, types into them, runs plugins
///  admin    everything else: settings, saved sessions, vault, NetBox, plugins' code, AI switches, the local terminal, users
pub fn required_role(cmd: &str) -> Option<Role> {
    use Role::*;
    Some(match cmd {
        "config_load" | "mcp_status" | "vault_status" | "hc_status" | "plugin_list" | "ssh_list" | "ssh_snapshot" | "policy_get" | "policy_test" | "policy_summary" | "policy_preset" | "web_me" | "app_info" => Viewer,
        "ssh_connect" | "serial_connect" | "serial_ports" | "serial_break" | "ssh_write" | "ssh_resize" | "ssh_close" | "ssh_rename"
        | "set_active" | "set_pager" | "plugin_run" | "plugin_read" | "secret_resolve" | "vault_list" | "vault_touch" => Operator,
        "config_save" | "ssh_forget_host_key" | "log_start" | "log_stop" | "policy_set" | "set_app_control" | "app_reply"
        | "vault_create" | "vault_unlock" | "vault_lock" | "vault_change_password" | "vault_save_credential" | "vault_delete_credential"
        | "vault_reveal" | "vault_netbox_get" | "vault_netbox_set" | "vault_set_idle" | "netbox_test" | "netbox_fetch"
        | "plugin_write" | "plugin_remove" | "hc_defaults" | "hc_login" | "hc_use_cli" | "hc_logout" | "secret_list" | "secret_set"
        | "secret_delete" | "secret_sync" | "secret_layout" | "prompt_info" | "prompt_use_default" | "prompt_reset" | "prompt_read"
        | "prompt_write" | "pty_start" | "pty_write" | "pty_resize" | "pty_kill" | "pty_list" | "pty_snapshot" | "shells"
        | "web_users_list" | "web_users_add" | "web_users_set" | "web_users_delete" | "web_audit" => Admin,
        // these open a file dialog or an editor on the computer the app runs on, or end the app
        "quit" | "export_sessions" | "import_sessions" | "vault_backup" | "prompt_choose" | "prompt_open" => return None,
        _ => return None,
    })
}

/// Who may see an event the app emits.
pub fn event_visible(role: Role, event: &str) -> bool {
    match event {
        "ssh-data" | "ssh-closed" | "ssh-opened" | "ssh-renamed" | "log-error" | "web-resync" | "config-changed" | "policy-changed" | "scope-changed" => true,
        "vault-locked" | "prompt-problem" => role >= Role::Operator,
        "pty-data" | "pty-exit" | "pty-opened" | "app-request" => role >= Role::Admin,
        _ => false,
    }
}

// ---------- configuration and users ----------

#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    salt: String,
    hash: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub last_login: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Allow clients from any address. Otherwise only the addresses in `allow` (and this computer) may connect.
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub users: Vec<User>,
    /// Who sees which sessions and terminals; see scope.rs. Changeable while the server runs.
    #[serde(default)]
    pub visibility: Mode,
}

fn default_bind() -> String { "127.0.0.1".into() }
fn default_port() -> u16 { 8443 }

impl Default for Config {
    fn default() -> Self {
        Config { enabled: false, bind: default_bind(), port: default_port(), open: false, allow: vec![], users: vec![], visibility: Mode::default() }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (s.len() % 2 == 0).then(|| ())?;
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

fn argon(pw: &str, salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    // OWASP's minimum for argon2id: 19 MiB, 2 passes, 1 lane
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19456, 2, 1, Some(32)).expect("params"));
    a.hash_password_into(pw.as_bytes(), salt, &mut out).expect("argon2");
    out
}

fn make_user(name: &str, password: &str, role: Role) -> User {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    User { name: name.into(), role, salt: hex(&salt), hash: hex(&argon(password, &salt)), disabled: false,
           created: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(), last_login: String::new() }
}

fn check_password(u: &User, password: &str) -> bool {
    match (unhex(&u.salt), unhex(&u.hash)) {
        (Some(salt), Some(hash)) => crate::vault::same(&argon(password, &salt), &hash),
        _ => false,
    }
}

pub fn valid_user_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.@-".contains(c))
}

fn check_new_password(name: &str, p: &str) -> Result<(), String> {
    if p.chars().count() < 10 {
        return Err("The password must be at least 10 characters.".into());
    }
    if p.len() > 200 || p.chars().any(|c| c.is_control()) {
        return Err("The password is too long or has a control character.".into());
    }
    if p.eq_ignore_ascii_case(name) {
        return Err("The password may not be the user name.".into());
    }
    Ok(())
}

// ---------- which clients may connect ----------

pub(crate) fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (ip, len) = match s.split_once('/') {
        Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l.parse::<u8>().ok()?)),
        None => (s.parse::<IpAddr>().ok()?, None),
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    (len <= max).then(|| (ip.to_canonical(), len))
}

pub(crate) fn cidr_contains(net: (IpAddr, u8), ip: IpAddr) -> bool {
    let bits = |ip: IpAddr| -> Option<u128> {
        match ip { IpAddr::V4(v) => Some(u32::from(v) as u128), IpAddr::V6(v) => Some(u128::from(v)) }
    };
    let (n, ip) = (net.0.to_canonical(), ip.to_canonical());
    if n.is_ipv4() != ip.is_ipv4() {
        return false;
    }
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let shift = width - net.1 as u32;
    match (bits(n), bits(ip)) {
        (Some(a), Some(b)) => shift >= 128 || (a >> shift) == (b >> shift),
        _ => false,
    }
}

pub fn permits(cfg: &Config, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    cfg.open || ip.is_loopback() || cfg.allow.iter().filter_map(|a| parse_cidr(a)).any(|n| cidr_contains(n, ip))
}

// ---------- sign-in state ----------

struct Sess {
    user: String,
    created: Instant,
    last: Instant,
}

#[derive(Default)]
struct Fail {
    count: u32,
    until: Option<Instant>,
    last: Option<Instant>,
}

#[derive(Default)]
struct AuthState {
    sessions: HashMap<String, Sess>,
    by_ip: HashMap<IpAddr, Fail>,
    by_user: HashMap<String, Fail>,
    /// Addresses a user has signed in from since the app started. Strangers' failures lock a user name, so without this anyone could
    /// keep the real user out by failing 20 times; an address that has proved it is them still gets its own try (the per-address limit applies).
    known: HashMap<String, Vec<IpAddr>>,
}

fn wait_for(f: &Fail, threshold: u32) -> Option<u64> {
    let until = f.until?;
    (f.count >= threshold && until > Instant::now()).then(|| (until - Instant::now()).as_secs() + 1)
}

fn bump(f: &mut Fail, threshold: u32, base: u64) {
    f.count += 1;
    f.last = Some(Instant::now());
    if f.count >= threshold {
        let secs = (base << (f.count - threshold).min(6)).min(900);
        f.until = Some(Instant::now() + Duration::from_secs(secs));
    }
}

impl AuthState {
    /// Seconds to wait before another attempt, if this address or this user name has failed too often.
    fn locked(&self, ip: IpAddr, user: &str) -> Option<u64> {
        let a = self.by_ip.get(&ip).and_then(|f| wait_for(f, 5));
        let known = self.known.get(user).is_some_and(|v| v.contains(&ip));
        let b = if known { None } else { self.by_user.get(user).and_then(|f| wait_for(f, 20)) };
        a.max(b)
    }
    fn failed(&mut self, ip: IpAddr, user: &str) {
        bump(self.by_ip.entry(ip).or_default(), 5, 30);
        bump(self.by_user.entry(user.to_string()).or_default(), 20, 60);
        let old = Instant::now() - Duration::from_secs(3600);
        self.by_ip.retain(|_, f| f.last.is_some_and(|l| l > old));
        self.by_user.retain(|_, f| f.last.is_some_and(|l| l > old));
    }
    /// Start a session, dropping the expired ones first: an abandoned session is otherwise only removed when its own cookie is used again.
    fn start(&mut self, sid: String, user: String) {
        self.sessions.retain(|_, s| s.last.elapsed() <= IDLE && s.created.elapsed() <= LIFETIME);
        let now = Instant::now();
        self.sessions.insert(sid, Sess { user, created: now, last: now });
    }
    fn succeeded(&mut self, ip: IpAddr, user: &str) {
        self.by_ip.remove(&ip);
        self.by_user.remove(user);
        let v = self.known.entry(user.to_string()).or_default();
        if !v.contains(&ip) {
            if v.len() >= 20 {
                v.remove(0);
            }
            v.push(ip);
        }
    }
}

// ---------- the pieces the app provides ----------

pub type Fut = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;

pub trait Backend: Send + Sync + 'static {
    /// Run one app command (already checked against the caller's role).
    fn invoke(&self, cmd: &str, args: Value, role: Role, user: &str) -> Fut;
    /// Whether an event is for this user: events about a session or terminal go to the people who may see it (scope.rs). The role
    /// check (event_visible) has already been made.
    fn event_allowed(&self, user: &str, role: Role, name: &str, payload: &Value) -> bool;
    /// A file of the UI, by path ("index.html", "vendor/xterm.js"), and its content type.
    fn asset(&self, path: &str) -> Option<(Vec<u8>, String)>;
}

type Event = (String, Value);

fn bus() -> &'static broadcast::Sender<Event> {
    static BUS: OnceLock<broadcast::Sender<Event>> = OnceLock::new();
    BUS.get_or_init(|| broadcast::channel(4096).0)
}

/// Tell the web clients about an event (the app emits the same event to its own window).
pub fn publish(name: &str, payload: &Value) {
    if bus().receiver_count() == 0 {
        return; // no web page is connected: skip the copy (the terminal output goes through here)
    }
    let _ = bus().send((name.to_string(), payload.clone())); // nobody listening is fine
}

struct Shared {
    shutdown: tokio::sync::watch::Sender<u64>, // bumped when the server is stopped, so open event streams end at once
    cfg: Mutex<Config>,
    auth: Mutex<AuthState>,
    hashing: tokio::sync::Semaphore, // limits password checks running at once: each one uses ~19 MiB and a core
    backend: Arc<dyn Backend>,
    dir: PathBuf,
}

/// Password checks allowed at the same time. A sign-in flood waits for these instead of using all the memory.
const HASHES_AT_ONCE: usize = 4;

struct Running {
    handle: axum_server::Handle,
    addr: SocketAddr,
}

pub struct Web {
    sh: Arc<Shared>,
    running: Mutex<Option<Running>>,
}

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

impl Shared {
    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&*self.cfg.lock().unwrap()).map_err(|e| e.to_string())?;
        crate::vault::write_atomic(&self.dir.join("web.json"), &text)
    }

    fn audit(&self, ip: &str, user: &str, what: &str) {
        use std::io::Write;
        let path = self.dir.join("web-audit.log");
        if std::fs::metadata(&path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
            let _ = std::fs::rename(&path, self.dir.join("web-audit.1.log"));
        }
        let clean = |s: &str| s.replace(['\n', '\r', '|'], " ");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{} | {} | {} | {}", now(), clean(ip), clean(user), clean(what));
        }
    }

    /// The signed-in user for this cookie (touching the session), if the session and the user are both still good.
    fn who(&self, headers: &HeaderMap) -> Option<(String, Role, String)> {
        let sid = cookie(headers, COOKIE)?;
        let user = {
            let mut a = self.auth.lock().unwrap();
            let s = a.sessions.get_mut(&sid)?;
            if s.last.elapsed() > IDLE || s.created.elapsed() > LIFETIME {
                a.sessions.remove(&sid);
                return None;
            }
            s.last = Instant::now();
            s.user.clone()
        };
        let cfg = self.cfg.lock().unwrap();
        let u = cfg.users.iter().find(|u| u.name == user && !u.disabled)?; // a disabled or deleted user is out at once
        Some((u.name.clone(), u.role, sid))
    }

    fn drop_sessions_of(&self, user: &str) {
        self.auth.lock().unwrap().sessions.retain(|_, s| s.user != user);
    }

    fn enabled_admins(cfg: &Config) -> usize {
        cfg.users.iter().filter(|u| u.role == Role::Admin && !u.disabled).count()
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

// ---------- user management (used by the desktop window and, for admins, the web) ----------

impl Web {
    pub fn users_list(&self) -> Value {
        let cfg = self.sh.cfg.lock().unwrap();
        Value::Array(cfg.users.iter().map(|u| json!({"name": u.name, "role": u.role.name(), "disabled": u.disabled, "created": u.created, "lastLogin": u.last_login})).collect())
    }

    pub fn users_add(&self, name: &str, password: &str, role: Role) -> Result<(), String> {
        let name = name.trim();
        if !valid_user_name(name) {
            return Err("A user name uses letters, digits and _ . @ - (up to 40 characters).".into());
        }
        check_new_password(name, password)?;
        {
            let mut cfg = self.sh.cfg.lock().unwrap();
            if cfg.users.iter().any(|u| u.name.eq_ignore_ascii_case(name)) {
                return Err(format!("There is already a user named {name}."));
            }
            cfg.users.push(make_user(name, password, role));
        }
        self.sh.save()
    }

    pub fn users_set(&self, name: &str, role: Option<Role>, disabled: Option<bool>, password: Option<&str>) -> Result<(), String> {
        if let Some(p) = password {
            check_new_password(name, p)?;
        }
        {
            let mut cfg = self.sh.cfg.lock().unwrap();
            let mut next = cfg.clone();
            let u = next.users.iter_mut().find(|u| u.name == name).ok_or("There is no such user.")?;
            if let Some(r) = role { u.role = r; }
            if let Some(d) = disabled { u.disabled = d; }
            if let Some(p) = password { *u = User { role: u.role, disabled: u.disabled, last_login: u.last_login.clone(), ..make_user(&u.name, p, u.role) }; }
            if Shared::enabled_admins(&next) == 0 {
                return Err("There must always be one enabled admin.".into());
            }
            *cfg = next;
        }
        if disabled == Some(true) || password.is_some() {
            self.sh.drop_sessions_of(name);
        }
        self.sh.save()
    }

    pub fn users_delete(&self, name: &str) -> Result<(), String> {
        {
            let mut cfg = self.sh.cfg.lock().unwrap();
            let mut next = cfg.clone();
            let before = next.users.len();
            next.users.retain(|u| u.name != name);
            if next.users.len() == before {
                return Err("There is no such user.".into());
            }
            if Shared::enabled_admins(&next) == 0 {
                return Err("There must always be one enabled admin.".into());
            }
            *cfg = next;
        }
        self.sh.drop_sessions_of(name);
        self.sh.save()
    }

    pub fn audit_tail(&self, n: usize) -> Vec<String> {
        let text = std::fs::read_to_string(self.sh.dir.join("web-audit.log")).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(n)..].iter().map(|l| l.to_string()).collect()
    }

    /// Everything the desktop settings window shows.
    pub fn status(&self) -> Value {
        let cfg = self.sh.cfg.lock().unwrap();
        let running = self.running.lock().unwrap();
        let signed_in = { let a = self.sh.auth.lock().unwrap(); a.sessions.values().filter(|s| s.last.elapsed() <= IDLE).count() };
        let fingerprint = cert_paths(&self.sh.dir).0.exists().then(|| fingerprint_of(&self.sh.dir)).flatten();
        json!({"enabled": cfg.enabled, "running": running.is_some(), "addr": running.as_ref().map(|r| r.addr.to_string()),
               "bind": cfg.bind, "port": cfg.port, "open": cfg.open, "allow": cfg.allow, "users": cfg.users.len(),
               "hasAdmin": Shared::enabled_admins(&cfg) > 0, "signedIn": signed_in, "fingerprint": fingerprint, "visibility": cfg.visibility.name()})
    }
}

// ---------- settings (desktop only) and the server's life ----------

pub struct Settings {
    pub enabled: bool,
    pub bind: String,
    pub port: u16,
    pub open: bool,
    pub allow: Vec<String>,
}

fn cert_paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("web-cert.pem"), dir.join("web-key.pem"))
}

fn fingerprint_of(dir: &Path) -> Option<String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let pem = std::fs::read_to_string(cert_paths(dir).0).ok()?;
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
    let sum = Sha256::digest(&der);
    Some(sum.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

/// A self-signed certificate, made the first time and kept. Browsers warn about it once; the fingerprint is shown in the app so
/// it can be checked. (Delete web-cert.pem and web-key.pem in the settings folder to make a new one.)
fn ensure_cert(dir: &Path, bind: &str) -> Result<(), String> {
    let (cert, key) = cert_paths(dir);
    if cert.exists() && key.exists() {
        return Ok(());
    }
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for k in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(h) = std::env::var(k) { if !h.is_empty() { names.push(h); } }
    }
    if bind.parse::<IpAddr>().is_ok_and(|ip| !ip.is_unspecified() && !ip.is_loopback()) {
        names.push(bind.to_string());
    }
    let made = rcgen::generate_simple_self_signed(names).map_err(|e| format!("Could not make a certificate: {e}"))?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(&cert, made.cert.pem()).map_err(|e| e.to_string())?;
    write_private(&key, made.key_pair.serialize_pem().as_bytes())
}

/// Write a file only its owner can read (0600 on macOS and Linux; Windows files are already private to the user's profile).
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).and_then(|mut f| f.write_all(bytes)).map_err(|e| format!("Could not write {}: {e}", path.display()))
}

impl Web {
    /// Load web.json from `dir` (nothing is started).
    pub fn new(dir: PathBuf, backend: Arc<dyn Backend>) -> Web {
        let cfg = std::fs::read_to_string(dir.join("web.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Web { sh: Arc::new(Shared { shutdown: tokio::sync::watch::channel(0).0, cfg: Mutex::new(cfg), auth: Mutex::new(AuthState::default()), hashing: tokio::sync::Semaphore::new(HASHES_AT_ONCE), backend, dir }), running: Mutex::new(None) }
    }

    pub fn enabled(&self) -> bool {
        self.sh.cfg.lock().unwrap().enabled
    }

    /// Who sees which sessions and terminals (see scope.rs).
    pub fn visibility(&self) -> Mode {
        self.sh.cfg.lock().unwrap().visibility
    }

    /// Change it, and save it. The server keeps running: it takes effect at once.
    pub fn set_visibility(&self, m: Mode) -> Result<(), String> {
        self.sh.cfg.lock().unwrap().visibility = m;
        self.sh.save()
    }

    /// Apply the desktop window's choices; start or stop the server to match. The first time, `first_admin` (name, password) is required.
    /// Check the choices and save them (and the first admin, if one is needed). Starts or stops nothing: the command line uses this on its own.
    pub fn apply(&self, s: &Settings, first_admin: Option<(String, String)>) -> Result<(), String> {
        if s.port == 0 {
            return Err("Choose a port from 1 to 65535.".into());
        }
        let ip: IpAddr = s.bind.trim().parse().map_err(|_| "The address to listen on must be an IP address such as 127.0.0.1 or 0.0.0.0.")?;
        for a in &s.allow {
            if parse_cidr(a).is_none() {
                return Err(format!("{a:?} is not an address or range such as 10.1.2.3 or 10.1.2.0/24."));
            }
        }
        if s.enabled && !ip.is_loopback() && !s.open && s.allow.is_empty() {
            return Err("Say who may connect: list the allowed addresses, or tick the box to allow every address.".into());
        }
        if s.enabled && Shared::enabled_admins(&self.sh.cfg.lock().unwrap()) == 0 {
            let (n, p) = first_admin.ok_or("Set the admin user name and password first.")?;
            self.users_add(&n, &p, Role::Admin)?;
        }
        {
            let mut c = self.sh.cfg.lock().unwrap();
            c.enabled = s.enabled;
            c.bind = ip.to_string();
            c.port = s.port;
            c.open = s.open;
            c.allow = s.allow.iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
        }
        self.sh.save()
    }

    /// The certificate's fingerprint, making the certificate first if there is none yet.
    pub fn certificate_fingerprint(&self) -> Result<String, String> {
        let bind = self.sh.cfg.lock().unwrap().bind.clone();
        ensure_cert(&self.sh.dir, &bind)?;
        fingerprint_of(&self.sh.dir).ok_or_else(|| "Could not read the certificate.".to_string())
    }

    pub async fn configure(&self, s: Settings, first_admin: Option<(String, String)>) -> Result<(), String> {
        self.apply(&s, first_admin)?;
        self.stop();
        if s.enabled {
            let ip: IpAddr = s.bind.trim().parse().map_err(|_| "The address to listen on must be an IP address.".to_string())?;
            let addr = SocketAddr::new(ip, s.port);
            if let Err(e) = self.start_on(addr).await {
                self.sh.cfg.lock().unwrap().enabled = false; // do not leave it "on" when it did not start
                let _ = self.sh.save();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Start at launch if it was left on.
    pub async fn start_if_enabled(&self) -> Result<(), String> {
        let (on, ip, port) = { let c = self.sh.cfg.lock().unwrap(); (c.enabled, c.bind.clone(), c.port) };
        if !on {
            return Ok(());
        }
        let ip: IpAddr = ip.parse().map_err(|_| "web.json has a bad address.".to_string())?;
        self.start_on(SocketAddr::new(ip, port)).await.map(|_| ())
    }

    pub fn stop(&self) {
        if let Some(r) = self.running.lock().unwrap().take() {
            r.handle.shutdown(); // closes the listener and the ordinary connections
        }
        self.sh.shutdown.send_modify(|g| *g += 1); // a WebSocket outlives its connection: tell each one to end
        self.sh.auth.lock().unwrap().sessions.clear();
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.running.lock().unwrap().as_ref().map(|r| r.addr)
    }

    pub async fn start_on(&self, addr: SocketAddr) -> Result<SocketAddr, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        ensure_cert(&self.sh.dir, &addr.ip().to_string())?;
        let (cert, key) = cert_paths(&self.sh.dir);
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await.map_err(|e| format!("Could not read the certificate: {e}"))?;
        let listener = std::net::TcpListener::bind(addr).map_err(|e| format!("Could not listen on {addr}: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let bound = listener.local_addr().map_err(|e| e.to_string())?;
        let handle = axum_server::Handle::new();
        let app = router(self.sh.clone());
        let h2 = handle.clone();
        tauri::async_runtime::spawn(async move {
            let _ = axum_server::from_tcp_rustls(listener, tls).handle(h2).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
        *self.running.lock().unwrap() = Some(Running { handle, addr: bound });
        self.sh.audit("-", "-", &format!("web interface started on {bound}"));
        Ok(bound)
    }
}

// ---------- the HTTP side ----------

fn router(sh: Arc<Shared>) -> Router {
    Router::new()
        .route("/api/login", post(login_h))
        .route("/api/logout", post(logout_h))
        .route("/api/me", get(me_h))
        .route("/api/invoke", post(invoke_h))
        .route("/ws", get(ws_h))
        .fallback(static_h)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(sh.clone(), gate))
        .with_state(sh)
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error": msg}))).into_response()
}

fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    r
}

/// Refuse clients the user has not allowed, before anything else is looked at.
async fn gate(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: axum::extract::Request, next: Next) -> Response {
    let ok = permits(&sh.cfg.lock().unwrap(), peer.ip());
    if !ok {
        return (StatusCode::FORBIDDEN, "This address is not allowed to use this server.").into_response();
    }
    harden(next.run(req).await)
}

/// Every state-changing request must carry this header, which a page on another site cannot add.
fn csrf_ok(headers: &HeaderMap) -> bool {
    headers.get("x-requested-with").and_then(|v| v.to_str().ok()) == Some("sshclaude")
}

async fn login_h(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    if !csrf_ok(&headers) {
        return plain(StatusCode::FORBIDDEN, "Bad request.");
    }
    let ip = peer.ip().to_canonical();
    let (user, password) = (req["user"].as_str().unwrap_or("").trim().to_string(), req["password"].as_str().unwrap_or("").to_string());
    if password.len() > 200 || user.len() > 100 {
        return plain(StatusCode::BAD_REQUEST, "Too long.");
    }
    let too_many = |wait: u64| {
        sh.audit(&ip.to_string(), &user, "sign-in refused: too many failures");
        plain(StatusCode::TOO_MANY_REQUESTS, &format!("Too many failed sign-ins. Try again in {wait} seconds."))
    };
    if let Some(wait) = sh.auth.lock().unwrap().locked(ip, &user) {
        return too_many(wait);
    }
    // Wait for a turn at the hashing, and look again once it comes: a flood that all passed the check above is refused here, as soon
    // as its own failures have locked it, instead of every request paying for a hash. The turn is kept until the result is recorded.
    let Ok(_turn) = sh.hashing.acquire().await else { return plain(StatusCode::SERVICE_UNAVAILABLE, "The server is stopping.") };
    if let Some(wait) = sh.auth.lock().unwrap().locked(ip, &user) {
        return too_many(wait);
    }
    // always do the hashing work, so a wrong user name takes as long as a wrong password
    let found = sh.cfg.lock().unwrap().users.iter().find(|u| u.name == user && !u.disabled).cloned();
    let ok = tokio::task::spawn_blocking(move || match found {
        Some(u) => check_password(&u, &password),
        None => { let _ = argon(&password, &[0u8; 16]); false }
    }).await.unwrap_or(false);
    if !ok {
        sh.auth.lock().unwrap().failed(ip, &user);
        sh.audit(&ip.to_string(), &user, "sign-in failed");
        return plain(StatusCode::UNAUTHORIZED, "Wrong user name or password.");
    }
    sh.auth.lock().unwrap().succeeded(ip, &user);
    let role = {
        let mut cfg = sh.cfg.lock().unwrap();
        let u = cfg.users.iter_mut().find(|u| u.name == user);
        match u { Some(u) => { u.last_login = now(); u.role } None => return plain(StatusCode::UNAUTHORIZED, "Wrong user name or password.") }
    };
    let _ = sh.save();
    let sid = random_hex(32);
    sh.auth.lock().unwrap().start(sid.clone(), user.clone());
    sh.audit(&ip.to_string(), &user, "signed in");
    let mut r = Json(json!({"user": user, "role": role.name()})).into_response();
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&format!("{COOKIE}={sid}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200")).unwrap());
    r
}

async fn logout_h(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !csrf_ok(&headers) {
        return plain(StatusCode::FORBIDDEN, "Bad request.");
    }
    if let Some((user, _, sid)) = sh.who(&headers) {
        sh.auth.lock().unwrap().sessions.remove(&sid);
        sh.audit(&peer.ip().to_string(), &user, "signed out");
    }
    let mut r = Json(json!({"ok": true})).into_response();
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&format!("{COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")).unwrap());
    r
}

async fn me_h(State(sh): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    match sh.who(&headers) {
        Some((user, role, _)) => Json(json!({"user": user, "role": role.name()})).into_response(),
        None => plain(StatusCode::UNAUTHORIZED, "Not signed in."),
    }
}

/// Commands that act on the web interface's own users. Admins only, and only over this path or the desktop window.
fn web_users_cmd(web: &WebUsers, cmd: &str, a: &Value) -> Option<Result<Value, String>> {
    let s = |k: &str| a[k].as_str().unwrap_or("");
    Some(match cmd {
        "web_users_list" => Ok(web.list()),
        "web_users_add" => match Role::parse(s("role")) {
            Some(r) => web.add(s("name"), s("password"), r).map(|_| json!(null)),
            None => Err("The role must be admin, operator or viewer.".into()),
        },
        "web_users_set" => {
            let role = match a["role"].as_str() { Some(r) => match Role::parse(r) { Some(r) => Some(r), None => return Some(Err("The role must be admin, operator or viewer.".into())) }, None => None };
            web.set(s("name"), role, a["disabled"].as_bool(), a["password"].as_str()).map(|_| json!(null))
        }
        "web_users_delete" => web.delete(s("name")).map(|_| json!(null)),
        "web_audit" => Ok(json!(web.audit(200))),
        _ => return None,
    })
}

struct WebUsers<'a> { sh: &'a Arc<Shared> }

impl WebUsers<'_> {
    fn web(&self) -> Web {
        // a view onto the same shared state, for user management only (it never starts or stops the server)
        Web { sh: self.sh.clone(), running: Mutex::new(None) }
    }
    fn list(&self) -> Value { self.web().users_list() }
    fn add(&self, n: &str, p: &str, r: Role) -> Result<(), String> { self.web().users_add(n, p, r) }
    fn set(&self, n: &str, r: Option<Role>, d: Option<bool>, p: Option<&str>) -> Result<(), String> { self.web().users_set(n, r, d, p) }
    fn delete(&self, n: &str) -> Result<(), String> { self.web().users_delete(n) }
    fn audit(&self, n: usize) -> Vec<String> { self.web().audit_tail(n) }
}

/// Commands whose use is worth a line in the audit log.
fn audited(cmd: &str) -> bool {
    !matches!(cmd, "ssh_write" | "ssh_resize" | "ssh_snapshot" | "ssh_list" | "config_load" | "mcp_status" | "vault_status" | "hc_status" | "plugin_list"
        | "set_active" | "vault_touch" | "pty_write" | "pty_resize" | "web_me" | "web_audit" | "web_users_list" | "serial_ports")
}

async fn invoke_h(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    if !csrf_ok(&headers) {
        return plain(StatusCode::FORBIDDEN, "Bad request.");
    }
    let Some((user, role, _)) = sh.who(&headers) else {
        return plain(StatusCode::UNAUTHORIZED, "Signed out.");
    };
    let cmd = req["cmd"].as_str().unwrap_or("").to_string();
    let args = if req["args"].is_object() { req["args"].clone() } else { json!({}) };
    let Some(need) = required_role(&cmd) else {
        return plain(StatusCode::NOT_FOUND, "That is not available in the web interface. Use the desktop app for it.");
    };
    if role < need {
        sh.audit(&peer.ip().to_string(), &user, &format!("refused {cmd} (needs {})", need.name()));
        return plain(StatusCode::FORBIDDEN, &format!("Your role ({}) cannot do that; it needs {}.", role.name(), need.name()));
    }
    if cmd == "web_me" {
        return Json(json!({"ok": {"user": user, "role": role.name()}})).into_response();
    }
    let name_arg = args["name"].as_str().unwrap_or("").to_string();
    let out = match web_users_cmd(&WebUsers { sh: &sh }, &cmd, &args) {
        Some(r) => r,
        None => sh.backend.invoke(&cmd, args, role, &user).await,
    };
    if audited(&cmd) {
        let how = if out.is_ok() { "ok" } else { "failed" };
        let extra = if cmd.starts_with("web_users_") { format!(" {name_arg}") } else { String::new() };
        sh.audit(&peer.ip().to_string(), &user, &format!("{cmd}{extra} {how}"));
    }
    match out {
        Ok(v) => Json(json!({"ok": v})).into_response(),
        Err(e) => plain(StatusCode::BAD_REQUEST, &e),
    }
}

async fn ws_h(State(sh): State<Arc<Shared>>, headers: HeaderMap, ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>) -> Response {
    let Some((user, role, sid)) = sh.who(&headers) else { // signed in first: nothing is said to a client that is not
        return plain(StatusCode::UNAUTHORIZED, "Signed out.");
    };
    let Ok(ws) = ws else {
        return plain(StatusCode::BAD_REQUEST, "This address is for the page's live connection.");
    };
    // the page that opens the socket must be this server's own
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if origin.trim_start_matches("https://") != host {
            return plain(StatusCode::FORBIDDEN, "Bad origin.");
        }
    }
    let mut rx = bus().subscribe();
    let mut down = sh.shutdown.subscribe();
    ws.on_upgrade(move |mut sock| async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = down.changed() => break, // the web interface was turned off
                ev = rx.recv() => match ev {
                    Ok((name, payload)) => {
                        if event_visible(role, &name) && sh.backend.event_allowed(&user, role, &name, &payload) && sock.send(Message::Text(json!({"event": name, "payload": payload}).to_string().into())).await.is_err() { break; }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => { // too slow: tell the page to ask for the sessions' state again
                        if sock.send(Message::Text(json!({"event": "web-resync", "payload": null}).to_string().into())).await.is_err() { break; }
                    }
                    Err(_) => break,
                },
                msg = sock.recv() => match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                },
                _ = tick.tick() => {
                    let alive = {
                        let a = sh.auth.lock().unwrap();
                        a.sessions.get(&sid).is_some_and(|s| s.created.elapsed() <= LIFETIME)
                    };
                    if !alive || sock.send(Message::Ping(Vec::new().into())).await.is_err() { break; } // signed out, expired, or gone
                }
            }
        }
    })
}

async fn static_h(State(sh): State<Arc<Shared>>, uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "login" {
        return Html(LOGIN).into_response();
    }
    if sh.who(&headers).is_none() {
        return if path.is_empty() || path == "index.html" { Redirect::to("/login").into_response() } else { plain(StatusCode::UNAUTHORIZED, "Signed out.") };
    }
    if path == "__web/shim.js" {
        return ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SHIM).into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    if path.contains("..") || path.contains('\\') {
        return plain(StatusCode::BAD_REQUEST, "Bad path.");
    }
    match sh.backend.asset(path) {
        Some((bytes, mime)) if path == "index.html" => {
            let html = String::from_utf8_lossy(&bytes).replacen("<head>", "<head>\n<script src=\"/__web/shim.js\"></script>", 1);
            ([(header::CONTENT_TYPE, mime)], html).into_response()
        }
        Some((bytes, mime)) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        None => plain(StatusCode::NOT_FOUND, "Not found."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stub;
    impl Backend for Stub {
        fn event_allowed(&self, _: &str, _: Role, _: &str, _: &Value) -> bool { true }
        fn invoke(&self, cmd: &str, args: Value, _role: Role, _user: &str) -> Fut {
            let cmd = cmd.to_string();
            Box::pin(async move { if cmd == "vault_unlock" { Err("it failed".into()) } else { Ok(json!({"cmd": cmd, "args": args})) } })
        }
        fn asset(&self, path: &str) -> Option<(Vec<u8>, String)> {
            match path {
                "index.html" => Some((b"<html><head><title>x</title></head></html>".to_vec(), "text/html".into())),
                "app.js" => Some((b"1".to_vec(), "text/javascript".into())),
                _ => None,
            }
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sshclaude-web-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn roles_are_ordered_and_unknown_commands_are_closed() {
        assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
        assert_eq!(required_role("ssh_write"), Some(Role::Operator));
        assert_eq!(required_role("vault_reveal"), Some(Role::Admin));
        assert_eq!(required_role("config_load"), Some(Role::Viewer));
        for never in ["quit", "export_sessions", "import_sessions", "vault_backup", "prompt_choose", "prompt_open", "a_command_added_later", ""] {
            assert_eq!(required_role(never), None, "{never}");
        }
        // what a viewer may do is only looking
        for c in ["ssh_write", "ssh_connect", "plugin_run", "config_save", "pty_start", "vault_unlock", "secret_resolve"] {
            assert!(required_role(c).unwrap() > Role::Viewer, "{c}");
        }
        // what an operator may not do: change the app, the vault, the code that runs, the host's shell
        for c in ["config_save", "plugin_write", "vault_reveal", "pty_start", "pty_write", "policy_set", "app_reply", "hc_login", "secret_set", "web_users_add", "log_start", "shells"] {
            assert_eq!(required_role(c), Some(Role::Admin), "{c}");
        }
    }

    #[test]
    fn events_are_shown_by_role() {
        assert!(event_visible(Role::Viewer, "ssh-data") && event_visible(Role::Viewer, "ssh-opened"));
        assert!(!event_visible(Role::Viewer, "vault-locked") && event_visible(Role::Operator, "vault-locked"));
        for e in ["pty-data", "pty-exit", "app-request"] {
            assert!(!event_visible(Role::Operator, e) && event_visible(Role::Admin, e), "{e}");
        }
        assert!(!event_visible(Role::Admin, "something-new"), "unknown events are not forwarded");
    }

    #[test]
    fn passwords_are_hashed_and_checked() {
        let u = make_user("alice", "correct horse battery", Role::Operator);
        assert!(check_password(&u, "correct horse battery") && !check_password(&u, "correct horse batterY") && !check_password(&u, ""));
        assert!(!u.hash.contains("correct") && u.hash.len() == 64 && u.salt.len() == 32);
        let v = make_user("alice", "correct horse battery", Role::Operator);
        assert_ne!(u.hash, v.hash, "each user has their own salt");
        assert!(check_new_password("a", "short").is_err() && check_new_password("alice", "alice").is_err());
        assert!(check_new_password("a", "a long enough password").is_ok());
        assert!(valid_user_name("a.b-c_d@e") && !valid_user_name("") && !valid_user_name("a b") && !valid_user_name("a|b"));
        assert_eq!(unhex("0aff"), Some(vec![10, 255]));
        assert_eq!(unhex("0g"), None);
    }

    #[test]
    fn who_may_connect_is_the_users_choice() {
        let mut c = Config::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(permits(&c, ip("127.0.0.1")) && permits(&c, ip("::1")), "this computer always");
        assert!(!permits(&c, ip("10.1.2.3")), "nobody else until allowed");
        c.allow = vec!["10.1.2.3".into(), "192.168.4.0/24".into(), "fd00::/8".into(), "not an address".into()];
        assert!(permits(&c, ip("10.1.2.3")) && !permits(&c, ip("10.1.2.4")));
        assert!(permits(&c, ip("192.168.4.200")) && !permits(&c, ip("192.168.5.1")));
        assert!(permits(&c, ip("fd12::1")) && !permits(&c, ip("fe80::1")));
        assert!(permits(&c, ip("::ffff:10.1.2.3")), "an IPv4 address that arrives mapped into IPv6 is still that address");
        c.open = true;
        assert!(permits(&c, ip("8.8.8.8")), "open to every address");
        assert!(parse_cidr("10.0.0.0/33").is_none() && parse_cidr("x").is_none() && parse_cidr("10.0.0.0/8").is_some());
        assert!(cidr_contains(parse_cidr("0.0.0.0/0").unwrap(), ip("1.2.3.4")));
    }

    #[test]
    fn repeated_failures_lock_an_address_and_a_user_out_for_longer_each_time() {
        let mut a = AuthState::default();
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        for _ in 0..4 { a.failed(ip, "u1"); }
        assert!(a.locked(ip, "u1").is_none(), "four failures are allowed");
        a.failed(ip, "u1");
        let first = a.locked(ip, "u1").expect("locked at five");
        assert!((1..=31).contains(&first), "{first}");
        assert!(a.locked("10.0.0.10".parse().unwrap(), "u2").is_none(), "other addresses are not affected");
        a.failed(ip, "u1");
        assert!(a.locked(ip, "u1").unwrap() > first, "each failure waits longer");
        a.succeeded(ip, "u1");
        assert!(a.locked(ip, "u1").is_none());
        // many addresses guessing one user name are caught by the per-user limit
        for i in 0..20u8 { a.failed(format!("10.9.0.{i}").parse().unwrap(), "victim"); }
        assert!(a.locked("10.9.9.9".parse().unwrap(), "victim").is_some());
        // ...but they cannot keep out an address the user has already signed in from
        let home: IpAddr = "10.1.1.1".parse().unwrap();
        a.succeeded(home, "victim"); // a sign-in also clears the user's failure count, so the strangers try again afterwards
        for i in 0..20u8 { a.failed(format!("10.8.0.{i}").parse().unwrap(), "victim"); }
        assert!(a.locked(home, "victim").is_none(), "a known address is not shut out by strangers' failures");
        assert!(a.locked("10.9.9.9".parse().unwrap(), "victim").is_some(), "strangers stay locked");
        for _ in 0..5 { a.failed(home, "victim"); }
        assert!(a.locked(home, "victim").is_some(), "the per-address limit still applies to it");
    }

    #[test]
    fn who_sees_what_is_saved_and_changes_without_a_restart() {
        let (w, d) = web("visibility");
        assert_eq!(w.visibility(), Mode::Shared, "shared is the default");
        w.set_visibility(Mode::OwnAdmins).unwrap();
        assert_eq!((w.visibility(), w.status()["visibility"].as_str()), (Mode::OwnAdmins, Some("own-admins")));
        assert_eq!(Web::new(d.clone(), Arc::new(Stub)).visibility(), Mode::OwnAdmins, "it survives a restart");
        std::fs::write(d.join("web.json"), r#"{"enabled": false}"#).unwrap();
        assert_eq!(Web::new(d.clone(), Arc::new(Stub)).visibility(), Mode::Shared, "a config from before this setting existed is shared");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn signing_in_drops_the_sessions_that_have_expired() {
        let mut a = AuthState::default();
        let ago = |secs: u64| Instant::now() - Duration::from_secs(secs);
        let sess = |created: Instant, last: Instant| Sess { user: "u".into(), created, last };
        a.sessions.insert("idle".into(), sess(ago(3600 * 3), ago(3600 * 3)));             // not used for longer than IDLE
        a.sessions.insert("old".into(), sess(ago(3600 * 13), ago(5)));                    // older than LIFETIME, even though in use
        a.sessions.insert("live".into(), sess(ago(60), ago(5)));
        a.start("new".into(), "u".into());
        let mut ids: Vec<_> = a.sessions.keys().cloned().collect();
        ids.sort();
        assert_eq!(ids, ["live", "new"]);
    }

    #[test]
    fn cookies_are_read_by_name() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; sshc_sid=abc123; b=2"));
        assert_eq!(cookie(&h, COOKIE).as_deref(), Some("abc123"));
        assert_eq!(cookie(&h, "zzz"), None);
    }

    fn web(tag: &str) -> (Web, PathBuf) {
        let d = tmp(tag);
        (Web::new(d.clone(), Arc::new(Stub)), d)
    }

    #[test]
    fn users_are_managed_with_a_last_admin_guard_and_survive_a_restart() {
        let (w, d) = web("users");
        w.users_add("root", "a long admin password", Role::Admin).unwrap();
        w.users_add("op", "operator password 1", Role::Operator).unwrap();
        assert!(w.users_add("OP", "operator password 2", Role::Viewer).unwrap_err().contains("already"), "names are not case sensitive");
        assert!(w.users_add("bad name", "operator password 2", Role::Viewer).is_err());
        assert!(w.users_add("x", "short", Role::Viewer).is_err());
        assert!(w.users_set("root", Some(Role::Viewer), None, None).unwrap_err().contains("one enabled admin"), "cannot demote the last admin");
        assert!(w.users_set("root", None, Some(true), None).is_err(), "cannot disable the last admin");
        assert!(w.users_delete("root").is_err(), "cannot delete the last admin");
        w.users_add("root2", "second admin password", Role::Admin).unwrap();
        w.users_set("root", Some(Role::Operator), None, None).unwrap();
        w.users_set("op", None, Some(true), Some("a brand new password")).unwrap();
        w.users_delete("root").unwrap();
        let list = w.users_list();
        assert_eq!(list.as_array().unwrap().len(), 2);
        assert!(!list.to_string().contains("hash") && !list.to_string().contains("salt"), "the list never carries hashes");
        let again = Web::new(d.clone(), Arc::new(Stub));
        assert_eq!(again.users_list(), list, "web.json keeps the users");
        let file = std::fs::read_to_string(d.join("web.json")).unwrap();
        assert!(!file.contains("a brand new password") && !file.contains("second admin password"), "no password is stored");
        assert!(w.users_set("nobody", None, None, None).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_first_admin_is_required_to_turn_it_on_and_who_may_connect_must_be_said() {
        let (w, d) = web("cfg");
        let on = |bind: &str, open: bool, allow: Vec<&str>| Settings { enabled: true, bind: bind.into(), port: 18443, open, allow: allow.into_iter().map(String::from).collect() };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert!(rt.block_on(w.configure(on("127.0.0.1", false, vec![]), None)).unwrap_err().contains("admin user name and password"));
        assert!(!w.enabled(), "nothing is turned on by a refused request");
        let e = rt.block_on(w.configure(on("0.0.0.0", false, vec![]), Some(("root".into(), "a long admin password".into())))).unwrap_err();
        assert!(e.contains("Say who may connect"), "{e}");
        assert!(rt.block_on(w.configure(on("0.0.0.0", false, vec!["bad"]), None)).unwrap_err().contains("not an address"));
        assert!(rt.block_on(w.configure(on("nope", true, vec![]), None)).is_err());
        assert!(w.users_list().as_array().unwrap().is_empty(), "no admin was created by the refused requests");
        let _ = std::fs::remove_dir_all(&d);
    }

    // ----- the real server, over HTTPS, as a browser would use it -----

    fn client() -> ureq::Agent {
        let tls = native_tls::TlsConnector::builder().danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true).build().unwrap();
        ureq::AgentBuilder::new().tls_connector(Arc::new(tls)).redirects(0).timeout(Duration::from_secs(20)).build()
    }

    /// (status, JSON or text body, Set-Cookie value, Location)
    fn http(a: &ureq::Agent, base: &str, method: &str, path: &str, cookie: Option<&str>, csrf: bool, body: Option<Value>) -> (u16, Value, Option<String>, Option<String>) {
        let mut req = a.request(method, &format!("{base}{path}"));
        if let Some(c) = cookie { req = req.set("Cookie", &format!("{COOKIE}={c}")); }
        if csrf { req = req.set("X-Requested-With", "sshclaude"); }
        let res = match body { Some(b) => req.send_json(b), None => req.call() };
        let r = match res { Ok(r) => r, Err(ureq::Error::Status(_, r)) => r, Err(e) => panic!("{method} {path}: {e}") };
        let (code, set, loc) = (r.status(), r.header("set-cookie").map(String::from), r.header("location").map(String::from));
        let text = r.into_string().unwrap_or_default();
        (code, serde_json::from_str(&text).unwrap_or(Value::String(text)), set, loc)
    }

    fn sid(set: &Option<String>) -> String {
        set.as_ref().unwrap().split(';').next().unwrap().trim_start_matches(&format!("{COOKIE}=")).to_string()
    }

    #[test]
    fn a_flood_of_wrong_passwords_is_cut_off_instead_of_every_request_paying_for_a_hash() {
        let (w, d) = web("flood");
        w.users_add("root", "a long admin password", Role::Admin).unwrap();
        let addr = tauri::async_runtime::block_on(w.start_on("127.0.0.1:0".parse().unwrap())).unwrap();
        let (base, a) = (format!("https://127.0.0.1:{}", addr.port()), client());
        // 16 at once from one address, all passing the first lockout check. At most HASHES_AT_ONCE run together, and the requests
        // that wait their turn find the address locked (5 failures) when it comes.
        let codes: Vec<u16> = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..16).map(|_| s.spawn(|| http(&a, &base, "POST", "/api/login", None, true, Some(json!({"user": "root", "password": "wrong password"}))).0)).collect();
            jobs.into_iter().map(|j| j.join().unwrap()).collect()
        });
        assert!(codes.iter().all(|c| *c == 401 || *c == 429), "{codes:?}");
        let (hashed, refused) = (codes.iter().filter(|c| **c == 401).count(), codes.iter().filter(|c| **c == 429).count());
        assert!(hashed >= 5 && refused >= 16 - 8, "hashed {hashed}, refused {refused}: {codes:?}");
        w.stop();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_server_signs_users_in_checks_roles_and_closes_everything_else() {
        let (w, d) = web("server");
        w.users_add("root", "a long admin password", Role::Admin).unwrap();
        w.users_add("op", "operator password 1", Role::Operator).unwrap();
        w.users_add("view", "viewer password 1", Role::Viewer).unwrap();
        let addr = tauri::async_runtime::block_on(w.start_on("127.0.0.1:0".parse().unwrap())).unwrap();
        let (base, a) = (format!("https://127.0.0.1:{}", addr.port()), client());
        let login = |user: &str, pw: &str| http(&a, &base, "POST", "/api/login", None, true, Some(json!({"user": user, "password": pw})));

        // not signed in: pages go to the sign-in page, calls are refused
        let (code, _, _, loc) = http(&a, &base, "GET", "/", None, false, None);
        assert_eq!((code, loc.as_deref()), (303, Some("/login")));
        let (code, body, ..) = http(&a, &base, "GET", "/login", None, false, None);
        assert!(code == 200 && body.as_str().unwrap().contains("Sign in"));
        assert_eq!(http(&a, &base, "POST", "/api/invoke", None, true, Some(json!({"cmd": "config_load"}))).0, 401);
        assert_eq!(http(&a, &base, "GET", "/app.js", None, false, None).0, 401, "the UI's files need a sign-in too");
        assert_eq!(http(&a, &base, "GET", "/ws", None, false, None).0, 401);

        // sign-in: the CSRF header is required, wrong passwords are refused, the cookie is locked down
        assert_eq!(http(&a, &base, "POST", "/api/login", None, false, Some(json!({"user": "root", "password": "a long admin password"}))).0, 403);
        assert_eq!(login("root", "wrong password").0, 401);
        assert_eq!(login("nobody", "a long admin password").0, 401);
        let (code, body, set, _) = login("root", "a long admin password");
        assert_eq!((code, body["role"].as_str()), (200, Some("admin")));
        let flags = set.clone().unwrap();
        assert!(flags.contains("HttpOnly") && flags.contains("Secure") && flags.contains("SameSite=Strict"), "{flags}");
        let admin = sid(&set);

        // the page carries the shim; the shim itself and the UI's files are served; nothing outside them is
        let (_, page, ..) = http(&a, &base, "GET", "/", Some(&admin), false, None);
        assert!(page.as_str().unwrap().contains("<script src=\"/__web/shim.js\"></script>"));
        assert!(http(&a, &base, "GET", "/__web/shim.js", Some(&admin), false, None).1.as_str().unwrap().contains("__TAURI__"));
        assert_eq!(http(&a, &base, "GET", "/app.js", Some(&admin), false, None).0, 200);
        assert_eq!(http(&a, &base, "GET", "/missing.js", Some(&admin), false, None).0, 404);
        assert_eq!(http(&a, &base, "GET", "/api/me", Some(&admin), false, None).1["user"], "root");

        // calls: needs the header, then the role
        let call = |cookie: &str, cmd: &str, args: Value| http(&a, &base, "POST", "/api/invoke", Some(cookie), true, Some(json!({"cmd": cmd, "args": args})));
        assert_eq!(http(&a, &base, "POST", "/api/invoke", Some(&admin), false, Some(json!({"cmd": "config_load"}))).0, 403, "no CSRF header");
        let (code, body, ..) = call(&admin, "config_save", json!({"config": {"x": 1}}));
        assert_eq!((code, &body["ok"]["cmd"]), (200, &json!("config_save")), "{body}");
        assert_eq!(call(&admin, "vault_unlock", json!({})).1["error"], "it failed", "an error from the app comes back as an error");
        for never in ["quit", "export_sessions", "vault_backup", "prompt_open", "not_a_command"] {
            assert_eq!(call(&admin, never, json!({})).0, 404, "{never} does not exist for the web, even for an admin");
        }
        let (_, _, set, _) = login("op", "operator password 1");
        let op = sid(&set);
        assert_eq!(call(&op, "ssh_write", json!({"id": 1, "data": "x"})).0, 200);
        assert_eq!(call(&op, "config_load", json!({})).0, 200);
        for admin_only in ["config_save", "vault_reveal", "plugin_write", "pty_start", "web_users_list", "web_users_add", "web_audit"] {
            let (code, body, ..) = call(&op, admin_only, json!({}));
            assert!(code == 403 && body["error"].as_str().unwrap().contains("operator"), "{admin_only}: {code} {body}");
        }
        let (_, _, set, _) = login("view", "viewer password 1");
        let view = sid(&set);
        assert_eq!(call(&view, "config_load", json!({})).0, 200);
        for c in ["ssh_write", "ssh_connect", "plugin_run", "secret_resolve"] {
            assert_eq!(call(&view, c, json!({})).0, 403, "a viewer cannot {c}");
        }
        assert_eq!(call(&view, "web_me", json!({})).1["ok"]["role"], "viewer");

        // user management over the web, for admins; the guard against locking everyone out holds
        assert_eq!(call(&admin, "web_users_add", json!({"name": "new1", "password": "another long password", "role": "viewer"})).0, 200);
        assert_eq!(call(&admin, "web_users_add", json!({"name": "new1", "password": "another long password", "role": "viewer"})).0, 400);
        assert_eq!(call(&admin, "web_users_add", json!({"name": "new2", "password": "another long password", "role": "boss"})).0, 400);
        assert!(call(&admin, "web_users_list", json!({})).1["ok"].as_array().unwrap().iter().any(|u| u["name"] == "new1"));
        assert_eq!(call(&admin, "web_users_set", json!({"name": "root", "disabled": true})).0, 400, "cannot disable the only admin");
        // a disabled user is out at once, with the cookie they already had
        assert_eq!(call(&admin, "web_users_set", json!({"name": "op", "disabled": true})).0, 200);
        assert_eq!(call(&op, "config_load", json!({})).0, 401);
        assert_eq!(login("op", "operator password 1").0, 401);
        // a changed role applies on the very next call
        assert_eq!(call(&admin, "web_users_set", json!({"name": "view", "role": "operator"})).0, 200);
        assert_eq!(call(&view, "ssh_write", json!({"id": 1, "data": "x"})).0, 200);
        // a new password ends that user's sessions
        assert_eq!(call(&admin, "web_users_set", json!({"name": "view", "password": "a different password"})).0, 200);
        assert_eq!(call(&view, "config_load", json!({})).0, 401);
        assert_eq!(login("view", "a different password").0, 200);

        // the audit log says who did what, and holds no passwords
        let log = w.audit_tail(100).join("\n");
        assert!(log.contains("| root | signed in") && log.contains("sign-in failed") && log.contains("refused config_save (needs admin)") && log.contains("web_users_add new1"), "{log}");
        assert!(!log.contains("password 1") && !log.contains("admin password"), "{log}");

        // signing out ends the session
        assert_eq!(http(&a, &base, "POST", "/api/logout", Some(&admin), true, None).0, 200);
        assert_eq!(call(&admin, "config_load", json!({})).0, 401);

        // five wrong passwords lock the address out, even for the right password
        for _ in 0..5 { assert_eq!(login("ghost", "nope nope nope").0, 401); }
        let (code, body, ..) = login("root", "a long admin password");
        assert!(code == 429 && body["error"].as_str().unwrap().contains("Try again in"), "{code} {body}");

        // stopping closes the door
        w.stop();
        std::thread::sleep(Duration::from_millis(300));
        assert!(std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err(), "still listening after stop");
        let _ = std::fs::remove_dir_all(&d);
    }
}
