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
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::broadcast;

const SHIM: &str = include_str!("../../web/shim.js");
const LOGIN: &str = include_str!("../../web/login.html");
const COOKIE: &str = "sshc_sid";
const IDLE: Duration = Duration::from_secs(2 * 3600);
const LIFETIME: Duration = Duration::from_secs(12 * 3600);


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
    /// Keep a log of connections (web-connections.log in the settings folder). Off unless the user turns it on. Changeable while the server runs.
    #[serde(default)]
    pub log_connections: bool,
}

fn default_bind() -> String { "127.0.0.1".into() }
fn default_port() -> u16 { 8443 }

impl Default for Config {
    fn default() -> Self {
        Config { enabled: false, bind: default_bind(), port: default_port(), open: false, allow: vec![], users: vec![], visibility: Mode::default(), log_connections: false }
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
    /// A user was disabled, deleted or lost admin: end what they started that outlives their sign-in (their terminals and the Claude tokens of those).
    fn user_gone(&self, _user: &str) {}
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
    connlog: crate::connlog::ConnLog, // see connlog.rs; its on/off follows cfg.log_connections
    damaged: Option<String>, // web.json exists but could not be read: nothing is saved over it until someone fixes or deletes it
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
        // serialising and writing are one step: otherwise an older copy can be written after a newer one
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(why) = &self.damaged {
            return Err(why.clone());
        }
        let text = serde_json::to_vec_pretty(&*self.cfg.lock().unwrap()).map_err(|e| e.to_string())?;
        crate::vault::write_atomic(&self.dir.join("web.json"), &text)
    }

    fn audit(&self, ip: &str, user: &str, what: &str) {
        use std::io::Write;
        // one writer at a time: two at the size limit would both rotate, and the second would move the first's new file over the old one
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.dir.join("web-audit.log");
        if std::fs::metadata(&path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
            let _ = std::fs::rename(&path, self.dir.join("web-audit.1.log"));
        }
        // the user name of a failed sign-in is whatever a stranger typed: no control, bidi or line-separator characters reach the file
        let clean = crate::connlog::clean;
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
            if !s.alive() {
                a.sessions.remove(&sid);
                return None;
            }
            s.touch();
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
        let fresh = make_user(name, password, role); // the hashing (~19 MiB, a fraction of a second) is done before taking the lock sign-ins need
        {
            let mut cfg = self.sh.cfg.lock().unwrap();
            if cfg.users.iter().any(|u| u.name.eq_ignore_ascii_case(name)) {
                return Err(format!("There is already a user named {name}."));
            }
            cfg.users.push(fresh);
        }
        self.sh.save()
    }

    pub fn users_set(&self, name: &str, role: Option<Role>, disabled: Option<bool>, password: Option<&str>) -> Result<(), String> {
        if let Some(p) = password {
            check_new_password(name, p)?;
        }
        let fresh = password.map(|p| make_user(name, p, Role::Viewer)); // hashed before taking the lock; only its salt and hash are used
        {
            let mut cfg = self.sh.cfg.lock().unwrap();
            let mut next = cfg.clone();
            let u = next.users.iter_mut().find(|u| u.name == name).ok_or("There is no such user.")?;
            if let Some(r) = role { u.role = r; }
            if let Some(d) = disabled { u.disabled = d; }
            if let Some(f) = fresh { (u.salt, u.hash) = (f.salt, f.hash); }
            if Shared::enabled_admins(&next) == 0 {
                return Err("There must always be one enabled admin.".into());
            }
            *cfg = next;
        }
        // a role change counts too: the live stream fixes the role when it opens, so it must end and sign in again
        if disabled == Some(true) || password.is_some() || role.is_some() {
            self.sh.drop_sessions_of(name);
        }
        if disabled == Some(true) || role.is_some_and(|r| r < Role::Admin) {
            self.sh.backend.user_gone(name);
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
        self.sh.backend.user_gone(name);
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
        let signed_in = { let a = self.sh.auth.lock().unwrap(); a.sessions.values().filter(|s| s.alive()).count() };
        let fingerprint = cert_paths(&self.sh.dir).0.exists().then(|| fingerprint_of(&self.sh.dir)).flatten();
        json!({"enabled": cfg.enabled, "running": running.is_some(), "addr": running.as_ref().map(|r| r.addr.to_string()),
               "bind": cfg.bind, "port": cfg.port, "open": cfg.open, "allow": cfg.allow, "users": cfg.users.len(),
               "hasAdmin": Shared::enabled_admins(&cfg) > 0, "signedIn": signed_in, "fingerprint": fingerprint, "visibility": cfg.visibility.name(),
               "logConnections": cfg.log_connections, "logFile": self.sh.connlog.file()})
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
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).and_then(|mut f| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?; // a file that already existed keeps its old mode otherwise
        }
        f.write_all(bytes)
    }).map_err(|e| format!("Could not write {}: {e}", path.display()))
}

impl Web {
    /// Load web.json from `dir` (nothing is started).
    pub fn new(dir: PathBuf, backend: Arc<dyn Backend>) -> Web {
        // no file: a fresh start. A file that cannot be read is NOT a fresh start: it would drop every user and then be overwritten by the next save
        let path = dir.join("web.json");
        let (cfg, damaged): (Config, Option<String>) = match std::fs::read_to_string(&path) {
            Ok(t) => match serde_json::from_str(&t) {
                Ok(c) => (c, None),
                Err(e) => (Config::default(), Some(format!("{} is damaged ({e}). Fix or delete it, then try again; nothing is saved over it until then.", path.display()))),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Config::default(), None),
            Err(e) => (Config::default(), Some(format!("Cannot read {}: {e}", path.display()))),
        };
        let connlog = crate::connlog::ConnLog::with_path(dir.join("web-connections.log"), cfg.log_connections);
        Web { sh: Arc::new(Shared { shutdown: tokio::sync::watch::channel(0).0, cfg: Mutex::new(cfg), auth: Mutex::new(AuthState::default()), hashing: tokio::sync::Semaphore::new(HASHES_AT_ONCE), backend, dir, connlog, damaged }), running: Mutex::new(None) }
    }

    pub fn enabled(&self) -> bool {
        self.sh.cfg.lock().unwrap().enabled
    }

    /// Why web.json could not be read, if it could not (it then reads as "off", which is not the reason).
    pub fn damaged(&self) -> Option<&str> {
        self.sh.damaged.as_deref()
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

    /// Turn the connection log on or off, and save the choice. It takes effect at once, without restarting the server.
    pub fn set_log(&self, on: bool) -> Result<(), String> {
        self.sh.cfg.lock().unwrap().log_connections = on;
        self.sh.connlog.set_on(on);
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
        if let Some(why) = &self.sh.damaged {
            return Err(why.clone());
        }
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
        let (h2, sh) = (handle.clone(), self.sh.clone());
        tauri::async_runtime::spawn(async move {
            if let Err(e) = axum_server::from_tcp_rustls(listener, tls).handle(h2).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await {
                sh.audit("-", "-", &format!("web interface stopped: {e}")); // otherwise it would just stop answering, with no word why
            }
        });
        *self.running.lock().unwrap() = Some(Running { handle, addr: bound });
        self.sh.audit("-", "-", &format!("web interface started on {bound}"));
        Ok(bound)
    }
}

mod access;
mod auth;
mod http;
mod roles;
#[cfg(test)]
mod tests;

pub use access::*;
pub use auth::*;
use http::*;
pub use roles::*;
