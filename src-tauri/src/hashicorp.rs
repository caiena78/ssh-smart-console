// The HashiCorp Vault client: sign in with the `vault` CLI (OIDC, in a private browser window), then read KV version 2 secrets with
// the token. The token lives in memory only, for at most MAX_HOURS. What is done with a secret (placeholders, the policy that keeps
// it from the AI) is secrets.rs.
use crate::secrets::valid_path;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

const MAX_HOURS: u64 = 8;
const LOGIN_WAIT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct HcSession {
    pub addr: String,
    pub ns: String,
    token: Zeroizing<String>,
    pub who: String,
    pub expires: Instant,
    wall: SystemTime, // the same moment by the wall clock: on macOS/Linux an Instant stops while the computer sleeps
}

impl HcSession {
    pub fn valid(&self) -> bool {
        Instant::now() < self.expires && SystemTime::now() < self.wall
    }
    pub fn minutes_left(&self) -> u64 {
        let wall = self.wall.duration_since(SystemTime::now()).unwrap_or_default();
        self.expires.saturating_duration_since(Instant::now()).min(wall).as_secs() / 60
    }
    /// The same token (signing in again with the CLI's login gives the token already held).
    pub fn same_token(&self, o: &HcSession) -> bool {
        self.addr == o.addr && *self.token == *o.token
    }
    fn set_expiry(&mut self, d: Duration) {
        (self.expires, self.wall) = (Instant::now() + d, SystemTime::now() + d);
    }
}

/// A mount name or role.
fn valid_word(s: &str) -> bool {
    s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "_./-".contains(c))
}

/// https://, or http:// only for this computer: the token goes in a header on every request, so it must not cross a network in the clear.
pub fn valid_addr(a: &str) -> bool {
    if a.contains(char::is_whitespace) || a.len() >= 200 || a.chars().any(|c| c.is_control()) || a.contains('@') {
        return false;
    }
    if a.starts_with("https://") {
        return true;
    }
    let Some(rest) = a.strip_prefix("http://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match host.strip_prefix('[') { Some(v6) => v6.split(']').next().unwrap_or("").to_string().replace("::1", "[::1]"), None => host.split(':').next().unwrap_or("").to_string() };
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]")
}

// ---------- talking to HashiCorp Vault ----------

fn call(s: &HcSession, method: &str, path: &str) -> Result<Value, String> {
    // the OS certificate store, as for NetBox, but no redirects: ureq would carry X-Vault-Token to wherever one points, even http://
    let tls = native_tls::TlsConnector::new().map_err(|e| format!("Could not set up TLS: {e}"))?;
    let agent = ureq::AgentBuilder::new().tls_connector(std::sync::Arc::new(tls)).timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(120)).redirects(0).build();
    let mut req = agent.request(method, &format!("{}{}", s.addr, path)).set("X-Vault-Token", &s.token).set("Accept", "application/json");
    if !s.ns.is_empty() {
        req = req.set("X-Vault-Namespace", &s.ns);
    }
    match req.call() {
        Ok(r) if (300..400).contains(&r.status()) => Err(format!("HashiCorp Vault at {} sent {path} on to another address, so the token was not sent there. Use the address it points to (the active node).", s.addr)),
        Ok(r) => serde_json::from_reader(r.into_reader().take(16 << 20)).or_else(|_| Ok(json!({}))), // a secret is small: no endless body
        Err(ureq::Error::Status(401, _)) => Err("HashiCorp Vault refused the login (it may have expired). Sign in again.".into()),
        Err(ureq::Error::Status(403, _)) => Err(format!("HashiCorp Vault denied {path}: your policy does not allow it.")),
        Err(ureq::Error::Status(404, _)) => Err(format!("HashiCorp Vault has nothing at {path}.")),
        Err(ureq::Error::Status(c, _)) => Err(format!("HashiCorp Vault answered HTTP {c} for {path}.")),
        Err(ureq::Error::Transport(t)) => Err(format!("Could not reach HashiCorp Vault at {}: {t}", s.addr)),
    }
}

/// The data of a KV version 2 secret, as JSON.
pub fn kv_read(s: &HcSession, kv: &str, path: &str) -> Result<Value, String> {
    if !valid_word(kv) || !valid_path(kv) || !valid_path(path) { // valid_path on the mount too: no . or .. segment that the URL would rewrite
        return Err(format!("{kv:?}/{path:?} is not a valid secret location."));
    }
    let v = call(s, "GET", &format!("/v1/{kv}/data/{path}"))?;
    match &v["data"]["data"] {
        d if d.is_object() => Ok(d.clone()),
        _ => Err(format!("{kv}/{path} is not a KV version 2 secret (or was deleted).")),
    }
}

pub fn revoke(s: &HcSession) {
    let _ = call(s, "POST", "/v1/auth/token/revoke-self");
}

/// The first https:// link on a line of the CLI's output.
fn first_https(line: &str) -> Option<String> {
    let i = line.find("https://")?;
    let url = line[i..].split_whitespace().next()?;
    (!url.chars().any(|c| c.is_control())).then(|| url.to_string())
}

/// Open `url` in a private window of `browser` (edge, chrome, firefox) or the default browser.
fn open_private(browser: &str, url: &str) -> Result<(), String> {
    let (flag, names): (&str, &[&str]) = match (browser, cfg!(windows)) {
        ("edge", true) => ("--inprivate", &["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"]),
        ("chrome", true) => ("--incognito", &["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"]),
        ("firefox", true) => ("-private-window", &["C:\\Program Files\\Mozilla Firefox\\firefox.exe", "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe"]),
        ("edge", false) => ("--inprivate", &["microsoft-edge", "microsoft-edge-stable"]),
        ("chrome", false) => ("--incognito", &["google-chrome", "chromium", "chromium-browser"]),
        ("firefox", false) => ("-private-window", &["firefox"]),
        _ => ("", &[]),
    };
    if names.is_empty() {
        // the default browser (not private): the user asked for it by name
        let (exe, args): (&str, Vec<&str>) = if cfg!(windows) { ("rundll32", vec!["url.dll,FileProtocolHandler", url]) } else if cfg!(target_os = "macos") { ("open", vec![url]) } else { ("xdg-open", vec![url]) };
        return Command::new(exe).args(args).spawn().map(|_| ()).map_err(|e| format!("Could not open the browser: {e}"));
    }
    for n in names {
        if Command::new(n).args([flag, url]).spawn().is_ok() {
            return Ok(());
        }
    }
    Err(format!("Could not find {browser} to open a private window. Choose another browser in the HashiCorp Vault settings."))
}

/// Sign in with `vault login -method=oidc` (the CLI must be installed). Opens the login link in a private browser window, waits
/// for the user to finish (up to 5 minutes), and keeps the token in memory only (-no-store: nothing is written to ~/.vault-token).
pub fn login(addr: &str, ns: &str, mount: &str, role: &str, browser: &str) -> Result<HcSession, String> {
    let addr = addr.trim().trim_end_matches('/').to_string();
    if !valid_addr(&addr) {
        return Err("The HashiCorp Vault address must look like https://vault.example.com:8200".into());
    }
    if !valid_word(mount) || !valid_word(role) || !valid_word(ns) {
        return Err("The namespace, OIDC mount and role may only use letters, digits and _ . / -".into());
    }
    let mut cmd = Command::new("vault");
    cmd.arg("login").arg("-method=oidc");
    if !mount.is_empty() {
        cmd.arg(format!("-path={mount}"));
    }
    cmd.args(["-no-store", "-token-only", "skip_browser=true"]); // flags first: the CLI stops parsing flags at the first key=value
    if !role.is_empty() {
        cmd.arg(format!("role={role}"));
    }
    cmd.env("VAULT_ADDR", &addr).env_remove("VAULT_TOKEN").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if ns.is_empty() { cmd.env_remove("VAULT_NAMESPACE"); } else { cmd.env("VAULT_NAMESPACE", ns); }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| format!("Could not run the vault command ({e}). Install the HashiCorp Vault CLI and put it on the PATH."))?;
    let (mut so, se) = (child.stdout.take().ok_or("no stdout")?, child.stderr.take().ok_or("no stderr")?);
    let out = std::thread::spawn(move || { let mut s = String::new(); let _ = so.read_to_string(&mut s); s });
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || { for l in BufReader::new(se).lines().map_while(Result::ok) { let _ = tx.send(l); } });
    let (start, mut opened, mut said) = (Instant::now(), false, Vec::<String>::new());
    let status = loop {
        loop {
            let line = match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(l) => l,
                Err(mpsc::RecvTimeoutError::Disconnected) => { std::thread::sleep(Duration::from_millis(100)); break } // stderr closed: still wait between polls
                Err(_) => break,
            };
            if !opened {
                if let Some(url) = first_https(&line) {
                    if let Err(e) = open_private(browser, &url) {
                        let _ = child.kill();
                        let _ = child.wait(); // reap it, so no zombie is left behind
                        return Err(e);
                    }
                    opened = true;
                    continue;
                }
            }
            said.push(line);
        }
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if start.elapsed() > LOGIN_WAIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("The sign-in was not finished within 5 minutes.".into());
        }
    };
    let token = out.join().unwrap_or_default().trim().to_string();
    if !status.success() || token.is_empty() || token.len() > 500 || token.chars().any(|c| !c.is_ascii_graphic()) {
        let why: Vec<String> = said.iter().filter(|l| !l.trim().is_empty()).rev().take(3).cloned().collect();
        return Err(format!("The sign-in failed. {}", why.into_iter().rev().collect::<Vec<_>>().join(" ")).trim().to_string());
    }
    open_session(addr, ns, token, true)
}

/// A token, checked with Vault (who it is, how long it lasts). Kept for at most MAX_HOURS whatever Vault says. `minted`: the token was
/// made by this sign-in, so it is revoked if the check fails (a CLI login's token is the terminal's, and is left alone).
fn open_session(addr: String, ns: &str, token: String, minted: bool) -> Result<HcSession, String> {
    let mut s = HcSession { addr, ns: ns.to_string(), token: Zeroizing::new(token), who: String::new(), expires: Instant::now(), wall: SystemTime::now() };
    s.set_expiry(Duration::from_secs(MAX_HOURS * 3600));
    let me = call(&s, "GET", "/v1/auth/token/lookup-self").inspect_err(|_| if minted { revoke(&s) })?;
    s.who = me["data"]["display_name"].as_str().unwrap_or("").to_string();
    if let Some(ttl) = me["data"]["ttl"].as_u64().filter(|t| *t > 0) {
        s.set_expiry(Duration::from_secs(ttl.min(MAX_HOURS * 3600)));
    }
    Ok(s)
}

/// Use the login the user already made in a terminal (`vault login -method=oidc`): asks the vault CLI for its token
/// (`vault print token`), checks it, and keeps a copy in memory only. Nothing is written anywhere.
pub fn use_cli_login(addr: &str, ns: &str) -> Result<HcSession, String> {
    let addr = addr.trim().trim_end_matches('/').to_string();
    if !valid_addr(&addr) || !valid_word(ns) {
        return Err("The HashiCorp Vault address must look like https://vault.example.com:8200".into());
    }
    let mut cmd = Command::new("vault");
    cmd.args(["print", "token"]).env("VAULT_ADDR", &addr).env_remove("VAULT_TOKEN").stdin(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let out = cmd.output().map_err(|e| format!("Could not run the vault command ({e}). Install the HashiCorp Vault CLI and put it on the PATH."))?;
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || token.is_empty() || token.len() > 500 || token.chars().any(|c| !c.is_ascii_graphic()) {
        return Err("The vault command has no login to use. Run `vault login -method=oidc` in a terminal first, or use Sign in.".into());
    }
    open_session(addr, ns, token, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn addresses_and_login_links_are_checked() {
        assert!(valid_addr("https://vault.example.com:8200") && !valid_addr("vault.example.com") && !valid_addr("https://a b"));
        assert!(valid_addr("http://127.0.0.1:8200") && valid_addr("http://localhost") && valid_addr("http://[::1]:8200"), "http is fine for this computer");
        assert!(!valid_addr("http://vault.example.com:8200") && !valid_addr("http://127.0.0.1.evil.com") && !valid_addr("http://localhost@evil.com"), "never for another computer");
        assert_eq!(first_https("Open: https://login.example.com/x?a=1&b=2 now").as_deref(), Some("https://login.example.com/x?a=1&b=2"));
        assert_eq!(first_https("Waiting for OIDC authentication to complete..."), None);
    }

    #[test]
    fn a_secret_is_read_from_the_right_url_with_the_token_and_namespace() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let log = seen.clone();
        let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = format!("http://{}", elsewhere.local_addr().unwrap());
        let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let r2 = reached.clone();
        std::thread::spawn(move || { if elsewhere.accept().is_ok() { r2.store(true, std::sync::atomic::Ordering::SeqCst); } });
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut st) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = st.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("").to_string();
                *log.lock().unwrap() += &format!("{first}|{}\n", req.to_lowercase());
                let (code, body) = if first.contains("/v1/secret/data/team/service") { (200, r#"{"data":{"data":{"k":"v"},"metadata":{}}}"#) }
                    else if first.contains("/v1/secret/data/denied") { (403, "{}") } else if first.contains("/v1/secret/data/moved") { (307, "{}") } else { (404, "{}") };
                // a redirect to another address, which must never get the token
                let _ = write!(st, "HTTP/1.1 {code} X\r\nLocation: {other}/v1/secret/data/team/service\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let mut sess = HcSession { addr, ns: "team".into(), token: Zeroizing::new("tok123".into()), who: "me".into(), expires: Instant::now(), wall: SystemTime::now() };
        sess.set_expiry(Duration::from_secs(60));
        assert_eq!(kv_read(&sess, "secret", "team/service").unwrap(), json!({"k": "v"}));
        let log = seen.lock().unwrap().clone();
        assert!(log.contains("get /v1/secret/data/team/service") && log.contains("x-vault-token: tok123") && log.contains("x-vault-namespace: team"), "{log}");
        assert!(kv_read(&sess, "secret", "denied").unwrap_err().contains("does not allow"));
        assert!(kv_read(&sess, "secret", "missing").unwrap_err().contains("nothing at"));
        assert!(kv_read(&sess, "secret", "../x").is_err() && kv_read(&sess, "../sys", "x").is_err() && kv_read(&sess, "", "x").is_err(), "refused before any request");
        assert!(kv_read(&sess, "secret", "moved").unwrap_err().contains("another address"));
        assert!(!reached.load(std::sync::atomic::Ordering::SeqCst), "a redirect is not followed, so the token stays with the address signed in to");
        // a token that fails its check (lookup-self answers 404 here) is revoked if this sign-in made it, never if it is the CLI's own
        let revokes = |log: &std::sync::Mutex<String>| log.lock().unwrap().matches("post /v1/auth/token/revoke-self").count();
        assert!(open_session(sess.addr.clone(), "", "cli".into(), false).is_err());
        assert_eq!(revokes(&*seen), 0);
        assert!(open_session(sess.addr.clone(), "", "minted".into(), true).is_err());
        assert_eq!(revokes(&*seen), 1);
        assert!(sess.valid() && sess.minutes_left() <= 1);
        sess.wall = SystemTime::now() - Duration::from_secs(1);
        assert!(!sess.valid(), "past its time by the wall clock (after a sleep) is over too");
    }
}
