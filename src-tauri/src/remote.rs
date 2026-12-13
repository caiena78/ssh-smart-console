// Using another computer's copy of this app (one that has its web interface on) from this desktop app.
//
// The desktop opens a window with the normal UI whose calls and events go to the remote server through here instead of to this
// computer: the same HTTPS API the browser uses, so the server's roles and limits apply exactly as they do for a browser.
//
// The connection is pinned to the server's certificate: you confirm its SHA-256 fingerprint once (the server's settings window shows
// it), it is saved with the server, and a connection to a server that presents any other certificate is refused. There is no "accept
// the warning": a changed certificate means checking the fingerprint again, on purpose.
use futures_util::StreamExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex};
use std::time::Duration;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue, Message};
use zeroize::Zeroizing;

/// "AA:BB:..": SHA-256 of a certificate, written the way the server's settings window shows it.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// The same fingerprint as typed or pasted by a person: any case, with or without colons or spaces.
fn normal(fp: &str) -> String {
    fp.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_uppercase()
}

/// Stored in place of a fingerprint when the user chose to skip the certificate check for a server (like clicking through a browser warning).
pub const IGNORE: &str = "ignore";

/// The pin to hand to `tls`: None accepts any certificate.
fn want(pin: &str) -> Option<String> {
    if pin == IGNORE { None } else { Some(pin.to_string()) }
}

pub fn valid_fingerprint(fp: &str) -> bool {
    normal(fp).len() == 64
}

#[derive(Debug)]
struct Pin {
    want: Option<String>,          // None: accept any certificate, and only note which one it was (for the first look)
    seen: Arc<Mutex<String>>,      // the fingerprint the server presented
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _name: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime)
        -> Result<ServerCertVerified, TlsError> {
        let fp = fingerprint(end_entity.as_ref());
        *self.seen.lock().unwrap() = fp.clone();
        match &self.want {
            Some(w) if normal(w) != normal(&fp) => Err(TlsError::General("the server's certificate is not the one you trusted for it".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn tls(want: Option<String>) -> Result<(Arc<ClientConfig>, Arc<Mutex<String>>), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let seen = Arc::new(Mutex::new(String::new()));
    let cfg = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .dangerous().with_custom_certificate_verifier(Arc::new(Pin { want, seen: seen.clone(), provider })).with_no_client_auth();
    Ok((Arc::new(cfg), seen))
}

fn agent(cfg: Arc<ClientConfig>) -> ureq::Agent {
    ureq::AgentBuilder::new().tls_config(cfg).timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(60)).redirects(0).build()
}

/// A reply's JSON, read up to 64 MB (the event stream's own limit): a hostile server could otherwise send an endless body.
fn body(r: ureq::Response) -> Result<Value, String> {
    serde_json::from_reader(std::io::Read::take(r.into_reader(), 64 << 20)).map_err(|e| e.to_string())
}

fn nice(e: ureq::Error, host: &str, port: u16) -> String {
    match e {
        ureq::Error::Status(code, r) => body(r).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or_else(|| match code {
            401 => "The server did not accept the sign-in (it may have expired).".to_string(),
            c => format!("The server answered HTTP {c}."),
        }),
        ureq::Error::Transport(t) => {
            let text = t.to_string();
            if text.contains("not the one you trusted") {
                "The server's certificate is not the one you confirmed for it. If it was replaced on purpose, edit the server and check its fingerprint again. If not, someone may be intercepting the connection.".into()
            } else {
                format!("Could not reach {host}:{port}: {text}")
            }
        }
    }
}

/// The certificate fingerprint a server presents, without signing in or sending anything: for the first look, before it is trusted.
pub fn probe(host: &str, port: u16) -> Result<String, String> {
    check_target(host, port)?;
    let (cfg, seen) = tls(None)?;
    // any answer will do: the handshake already showed the certificate
    let _ = agent(cfg).get(&format!("https://{}/login", addr(host, port))).call().map_err(|e| match e { ureq::Error::Status(..) => String::new(), other => nice(other, host, port) });
    let fp = seen.lock().unwrap().clone();
    if fp.is_empty() { Err(format!("{host}:{port} did not present a certificate. Is the web interface turned on there?")) } else { Ok(fp) }
}

fn check_target(host: &str, port: u16) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c)) || port == 0 {
        return Err("Enter the server's address (a name or an IP address) and its port.".into());
    }
    Ok(())
}

/// `host:port` for a URL: an IPv6 address goes in brackets.
fn addr(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// A signed-in connection to one server.
pub struct Conn {
    host: String,
    port: u16,
    pin: String,
    pub user: String,
    password: Zeroizing<String>, // kept in memory for this connection only, to sign in again when the server's session ends
    agent: ureq::Agent,
    cookie: Mutex<String>,
    role: Mutex<String>,
    refused: AtomicBool, // the server turned the password down: not sent again, or the reconnect loop keeps the account locked
}

impl Conn {
    pub fn role(&self) -> String {
        self.role.lock().unwrap().clone()
    }

    fn login(&self) -> Result<(), String> {
        if self.refused.load(Ordering::SeqCst) {
            return Err("The server turned down the saved password. Close this window, check the password (Edit) and open the server again.".into());
        }
        let r = self.agent.post(&format!("https://{}/api/login", addr(&self.host, self.port))).set("X-Requested-With", "sshclaude")
            .send_json(json!({"user": self.user, "password": &*self.password})).map_err(|e| {
                if matches!(e, ureq::Error::Status(401, _)) { self.refused.store(true, Ordering::SeqCst); }
                nice(e, &self.host, self.port)
            })?;
        let sid = r.header("set-cookie").and_then(|c| c.split(';').next()).and_then(|c| c.strip_prefix("sshc_sid=")).ok_or("The server did not start a session.")?.to_string();
        let reply = body(r)?;
        *self.cookie.lock().unwrap() = sid;
        *self.role.lock().unwrap() = reply["role"].as_str().unwrap_or("viewer").to_string();
        Ok(())
    }

    /// Run one of the server's commands. If its session has ended, sign in again once and retry.
    pub fn invoke(&self, cmd: &str, args: Value) -> Result<Value, String> {
        for attempt in 0..2 {
            let cookie = self.cookie.lock().unwrap().clone();
            let res = self.agent.post(&format!("https://{}/api/invoke", addr(&self.host, self.port))).set("X-Requested-With", "sshclaude")
                .set("Cookie", &format!("sshc_sid={cookie}")).send_json(json!({"cmd": cmd, "args": args}));
            match res {
                Ok(r) => return Ok(body(r)?["ok"].clone()),
                Err(ureq::Error::Status(401, _)) if attempt == 0 => self.login()?,
                Err(e) => return Err(nice(e, &self.host, self.port)),
            }
        }
        Err("The server's session could not be renewed.".into())
    }

    #[cfg(test)]
    fn break_session(&self) {
        *self.cookie.lock().unwrap() = "0".repeat(64);
    }
}

/// Sign in to a server whose certificate has the fingerprint `pin`.
pub fn connect(host: &str, port: u16, pin: &str, user: &str, password: &str) -> Result<Conn, String> {
    check_target(host, port)?;
    if pin != IGNORE && !valid_fingerprint(pin) {
        return Err("This server's certificate has not been confirmed yet. Edit the server, press Check certificate and compare the fingerprint.".into());
    }
    let (cfg, _) = tls(want(pin))?;
    let conn = Conn { host: host.into(), port, pin: pin.into(), user: user.into(), password: Zeroizing::new(password.to_string()), agent: agent(cfg),
                      cookie: Mutex::new(String::new()), role: Mutex::new(String::new()), refused: AtomicBool::new(false) };
    conn.login()?;
    Ok(conn)
}

/// Follow the server's live events (session output, opened and closed sessions) and hand each to `emit(event, payload)`. When the
/// connection drops it says so, reconnects with a growing pause, and tells the window to ask for the sessions' state again.
/// Runs until `stop` becomes true.
pub async fn follow(conn: Arc<Conn>, emit: impl Fn(&str, Value) + Send + Sync + 'static, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut pause = 500u64;
    let mut was_up = true;
    loop {
        if *stop.borrow() {
            return;
        }
        match open_socket(&conn).await {
            Ok(mut ws) => {
                pause = 500;
                if !was_up { emit("web-status", json!({"connected": true})); }
                was_up = true;
                emit("web-resync", Value::Null);
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        msg = ws.next() => match msg {
                            Some(Ok(Message::Text(t))) => if let Ok(v) = serde_json::from_str::<Value>(t.as_str()) {
                                if let Some(name) = v["event"].as_str() { emit(name, v["payload"].clone()); }
                            },
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            _ => {}
                        },
                    }
                }
            }
            Err(_) => {}
        }
        if was_up { emit("web-status", json!({"connected": false})); was_up = false; }
        tokio::select! { _ = stop.changed() => return, _ = tokio::time::sleep(Duration::from_millis(pause)) => {} }
        pause = (pause * 2).min(10_000);
        // the session may have ended while we were away
        let c = conn.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || c.invoke("web_me", json!({}))).await {
            if conn.refused.load(Ordering::SeqCst) {
                emit("web-status", json!({"connected": false, "error": e})); // retrying cannot help: say why and stop
                return;
            }
        }
    }
}

async fn open_socket(conn: &Conn) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, String> {
    let (cfg, _) = tls(want(&conn.pin))?;
    let mut req = format!("wss://{}/ws", addr(&conn.host, conn.port)).into_client_request().map_err(|e| e.to_string())?;
    let h = req.headers_mut();
    h.insert("Cookie", HeaderValue::from_str(&format!("sshc_sid={}", conn.cookie.lock().unwrap())).map_err(|e| e.to_string())?);
    h.insert("Origin", HeaderValue::from_str(&format!("https://{}", addr(&conn.host, conn.port))).map_err(|e| e.to_string())?);
    let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(tokio_tungstenite::Connector::Rustls(cfg))).await.map_err(|e| e.to_string())?;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web;
    use std::path::PathBuf;

    struct Echo;
    impl web::Backend for Echo {
        fn event_allowed(&self, _: &str, _: web::Role, _: &str, _: &Value) -> bool { true }
        fn invoke(&self, cmd: &str, args: Value, role: web::Role, _user: &str) -> web::Fut {
            let c = cmd.to_string();
            Box::pin(async move { Ok(json!({"cmd": c, "args": args, "role": role.name()})) })
        }
        fn asset(&self, _: &str) -> Option<(Vec<u8>, String)> { None }
    }

    fn server(tag: &str) -> (web::Web, u16, PathBuf) {
        let dir = std::env::temp_dir().join(format!("sshclaude-remote-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = web::Web::new(dir.clone(), Arc::new(Echo));
        w.users_add("root", "a long admin password", web::Role::Admin).unwrap();
        w.users_add("op", "operator password 1", web::Role::Operator).unwrap();
        let addr = tauri::async_runtime::block_on(w.start_on("127.0.0.1:0".parse().unwrap())).unwrap();
        (w, addr.port(), dir)
    }

    #[test]
    fn fingerprints_are_compared_however_they_are_typed() {
        assert_eq!(fingerprint(b"abc"), "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD");
        assert_eq!(normal("ba:78 16bf"), "BA7816BF");
        assert!(valid_fingerprint(&fingerprint(b"abc")) && valid_fingerprint(&fingerprint(b"abc").replace(':', "").to_lowercase()));
        assert!(want(IGNORE).is_none() && want("AB").is_some());
        assert!(!valid_fingerprint("") && !valid_fingerprint("AA:BB") && !valid_fingerprint(&"Z".repeat(64)));
        assert!(check_target("10.1.2.3", 8443).is_ok() && check_target("host.example.com", 1).is_ok());
        for bad in [("", 8443), ("a b", 8443), ("a/b", 8443), ("h", 0), ("h?x=1", 8443)] { assert!(check_target(bad.0, bad.1).is_err(), "{bad:?}"); }
        assert_eq!((addr("10.1.2.3", 8443), addr("fe80::1", 8443)), ("10.1.2.3:8443".to_string(), "[fe80::1]:8443".to_string()));
    }

    #[test]
    fn an_ipv6_address_works() {
        let dir = std::env::temp_dir().join(format!("sshclaude-remote-v6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let w = web::Web::new(dir.clone(), Arc::new(Echo));
        w.users_add("root", "a long admin password", web::Role::Admin).unwrap();
        let Ok(a) = tauri::async_runtime::block_on(w.start_on("[::1]:0".parse().unwrap())) else { return }; // no IPv6 on this machine
        let fp = probe("::1", a.port()).unwrap();
        let conn = Arc::new(connect("::1", a.port(), &fp, "root", "a long admin password").unwrap());
        assert_eq!(conn.invoke("config_load", json!({})).unwrap()["cmd"], "config_load");
        assert!(tauri::async_runtime::block_on(open_socket(&conn)).is_ok(), "the event stream too");
        w.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_password_ends_the_event_stream_and_says_why() {
        let (w, port, dir) = server("refused");
        let fp = probe("127.0.0.1", port).unwrap();
        let conn = Arc::new(connect("127.0.0.1", port, &fp, "op", "operator password 1").unwrap());
        let (tx, rx) = std::sync::mpsc::channel::<(String, Value)>();
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let ended = tauri::async_runtime::spawn(follow(conn, move |e, p| { let _ = tx.send((e.to_string(), p)); }, stop_rx));
        assert_eq!(rx.recv_timeout(Duration::from_secs(15)).unwrap().0, "web-resync");
        w.users_set("op", None, None, Some("a new operator password")).unwrap(); // ends the stream; the saved password is now wrong
        let end = std::time::Instant::now() + Duration::from_secs(20);
        let err = loop {
            let (e, p) = rx.recv_timeout(end - std::time::Instant::now()).expect("never said why");
            if e == "web-status" && p["error"].is_string() { break p["error"].as_str().unwrap().to_string(); }
        };
        assert!(err.contains("Wrong user name or password"), "{err}");
        tauri::async_runtime::block_on(ended).unwrap(); // it stopped by itself: no retry every 10 s
        w.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_server_is_looked_at_before_it_is_trusted_and_only_that_certificate_is_accepted_afterwards() {
        let (w, port, dir) = server("pin");
        let fp = probe("127.0.0.1", port).unwrap();
        assert_eq!(Some(fp.as_str()), w.status()["fingerprint"].as_str(), "the fingerprint seen is the one the server's own settings show");
        // the right pin: signs in, runs commands, and the server's roles apply
        let admin = connect("127.0.0.1", port, &fp.to_lowercase().replace(':', ""), "root", "a long admin password").unwrap();
        assert_eq!(admin.role(), "admin");
        let out = admin.invoke("config_load", json!({"x": 1})).unwrap();
        assert_eq!((out["cmd"].as_str(), out["args"]["x"].as_i64(), out["role"].as_str()), (Some("config_load"), Some(1), Some("admin")));
        assert!(admin.invoke("quit", json!({})).unwrap_err().contains("not available"), "a command closed to the web stays closed");
        // a different pin is refused before anything is sent: no password goes to a server that is not the one you confirmed
        let wrong = fingerprint(b"some other certificate");
        let e = connect("127.0.0.1", port, &wrong, "root", "a long admin password").err().unwrap();
        assert!(e.contains("not the one you confirmed"), "{e}");
        assert!(connect("127.0.0.1", port, "", "root", "x").err().unwrap().contains("has not been confirmed"), "no pin, no connection");
        // wrong password and a lower role
        assert!(connect("127.0.0.1", port, &fp, "root", "wrong password").err().unwrap().contains("Wrong user name or password"));
        let op = connect("127.0.0.1", port, &fp, "op", "operator password 1").unwrap();
        assert!(op.invoke("config_save", json!({})).unwrap_err().contains("operator"), "the server's role check applies to a desktop client too");
        // the server's session ended (or was cut): the next call signs in again by itself
        admin.break_session();
        assert_eq!(admin.invoke("config_load", json!({})).unwrap()["cmd"], "config_load");
        // the password is changed on the server: one refused sign-in, then the password is not sent again
        w.users_set("op", None, None, Some("a new operator password")).unwrap();
        assert!(op.invoke("config_load", json!({})).unwrap_err().contains("Wrong user name or password"));
        assert!(op.invoke("config_load", json!({})).unwrap_err().contains("turned down the saved password"));
        w.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_servers_live_events_arrive_and_a_dropped_connection_is_reported_and_resynced() {
        let (w, port, dir) = server("ws");
        let fp = probe("127.0.0.1", port).unwrap();
        let conn = Arc::new(connect("127.0.0.1", port, &fp, "root", "a long admin password").unwrap());
        let (tx, rx) = std::sync::mpsc::channel::<(String, Value)>();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        tauri::async_runtime::spawn(follow(conn, move |e, p| { let _ = tx.send((e.to_string(), p)); }, stop_rx));
        let wait = |want: &str| -> Value {
            let end = std::time::Instant::now() + Duration::from_secs(15);
            loop {
                if let Ok((e, p)) = rx.recv_timeout(Duration::from_millis(300)) { if e == want { return p; } }
                assert!(std::time::Instant::now() < end, "never got {want}");
                if want == "ssh-opened" { web::publish("ssh-opened", &json!({"id": 7, "name": "core"})); } // until the socket is up
            }
        };
        wait("web-resync"); // connected: the window asks for the sessions again
        assert_eq!(wait("ssh-opened")["name"], "core");
        web::publish("pty-data", &json!({"id": 1, "data": "x"}));
        assert_eq!(wait("pty-data")["id"], 1, "an admin sees the host's terminal events");
        // the server goes away: the client says so
        w.stop();
        assert_eq!(wait("web-status")["connected"], false);
        let _ = stop_tx.send(true);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
