// Session core: one SSH shell channel or one serial console, feeding a vt100 screen that the UI and AI tools can
// both read. Everything above the transport (capture, pager handling, prompt detection) is shared.
use crate::hostkeys::{self, HostKeys};
use russh::{client, keys, ChannelMsg, ChannelWriteHalf};
use std::io::{Read, Write};
use std::num::NonZeroU16;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type Err = Box<dyn std::error::Error + Send + Sync>;

pub enum Auth {
    Key { path: String, passphrase: Option<String> },
    Password(String),
    /// Keys held by an SSH agent: Pageant or Windows OpenSSH's agent on Windows, `SSH_AUTH_SOCK` elsewhere. Nothing secret reaches this app.
    Agent,
}

/// A host to go through to reach the target (ProxyJump): connect and log in here, then open the target's connection inside it.
pub struct Jump { pub host: String, pub port: u16, pub user: String, pub auth: Auth, pub keys: Option<HostKeys> }

/// Connection options beyond the address and login. `Default` is a plain direct connection with no keepalive.
#[derive(Default)]
pub struct Net {
    pub keepalive: Option<Duration>, // ask the server this often whether it is still there; None = never
    pub jump: Option<Jump>,
}

struct Screen {
    parser: vt100::Parser,
    last_output: Instant,
    capture: Option<Vec<u8>>, // raw bytes since the current run() started, so output longer than the screen isn't lost
    total: u64,               // bytes received so far; lets exec() tell "no reply yet" from "reply finished"
}

/// Does this line look like a CLI prompt (`switch#`, `switch(config)#`, `host>`, `user@host:~$ `)?
/// shortcut: heuristic on the last character; make it a per-vendor regex setting in phase 5.
fn looks_like_prompt(line: &str) -> bool {
    matches!(line.trim_end().chars().last(), Some('#' | '>' | '$' | '%'))
}

/// A pager waiting for a key: `--More--`, `-- MORE --`, `---(more 40%)---`, `---- More ----`.
/// shortcut: starts with a dash and mentions "more"; covers Cisco, Aruba/HP, Juniper, Arista, Huawei.
fn is_pager_prompt(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('-') && t.to_lowercase().contains("more")
}

/// What the screen says right now.
struct State {
    idle: Duration, // time since the last byte arrived
    total: u64,     // bytes received so far
    prompt: bool,   // last line looks like a CLI prompt
    pager: bool,    // last line is a pager waiting for a key
}

/// How long the device may stay silent before a command counts as finished even though no prompt came back. A read-only command is
/// quick, so a short wait is right. A command that changes something (`copy run start`, `write memory`) can sit silent for much longer
/// while the device works, so it waits for the prompt and gives up on silence only after the long one.
const QUIET: Duration = Duration::from_secs(3);
const QUIET_LONG: Duration = Duration::from_secs(30);

const CAPTURE_MAX: usize = 4 << 20; // shortcut: output beyond 4 MB per command is dropped, raise or stream if needed

/// Replay captured bytes on a terminal tall enough to never scroll, so the AI gets the whole output as plain text.
fn render(bytes: &[u8], cols: NonZeroU16) -> String {
    let lines = bytes.iter().filter(|&&b| b == b'\n').count();
    let rows = (lines + 60).clamp(50, 20_000) as u16;
    let mut p = vt100::Parser::new(NonZeroU16::new(rows).unwrap(), cols, 0);
    p.process(bytes);
    p.screen().contents()
}

/// `keys` None = the user turned host key checking off. `why` carries the reason a key was refused out of the handler, whose
/// own error type cannot hold text.
struct Handler {
    keys: Option<HostKeys>,
    why: Arc<Mutex<String>>,
}
impl client::Handler for Handler {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let Some(k) = &self.keys else { return Ok(true) };
        let fp = match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(russh::keys::HashAlg::Sha256),
            russh::keys::PublicKeyOrCertificate::Certificate(c) => c.public_key().fingerprint(russh::keys::HashAlg::Sha256),
        };
        match hostkeys::check(&k.file, &k.id, &fp.to_string()) {
            Ok(()) => Ok(true),
            Err(e) => { *self.why.lock().unwrap() = e; Ok(false) }
        }
    }
}

/// Turn a failed connect into text: a refused host key carries its own reason, which the handler's error type cannot hold.
fn why_text(why: &Mutex<String>, e: russh::Error) -> Err {
    let w = why.lock().unwrap().clone();
    if w.is_empty() { e.into() } else { w.into() }
}

async fn open(config: Arc<client::Config>, addr: (&str, u16), keys: Option<HostKeys>) -> Result<client::Handle<Handler>, Err> {
    let why = Arc::new(Mutex::new(String::new()));
    client::connect(config, addr, Handler { keys, why: why.clone() }).await.map_err(|e| why_text(&why, e))
}

async fn open_over(config: Arc<client::Config>, stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static, keys: Option<HostKeys>) -> Result<client::Handle<Handler>, Err> {
    let why = Arc::new(Mutex::new(String::new()));
    client::connect_stream(config, stream, Handler { keys, why: why.clone() }).await.map_err(|e| why_text(&why, e))
}

/// At most this many agent keys are offered: a device that allows three attempts drops the connection (or locks the account) after that.
const AGENT_KEYS_MAX: usize = 3;

async fn login(h: &mut client::Handle<Handler>, user: &str, auth: Auth) -> Result<(), Err> {
    let res = match auth {
        // shortcut: RSA keys fall back to SHA-1 signatures; use best_supported_rsa_hash if a switch needs RSA.
        Auth::Key { path, passphrase } => {
            let key = keys::load_secret_key(path, passphrase.as_deref())?;
            h.authenticate_publickey(user, keys::PrivateKeyWithHashAlg::new(Arc::new(key), None)).await?
        }
        Auth::Password(pw) => h.authenticate_password(user, pw).await?,
        Auth::Agent => agent_login(h, user).await?,
    };
    if res.success() { Ok(()) } else { Err("authentication failed".into()) }
}

#[cfg(windows)]
async fn agent_login(h: &mut client::Handle<Handler>, user: &str) -> Result<client::AuthResult, Err> {
    use keys::agent::client::AgentClient;
    // Windows' own OpenSSH agent first, then Pageant
    match AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
        Ok(a) => agent_try(h, user, a).await,
        Err(_) => match AgentClient::connect_pageant().await {
            Ok(a) => agent_try(h, user, a).await,
            Err(_) => Err("No SSH agent is running (neither Windows OpenSSH's ssh-agent service nor Pageant).".into()),
        },
    }
}

#[cfg(not(windows))]
async fn agent_login(h: &mut client::Handle<Handler>, user: &str) -> Result<client::AuthResult, Err> {
    let a = keys::agent::client::AgentClient::connect_env().await.map_err(|_| -> Err { "No SSH agent is running (SSH_AUTH_SOCK is not set or not reachable).".into() })?;
    agent_try(h, user, a).await
}

async fn agent_try<S: keys::agent::client::AgentStream + Unpin + Send + 'static>(
    h: &mut client::Handle<Handler>, user: &str, mut agent: keys::agent::client::AgentClient<S>,
) -> Result<client::AuthResult, Err> {
    let ids = agent.request_identities().await?;
    if ids.is_empty() {
        return Err("The SSH agent holds no keys. Add one with ssh-add (or load it in Pageant).".into());
    }
    for id in ids.iter().take(AGENT_KEYS_MAX) {
        let key = id.public_key().into_owned();
        let hash = if key.algorithm().is_rsa() { h.best_supported_rsa_hash().await?.flatten() } else { None };
        match h.authenticate_publickey_with(user, key, hash, &mut agent).await {
            Ok(r) if r.success() => return Ok(r),
            Ok(_) => {}
            Err(e) => return Err(format!("the SSH agent could not sign: {e}").into()),
        }
    }
    Err("authentication failed: the server accepted none of the SSH agent's keys".into())
}

fn new_screen(rows: NonZeroU16, cols: NonZeroU16) -> (Arc<Mutex<Screen>>, Arc<AtomicBool>) {
    let screen = Screen { parser: vt100::Parser::new(rows, cols, 2000), last_output: Instant::now(), capture: None, total: 0 };
    (Arc::new(Mutex::new(screen)), Arc::new(AtomicBool::new(false)))
}

/// Everything the far end sends goes through here: update the screen, the idle clock, and any capture in progress.
fn feed(screen: &Mutex<Screen>, data: &[u8]) {
    let mut g = screen.lock().unwrap();
    g.parser.process(data);
    g.last_output = Instant::now();
    g.total += data.len() as u64;
    if let Some(c) = g.capture.as_mut().filter(|c| c.len() < CAPTURE_MAX) {
        c.extend_from_slice(data);
    }
}

/// The writing end of a serial console. (The reading end is handed to `Session::from_console`.)
pub trait Console: Write + Send {
    /// Hold the line in the break state (`true`) or release it (`false`); a Cisco device is interrupted into ROMMON this way.
    fn set_break(&mut self, on: bool) -> Result<(), Err>;
}

enum Link {
    // dropping a handle closes its connection; the jump host's must outlive the session, because the session runs inside it
    Ssh { write: ChannelWriteHalf<client::Msg>, _handle: client::Handle<Handler>, _jump: Option<client::Handle<Handler>> },
    Console(Mutex<Box<dyn Console>>),
}

pub struct Session {
    link: Link,
    screen: Arc<Mutex<Screen>>,
    closed: Arc<AtomicBool>,          // set when the other end closes or the cable is pulled; also tells a serial reader to stop
    run_lock: tokio::sync::Mutex<()>, // serializes run() so parallel tool calls do not interleave keystrokes
}

impl Drop for Session {
    // A serial reader thread holds the port open until told to stop. This is how closing a tab frees the COM port.
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// russh's defaults plus the older algorithms that a lot of network gear still needs, added at the END of each list.
/// A modern device still negotiates the strong ones first; the old ones are only used when the device offers nothing else.
/// shortcut: always on for every host; make it a per-session switch if a stricter policy is wanted.
fn preferred_with_legacy() -> russh::Preferred {
    use russh::{cipher, kex, mac};
    fn extend<T: Clone + PartialEq>(base: &[T], extra: &[T]) -> std::borrow::Cow<'static, [T]> {
        let mut v = base.to_vec();
        v.extend(extra.iter().filter(|x| !base.contains(x)).cloned());
        v.into()
    }
    let d = russh::Preferred::default();
    russh::Preferred {
        kex: extend(&d.kex, &[kex::DH_G14_SHA1, kex::DH_G1_SHA1]),
        cipher: extend(&d.cipher, &[cipher::AES_256_CBC, cipher::AES_192_CBC, cipher::AES_128_CBC]),
        mac: extend(&d.mac, &[mac::HMAC_SHA1_ETM, mac::HMAC_SHA1]),
        ..d
    }
}

impl Session {
    /// `on_data` receives every raw chunk from the server (the UI uses it to feed its terminal pane).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        host: &str, port: u16, user: &str, auth: Auth, rows: u16, cols: u16, keys: Option<HostKeys>, net: Net,
        on_data: impl Fn(&[u8]) + Send + 'static,
        on_close: impl FnOnce() + Send + 'static,
    ) -> Result<Self, Err> {
        let (Some(r), Some(c)) = (NonZeroU16::new(rows), NonZeroU16::new(cols)) else {
            return Err("terminal size must be non-zero".into());
        };
        let config = Arc::new(client::Config { preferred: preferred_with_legacy(), keepalive_interval: net.keepalive, ..Default::default() });
        let (mut h, jump) = match net.jump {
            None => (open(config, (host, port), keys).await?, None),
            Some(j) => {
                let what = format!("the jump host {}", j.host);
                let mut jh = open(config.clone(), (j.host.as_str(), j.port), j.keys).await.map_err(|e| -> Err { format!("{what}: {e}").into() })?;
                login(&mut jh, &j.user, j.auth).await.map_err(|e| -> Err { format!("{what}: {e}").into() })?;
                let ch = jh.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0).await
                    .map_err(|e| -> Err { format!("{what} could not reach {host}:{port}: {e}").into() })?;
                (open_over(config, ch.into_stream(), keys).await?, Some(jh))
            }
        };
        login(&mut h, user, auth).await?;
        let ch = h.channel_open_session().await?;
        ch.request_pty(true, "xterm-256color", cols.into(), rows.into(), 0, 0, &[]).await?;
        ch.request_shell(true).await?;
        let (mut rd, write) = ch.split();

        let (screen, closed) = new_screen(r, c);
        let (s, closed2) = (screen.clone(), closed.clone());
        tokio::spawn(async move {
            while let Some(m) = rd.wait().await {
                match m {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        feed(&s, &data);
                        on_data(&data);
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
            closed2.store(true, Ordering::SeqCst);
            on_close();
        });
        Ok(Self { link: Link::Ssh { write, _handle: h, _jump: jump }, screen, closed, run_lock: Default::default() })
    }

    /// A session over a serial console. `reader` is read on its own thread; it should time out regularly
    /// (a serial port does), so that thread notices a close request. `console` is where keystrokes are written.
    pub fn from_console(
        reader: impl Read + Send + 'static, console: Box<dyn Console>, rows: u16, cols: u16,
        on_data: impl Fn(&[u8]) + Send + 'static,
        on_close: impl FnOnce() + Send + 'static,
    ) -> Result<Self, Err> {
        let (Some(r), Some(c)) = (NonZeroU16::new(rows), NonZeroU16::new(cols)) else {
            return Err("terminal size must be non-zero".into());
        };
        let (screen, closed) = new_screen(r, c);
        let (s, stop) = (screen.clone(), closed.clone());
        std::thread::spawn(move || {
            let (mut reader, mut buf) = (reader, [0u8; 4096]);
            while !stop.load(Ordering::SeqCst) {
                match reader.read(&mut buf) {
                    Ok(0) => std::thread::sleep(Duration::from_millis(10)), // a driver that reports "nothing yet" as 0
                    Ok(n) => {
                        feed(&s, &buf[..n]);
                        on_data(&buf[..n]);
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {}
                    Err(_) => break, // unplugged, or the port was closed
                }
            }
            stop.store(true, Ordering::SeqCst);
            on_close();
        });
        Ok(Self { link: Link::Console(Mutex::new(console)), screen, closed, run_lock: Default::default() })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Type raw text into the session (include "\r" to press Enter).
    pub async fn send(&self, text: &str) -> Result<(), Err> {
        match &self.link {
            Link::Ssh { write, .. } => write.data(text.as_bytes()).await?,
            Link::Console(c) => {
                let mut c = c.lock().unwrap();
                c.write_all(text.as_bytes())?;
                c.flush()?;
            }
        }
        Ok(())
    }

    /// Send a serial break: hold the line low for a moment, as when interrupting a booting Cisco into ROMMON.
    pub async fn send_break(&self) -> Result<(), Err> {
        let Link::Console(c) = &self.link else {
            return Err("A break can only be sent on a serial console.".into());
        };
        c.lock().unwrap().set_break(true)?;
        tokio::time::sleep(Duration::from_millis(400)).await; // the lock is not held while waiting
        c.lock().unwrap().set_break(false)
    }

    /// Current visible screen as plain text.
    pub fn screen(&self) -> String {
        self.screen.lock().unwrap().parser.screen().contents()
    }

    /// The screen as the escape sequences that redraw it (colours, cursor and all), and its size: how a second window joins a
    /// session that is already running.
    pub fn snapshot(&self) -> (Vec<u8>, u16, u16) {
        let g = self.screen.lock().unwrap();
        let s = g.parser.screen();
        let (rows, cols) = s.size();
        (s.state_formatted().into_bytes(), rows.get(), cols.get())
    }

    pub async fn resize(&self, rows: u16, cols: u16) -> Result<(), Err> {
        let (Some(r), Some(c)) = (NonZeroU16::new(rows), NonZeroU16::new(cols)) else { return Ok(()) };
        if let Link::Ssh { write, .. } = &self.link {
            write.window_change(cols.into(), rows.into(), 0, 0).await?; // a serial line has no way to tell the device
        }
        self.screen.lock().unwrap().parser.screen_mut().set_size(r, c);
        Ok(())
    }

    /// Block until output has been quiet for `quiet`, or `max` elapsed. Crude "command finished" detector.
    #[allow(dead_code)] // used by the examples and tests
    pub async fn wait_quiet(&self, quiet: Duration, max: Duration) {
        let start = Instant::now();
        while start.elapsed() < max && self.screen.lock().unwrap().last_output.elapsed() < quiet {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Poll until the screen contains `needle` (e.g. a prompt), or `max` elapsed. Returns whether it appeared.
    #[allow(dead_code)]
    pub async fn wait_for(&self, needle: &str, max: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < max {
            if self.screen().contains(needle) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    /// Type a command + Enter and wait until it is done (see `wait_done`). Caller must hold run_lock.
    async fn exec(&self, cmd: &str, max: Duration, quiet: Duration) -> Result<(), Err> {
        // Don't type ahead into a busy shell: msys bash (and some devices) drop input typed before the prompt.
        let ready = Instant::now();
        while ready.elapsed() < Duration::from_secs(10) {
            let s = self.state();
            if s.pager && s.idle >= Duration::from_millis(500) {
                // An earlier command was left sitting at --More--: quit it, or our command would be eaten as a keypress.
                self.send("q").await?;
                self.touch();
            } else if s.prompt && s.idle >= Duration::from_millis(250) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let before = {
            let mut g = self.screen.lock().unwrap();
            g.last_output = Instant::now();
            g.total
        };
        self.send(&format!("{cmd}\r")).await?;
        self.wait_done(before, max, quiet).await;
        Ok(())
    }

    fn state(&self) -> State {
        let g = self.screen.lock().unwrap();
        let screen = g.parser.screen().contents();
        let last = screen.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
        State { idle: g.last_output.elapsed(), total: g.total, prompt: looks_like_prompt(last), pager: is_pager_prompt(last) }
    }

    /// Restart the idle clock (after we type something, so the same --More-- is not answered twice).
    fn touch(&self) {
        self.screen.lock().unwrap().last_output = Instant::now();
    }

    /// Done = the device has replied (bytes arrived since `before`), the last screen line looks like a prompt,
    /// and output paused 250 ms. Fallback: `quiet` of total silence, or `max`.
    /// If output stops at a pager prompt (--More--) press space and keep going, whether or not the pager
    /// was turned off beforehand.
    async fn wait_done(&self, before: u64, max: Duration, quiet: Duration) {
        let start = Instant::now();
        while start.elapsed() < max {
            let s = self.state();
            if s.pager && s.idle >= Duration::from_millis(500) {
                let _ = self.send(" ").await;
                self.touch();
            } else if (s.total > before && s.prompt && s.idle >= Duration::from_millis(250)) || s.idle >= quiet {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Run `cmd` and return everything it printed. `pager_off` / `pager_on` (skipped when empty) are typed
    /// before and after, so long output isn't paged; they are the app's own commands, not the AI's.
    /// shortcut: a command that prints nothing for 3 s without ending in a prompt char returns early; use `run_patient` for a
    /// command that changes something.
    pub async fn run(&self, cmd: &str, pager_off: &str, pager_on: &str, max: Duration) -> Result<String, Err> {
        self.run_with(cmd, pager_off, pager_on, max, QUIET).await
    }

    /// Like `run`, for a command that changes something and may stay silent while the device works: it is finished when the prompt
    /// comes back, or after 30 s of silence, or at `max`.
    pub async fn run_patient(&self, cmd: &str, pager_off: &str, pager_on: &str, max: Duration) -> Result<String, Err> {
        self.run_with(cmd, pager_off, pager_on, max, QUIET_LONG).await
    }

    async fn run_with(&self, cmd: &str, pager_off: &str, pager_on: &str, max: Duration, quiet: Duration) -> Result<String, Err> {
        let _one_at_a_time = self.run_lock.lock().await;
        let pager_max = Duration::from_secs(5);
        if !pager_off.is_empty() {
            self.exec(pager_off, pager_max, QUIET).await?;
        }
        self.screen.lock().unwrap().capture = Some(Vec::new());
        let sent = self.exec(cmd, max, quiet).await;
        let (bytes, cols) = {
            let mut g = self.screen.lock().unwrap();
            (g.capture.take().unwrap_or_default(), g.parser.screen().size().1)
        };
        if !pager_on.is_empty() {
            let _ = self.exec(pager_on, pager_max, QUIET).await; // always try to restore the pager
        }
        sent?;
        Ok(render(&bytes, cols))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pager_detection() {
        for p in ["--More--", " --More-- ", "-- MORE --, next page: Space", "---(more 40%)---", "---- More ----"] {
            assert!(super::is_pager_prompt(p), "{p}");
        }
        for n in ["", "sw1#", "show more", "no more vlans", "interface Gi1/0/1 -- uplink"] {
            assert!(!super::is_pager_prompt(n), "{n}");
        }
    }

    #[test]
    fn prompt_detection() {
        for p in ["sw1#", "sw1(config)# ", "host>", "user@host:~$ ", "[root@h ~]# "] {
            assert!(super::looks_like_prompt(p), "{p}");
        }
        for n in ["", "seq 1 200", "sw1# show version", "Interface  Status"] {
            assert!(!super::looks_like_prompt(n), "{n}");
        }
    }

    #[test]
    fn render_keeps_output_longer_than_a_screen() {
        let bytes: Vec<u8> = (1..=300).flat_map(|i| format!("line {i}\r\n").into_bytes()).collect();
        let out = super::render(&bytes, std::num::NonZeroU16::new(80).unwrap());
        assert!(out.contains("line 1\n") && out.contains("line 300"), "lost lines");
    }
}

/// A serial console tested against a simulated router, since no cable is needed to prove the session logic.
#[cfg(test)]
mod legacy_tests {
    #[test]
    fn old_algorithms_come_last_so_modern_ones_still_win() {
        let (d, p) = (russh::Preferred::default(), super::preferred_with_legacy());
        assert_eq!(&p.kex[..d.kex.len()], &d.kex[..], "the defaults keep their order");
        assert!(p.kex.contains(&russh::kex::DH_G14_SHA1), "the error in the screenshot: only group14-sha1 was offered by the device");
        assert!(p.cipher.contains(&russh::cipher::AES_128_CBC) && p.mac.contains(&russh::mac::HMAC_SHA1));
        assert_eq!(&p.cipher[..d.cipher.len()], &d.cipher[..]);
    }
}

#[cfg(test)]
mod console_tests {
    use super::*;
    use std::io;
    use std::sync::mpsc;

    /// The device-to-computer wire. Times out when quiet, like a real port, and breaks when the cable is pulled.
    struct Wire { rx: mpsc::Receiver<Vec<u8>>, pending: Vec<u8> }
    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pending.is_empty() {
                match self.rx.recv_timeout(Duration::from_millis(30)) {
                    Ok(v) => self.pending = v,
                    Err(mpsc::RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            }
            let n = self.pending.len().min(buf.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        }
    }

    /// The computer-to-device wire, plus a record of break on/off calls.
    struct Keys { tx: mpsc::Sender<Vec<u8>>, breaks: Arc<Mutex<Vec<bool>>> }
    impl Write for Keys {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.tx.send(b.to_vec()).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    impl Console for Keys {
        fn set_break(&mut self, on: bool) -> Result<(), Err> {
            self.breaks.lock().unwrap().push(on);
            Ok(())
        }
    }

    /// A tiny router: echoes keystrokes, answers `show version`, and pages `show long` with --More--.
    fn router(keys: mpsc::Receiver<Vec<u8>>, out: mpsc::Sender<Vec<u8>>) {
        std::thread::spawn(move || {
            let _ = out.send(b"\r\nrouter#".to_vec());
            let mut line = String::new();
            while let Ok(chunk) = keys.recv() {
                for b in chunk {
                    let _ = out.send(vec![b]); // echo, as a real console does
                    if b != b'\r' {
                        line.push(b as char);
                        continue;
                    }
                    let _ = out.send(b"\n".to_vec());
                    match line.as_str() {
                        "show version" => { let _ = out.send(b"Fake IOS 1.0\r\nuptime 3 days\r\n".to_vec()); }
                        "write memory" => { // silent while it works, for longer than the short wait
                            std::thread::sleep(Duration::from_secs(4));
                            let _ = out.send(b"[OK]\r\n".to_vec());
                        }
                        "show long" => {
                            for page in 1..=3 {
                                let text: String = (1..=5).map(|i| format!("p{page}-line{i}\r\n")).collect();
                                let _ = out.send(text.into_bytes());
                                if page < 3 {
                                    let _ = out.send(b"--More--".to_vec());
                                    loop { // wait for the space bar, like a pager
                                        match keys.recv() {
                                            Ok(k) if k.contains(&b' ') => break,
                                            Ok(_) => {}
                                            Err(_) => return,
                                        }
                                    }
                                    let _ = out.send(b"\r        \r".to_vec());
                                }
                            }
                        }
                        _ => { let _ = out.send(b"% Invalid input\r\n".to_vec()); }
                    }
                    line.clear();
                    let _ = out.send(b"router#".to_vec());
                }
            }
        });
    }

    /// A session wired to a simulated router. Also returns the break log and an "on_close was called" flag.
    fn session() -> (Session, Arc<Mutex<Vec<bool>>>, Arc<AtomicBool>) {
        let (out_tx, out_rx) = mpsc::channel();
        let (key_tx, key_rx) = mpsc::channel();
        router(key_rx, out_tx);
        let breaks = Arc::new(Mutex::new(vec![]));
        let closed = Arc::new(AtomicBool::new(false));
        let c2 = closed.clone();
        let s = Session::from_console(
            Wire { rx: out_rx, pending: vec![] }, Box::new(Keys { tx: key_tx, breaks: breaks.clone() }),
            40, 120, |_| {}, move || c2.store(true, Ordering::SeqCst),
        ).unwrap();
        (s, breaks, closed)
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..100 {
            if f() { return; }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test]
    async fn runs_commands_and_returns_their_output() {
        let (s, _, _) = session();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        let out = s.run("show version", "", "", Duration::from_secs(5)).await.unwrap();
        assert!(out.contains("Fake IOS 1.0") && out.contains("uptime 3 days"), "{out}");
        let bad = s.run("bogus", "", "", Duration::from_secs(5)).await.unwrap();
        assert!(bad.contains("% Invalid input"), "{bad}");
    }

    #[tokio::test]
    async fn a_command_that_changes_something_waits_through_a_silent_stretch_for_the_prompt() {
        let (s, _, _) = session();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        let out = s.run_patient("write memory", "", "", Duration::from_secs(20)).await.unwrap();
        assert!(out.contains("[OK]"), "returned before the device finished:\n{out}");
        let after = s.run("show version", "", "", Duration::from_secs(5)).await.unwrap();
        assert!(after.contains("Fake IOS 1.0") && !after.contains("[OK]"), "the next command starts clean:\n{after}");
    }

    #[tokio::test]
    async fn pager_prompts_are_answered() {
        let (s, _, _) = session();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        let out = s.run("show long", "", "", Duration::from_secs(15)).await.unwrap();
        for want in ["p1-line1", "p2-line3", "p3-line5"] {
            assert!(out.contains(want), "missing {want} in:\n{out}");
        }
        assert!(!out.contains("--More--"), "{out}");
    }

    #[tokio::test]
    async fn break_is_held_then_released() {
        let (s, breaks, _) = session();
        s.send_break().await.unwrap();
        assert_eq!(*breaks.lock().unwrap(), vec![true, false]);
    }

    #[tokio::test]
    async fn pulling_the_cable_closes_the_session() {
        let (out_tx, out_rx) = mpsc::channel();
        let (key_tx, _key_rx) = mpsc::channel();
        let closed = Arc::new(AtomicBool::new(false));
        let c2 = closed.clone();
        let s = Session::from_console(
            Wire { rx: out_rx, pending: vec![] }, Box::new(Keys { tx: key_tx, breaks: Default::default() }),
            40, 120, |_| {}, move || c2.store(true, Ordering::SeqCst),
        ).unwrap();
        out_tx.send(b"router#".to_vec()).unwrap();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        drop(out_tx); // the cable comes out
        until("the session to notice", || s.is_closed() && closed.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn closing_a_tab_stops_the_reader_and_frees_the_port() {
        let (s, _, closed) = session();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        drop(s);
        until("the reader thread to stop", || closed.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn a_second_break_works_after_the_first() {
        // (The refusal on an SSH session is not tested: building one needs a live server.)
        let (s, breaks, _) = session();
        s.send_break().await.unwrap();
        s.send_break().await.unwrap();
        assert_eq!(*breaks.lock().unwrap(), vec![true, false, true, false]);
    }
}
