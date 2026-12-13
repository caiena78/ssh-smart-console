// Session core: one SSH shell channel or one serial console, feeding a vt100 screen that the UI and AI tools can
// both read. Everything above the transport (capture, pager handling, prompt detection) is shared.
use crate::hostkeys::{self, HostKeys};
use crate::netstat::{Probe, Report, Tracked};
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
    pub term: Option<String>, // the terminal type asked for; None = xterm-256color
    pub forwards: Vec<Forward>,
    pub proxy: Option<crate::proxy::Proxy>, // reach the first hop (the jump host, or the target) through this SOCKS5 / HTTP CONNECT proxy
}

/// One local port forward (like `ssh -L`): connections to 127.0.0.1:`listen` are carried through the session to `host`:`port`.
#[derive(Clone, Debug, PartialEq)]
pub struct Forward { pub listen: u16, pub host: String, pub port: u16 }

/// `8080:10.1.1.1:80`, one per line; blank lines and `#` comments are ignored. shortcut: local forwards only, on 127.0.0.1; no remote (-R),
/// dynamic (-D) or X11 forwarding.
pub fn parse_forwards(text: &str) -> Result<Vec<Forward>, String> {
    let mut out = vec![];
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        // an IPv6 target goes in brackets: 8080:[2001:db8::1]:80
        let p: Vec<&str> = match line.split_once(":[") {
            Some((l, rest)) => rest.split_once("]:").filter(|(h, _)| !h.contains(['[', ']'])).map(|(h, d)| vec![l, h, d]).unwrap_or_default(),
            None => line.split(':').collect(),
        };
        let (l, h, d) = match p[..] { [l, h, d] if !h.is_empty() => (l, h, d), _ => return Err(format!("Port forward \"{line}\": write it as listen-port:host:port, for example 8080:10.1.1.1:80.")) };
        let (Ok(listen), Ok(port)) = (l.parse::<u16>(), d.parse::<u16>()) else { return Err(format!("Port forward \"{line}\": the ports must be numbers from 1 to 65535.")) };
        if listen == 0 || port == 0 { return Err(format!("Port forward \"{line}\": the ports must be numbers from 1 to 65535.")); }
        out.push(Forward { listen, host: h.to_string(), port });
    }
    Ok(out)
}

/// Listen for each forward and carry its connections through `handle`. The returned set owns the listeners: dropping it (the session going
/// away) stops them, and a listener also stops by itself once the connection has ended, so a reconnect can bind the same port again.
/// A port that cannot be bound is returned as a message and skipped; the session still opens.
async fn forward_all(handle: &Arc<client::Handle<Handler>>, list: Vec<Forward>, closed: &Arc<AtomicBool>) -> (tokio::task::JoinSet<()>, Vec<String>) {
    let (mut set, mut problems) = (tokio::task::JoinSet::new(), vec![]);
    for f in list {
        let listener = match tokio::net::TcpListener::bind(("127.0.0.1", f.listen)).await {
            Ok(l) => l,
            Err(e) => { problems.push(format!("\r\n[port forward {}: cannot listen on 127.0.0.1:{}: {e}]\r\n", f.listen, f.listen)); continue; }
        };
        let (h, closed) = (handle.clone(), closed.clone());
        set.spawn(async move {
            let mut conns = tokio::task::JoinSet::new(); // dropped with this task, which ends every open forwarded connection
            loop {
                while conns.try_join_next().is_some() {}
                tokio::select! {
                    r = listener.accept() => {
                        // a failed accept (out of file handles) would otherwise spin
                        let Ok((mut sock, peer)) = r else { tokio::time::sleep(Duration::from_millis(100)).await; continue };
                        // opened in the connection's own task, so one slow open does not hold up the others
                        let (h, host, port) = (h.clone(), f.host.clone(), f.port);
                        conns.spawn(async move {
                            let Ok(ch) = h.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", peer.port().into()).await else { return };
                            let mut stream = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
                        });
                    }
                    _ = tokio::time::sleep(Duration::from_secs(1)) => if closed.load(Ordering::SeqCst) { break },
                }
            }
        });
    }
    (set, problems)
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
    last: String,   // that last line, trailing spaces removed
}

/// How long the device may stay silent before a command counts as finished even though no prompt came back. A read-only command is
/// quick, so a short wait is right. A command that changes something (`copy run start`, `write memory`) can sit silent for much longer
/// while the device works, so it waits for the prompt and gives up on silence only after the long one.
const QUIET: Duration = Duration::from_secs(3);
const QUIET_LONG: Duration = Duration::from_secs(30);

const CAPTURE_MAX: usize = 4 << 20; // shortcut: output beyond 4 MB per command is dropped, raise or stream if needed

/// Cells (rows x cols) in one replay terminal: about 64 MB, whatever the tab's width.
const RENDER_CELLS: usize = 2_000_000;

/// Replay captured bytes as plain text, so the AI gets the whole output. The output is cut into chunks at line ends and each chunk
/// is replayed on its own terminal, tall enough (wrapped lines and tabs counted) that nothing scrolls off the top.
/// shortcut: a move to an absolute row (`ESC[24;1H`) or a cursor-up that reaches back past a chunk's start is replayed within that
/// chunk only, so such output can still be overwritten (plan.md F11); clamp cursor-row moves if a device turns out to need it.
fn render(bytes: &[u8], cols: NonZeroU16) -> String {
    let c = usize::from(cols.get());
    let rows = (RENDER_CELLS / c).clamp(64, 4000);
    let budget = rows * 3 / 4; // the rest is room for what the estimate misses (cursor-down moves and the like)
    let mut out = String::new();
    let mut start = 0;
    while start < bytes.len() {
        let end = start + chunk_len(&bytes[start..], c, budget);
        out.push_str(&render_chunk(&bytes[start..end], cols, rows as u16));
        start = end;
    }
    while out.ends_with('\n') {
        out.pop();
    }
    out
}

/// Rows a line can take at most: a tab moves up to 8 columns, every other byte at most one.
fn rows_for(line: &[u8], cols: usize) -> usize {
    let tabs = line.iter().filter(|&&b| b == b'\t').count();
    1 + (line.len() + 7 * tabs) / cols
}

/// How many bytes of `b` make the next chunk: whole lines that fit in `budget` rows, or, for one line too long to fit alone,
/// as much of it as surely fits (cut before a UTF-8 continuation byte, never inside a character).
fn chunk_len(b: &[u8], cols: usize, budget: usize) -> usize {
    let (mut rows, mut pos) = (0, 0);
    for line in b.split_inclusive(|&x| x == b'\n') {
        let need = rows_for(line, cols);
        if rows + need > budget {
            if pos > 0 {
                return pos;
            }
            let mut cut = ((budget - 1) * cols / 8).clamp(1, line.len());
            while cut > 1 && cut < line.len() && line[cut] & 0xC0 == 0x80 {
                cut -= 1;
            }
            return cut;
        }
        rows += need;
        pos += line.len();
    }
    pos
}

/// The text of one chunk, up to the cursor (or the last row written, if the cursor was moved above it). Blank lines are kept,
/// and a chunk ends with a newline exactly when its bytes do, so chunks join into the text one tall terminal would show.
fn render_chunk(b: &[u8], cols: NonZeroU16, rows: u16) -> String {
    let mut p = vt100::Parser::new(NonZeroU16::new(rows).unwrap(), cols, 0);
    p.process(b);
    let s = p.screen();
    let cursor = s.cursor_position().0;
    let last = s.rows(0, cols.get()).enumerate().filter(|(_, r)| !r.is_empty()).map(|(i, _)| i as u16).last().unwrap_or(0);
    let end = cursor.max(last);
    let mut text = s.contents_between(0, 0, end, cols.get());
    if end > cursor && b.ends_with(b"\n") {
        text.push('\n');
    }
    text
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


/// How long to wait for a device (or proxy, or jump host) to answer before giving up. Without it a host that accepts the connection and then says
/// nothing leaves the tab on "Connecting..." forever.
#[cfg(not(test))]
const CONNECT_WAIT: Duration = Duration::from_secs(20);
#[cfg(test)]
const CONNECT_WAIT: Duration = Duration::from_secs(1);

async fn within<T>(what: &str, f: impl std::future::Future<Output = Result<T, Err>>) -> Result<T, Err> {
    tokio::time::timeout(CONNECT_WAIT, f).await.unwrap_or_else(|_| Err(format!("No answer from {what} after {} seconds.", CONNECT_WAIT.as_secs()).into()))
}

/// Connect to the first hop (directly or through the proxy) and log in to nothing yet. The socket is opened here rather than by russh so
/// its TCP counters can be read for the tab's link light (netstat.rs); `what` names where that socket really goes.
async fn open_hop(config: Arc<client::Config>, host: &str, port: u16, keys: Option<HostKeys>, proxy: &Option<crate::proxy::Proxy>, what: String) -> Result<(client::Handle<Handler>, Arc<Probe>), Err> {
    within(&format!("{host}:{port}"), async {
        let sock = match proxy {
            None => tokio::net::TcpStream::connect((host, port)).await?,
            Some(p) => crate::proxy::connect(p, host, port).await?,
        };
        let (sock, probe) = Tracked::new(sock, what);
        Ok((open_over(config, sock, keys).await?, probe))
    }).await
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

/// The largest screen side: more than any window shows, and small enough that a size sent by a web page cannot make the screen
/// (allocated up front, with 2,000 rows of scrollback) exhaust memory.
pub const SIZE_MAX: u16 = 500;

/// The screen size to use, or None if a side is zero.
fn dims(rows: u16, cols: u16) -> Option<(NonZeroU16, NonZeroU16)> {
    Some((NonZeroU16::new(rows.min(SIZE_MAX))?, NonZeroU16::new(cols.min(SIZE_MAX))?))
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
    /// The window changed size. Only telnet (NAWS) cares; a serial line has no way to say so.
    fn resize(&mut self, _rows: u16, _cols: u16) -> Result<(), Err> { Ok(()) }
}

enum Link {
    // dropping a handle closes its connection; the jump host's must outlive the session, because the session runs inside it
    Ssh { write: ChannelWriteHalf<client::Msg>, handle: Arc<client::Handle<Handler>>, _jump: Option<client::Handle<Handler>>, _forwards: tokio::task::JoinSet<()> },
    Console(Mutex<Box<dyn Console>>),
}

pub struct Session {
    link: Link,
    screen: Arc<Mutex<Screen>>,
    closed: Arc<AtomicBool>,          // set when the other end closes or the cable is pulled; also tells a serial reader to stop
    run_lock: tokio::sync::Mutex<()>, // serializes run() so parallel tool calls do not interleave keystrokes
    sftp: tokio::sync::OnceCell<Arc<russh_sftp::client::SftpSession>>, // opened the first time the file browser asks
    probe: Option<Arc<Probe>>,        // reads the connection's TCP counters; None for a serial console
    health: Mutex<Option<Report>>,    // the latest judgement of those counters, for windows that join later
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
        let Some((r, c)) = dims(rows, cols) else {
            return Err("terminal size must be non-zero".into());
        };
        let config =Arc::new(client::Config { preferred: preferred_with_legacy(), keepalive_interval: net.keepalive, ..Default::default() });
        // the socket goes to the proxy if there is one, else the jump host if there is one, else the device
        let (via_proxy, via_jump) = (net.proxy.as_ref().map(|x| format!("{}:{}", x.host, x.port)), net.jump.is_some());
        let first = |h: &str, p: u16| match &via_proxy {
            Some(x) => format!("the proxy {x} (not the device: what lies beyond it is not measured)"),
            None if via_jump => format!("the jump host {h}:{p} (not the device: the link beyond it is not measured)"),
            None => format!("{h}:{p}"),
        };
        let ((mut h, probe), jump) = match net.jump {
            None => (open_hop(config, host, port, keys, &net.proxy, first(host, port)).await?, None),
            Some(j) => {
                let what = format!("the jump host {}", j.host);
                let (mut jh, probe) = open_hop(config.clone(), &j.host, j.port, j.keys, &net.proxy, first(&j.host, j.port)).await.map_err(|e| -> Err { format!("{what}: {e}").into() })?;
                login(&mut jh, &j.user, j.auth).await.map_err(|e| -> Err { format!("{what}: {e}").into() })?;
                let ch = within(&what, async { Ok(jh.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0).await?) }).await
                    .map_err(|e| -> Err { format!("{what} could not reach {host}:{port}: {e}").into() })?;
                ((within(&format!("{host}:{port}"), open_over(config, ch.into_stream(), keys)).await?, probe), Some(jh))
            }
        };
        // shortcut: the login itself has no time limit, since an agent key may wait for a touch; a server that stalls there hangs the tab
        login(&mut h, user, auth).await?;
        let ch = within(&format!("{host}:{port}"), async {
            let ch = h.channel_open_session().await?;
            ch.request_pty(true, net.term.as_deref().unwrap_or("xterm-256color"), c.get().into(), r.get().into(), 0, 0, &[]).await?;
            ch.request_shell(true).await?;
            Ok(ch)
        }).await?;
        let (mut rd, write) = ch.split();

        let (screen, closed) = new_screen(r, c);
        let h = Arc::new(h);
        let (forwards, problems) = forward_all(&h, net.forwards, &closed).await;
        for p in problems { on_data(p.as_bytes()); }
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
        Ok(Self { link: Link::Ssh { write, handle: h, _jump: jump, _forwards: forwards }, screen, closed, run_lock: Default::default(), sftp: Default::default(), probe: Some(probe), health: Default::default() })
    }

    /// A session over a serial console. `reader` is read on its own thread; it should time out regularly
    /// (a serial port does), so that thread notices a close request. `console` is where keystrokes are written.
    pub fn from_console(
        reader: impl Read + Send + 'static, console: Box<dyn Console>, rows: u16, cols: u16,
        on_data: impl Fn(&[u8]) + Send + 'static,
        on_close: impl FnOnce() + Send + 'static,
    ) -> Result<Self, Err> {
        let Some((r, c)) = dims(rows, cols) else {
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
        Ok(Self { link: Link::Console(Mutex::new(console)), screen, closed, run_lock: Default::default(), sftp: Default::default(), probe: None, health: Default::default() })
    }

    /// A console over a network socket (telnet, raw TCP): its TCP counters can be read for the link light.
    pub fn with_probe(mut self, probe: Arc<Probe>) -> Self {
        self.probe = Some(probe);
        self
    }

    pub fn probe(&self) -> Option<Arc<Probe>> {
        self.probe.clone()
    }

    /// The latest connection health (None until the first reading, and always for a serial console).
    pub fn health(&self) -> Option<Report> {
        self.health.lock().unwrap().clone()
    }

    pub fn set_health(&self, r: Report) {
        *self.health.lock().unwrap() = Some(r);
    }

    /// The SFTP subsystem of this SSH session, on a channel of its own next to the shell (opened once, then reused).
    pub async fn sftp(&self) -> Result<Arc<russh_sftp::client::SftpSession>, Err> {
        let Link::Ssh { handle, .. } = &self.link else { return Err("File transfer works on SSH sessions only.".into()) };
        self.sftp.get_or_try_init(|| async {
            let ch = handle.channel_open_session().await?;
            ch.request_subsystem(true, "sftp").await.map_err(|_| -> Err { "This device does not offer SFTP. Much network gear only allows SCP, or has no file transfer over SSH at all.".into() })?;
            Ok::<_, Err>(Arc::new(russh_sftp::client::SftpSession::new(ch.into_stream()).await?))
        }).await.cloned()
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
        let Some((r, c)) = dims(rows, cols) else { return Ok(()) };
        if let Link::Ssh { write, .. } = &self.link {
            write.window_change(c.get().into(), r.get().into(), 0, 0).await?;
        } else if let Link::Console(con) = &self.link {
            con.lock().unwrap().resize(r.get(), c.get()).ok();
        }
        self.screen.lock().unwrap().parser.screen_mut().set_size(r, c);
        Ok(())
    }

    /// Poll until the screen contains `needle` (e.g. a prompt), or `max` elapsed. Returns whether it appeared.
    #[allow(dead_code)] // used by the example and the tests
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
        if self.is_closed() {
            return Err("The session is disconnected.".into());
        }
        let ready = Instant::now();
        while ready.elapsed() < Duration::from_secs(10) && !self.is_closed() {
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
        self.wait_done(before, cmd, max, quiet).await;
        Ok(())
    }

    fn state(&self) -> State {
        let g = self.screen.lock().unwrap();
        let screen = g.parser.screen().contents();
        let last = screen.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
        State { idle: g.last_output.elapsed(), total: g.total, prompt: looks_like_prompt(last), pager: is_pager_prompt(last), last: last.trim_end().to_string() }
    }

    /// Restart the idle clock (after we type something, so the same --More-- is not answered twice).
    fn touch(&self) {
        self.screen.lock().unwrap().last_output = Instant::now();
    }

    /// Done = the device has replied (bytes arrived since `before`), the last screen line looks like a prompt,
    /// and output paused 250 ms. Fallback: `quiet` of total silence, or `max`.
    /// If output stops at a pager prompt (--More--) press space and keep going, whether or not the pager
    /// was turned off beforehand. The echo of a command that itself ends in a prompt character (`show run | i #`) is not the prompt.
    async fn wait_done(&self, before: u64, cmd: &str, max: Duration, quiet: Duration) {
        let (start, cmd) = (Instant::now(), cmd.trim());
        while start.elapsed() < max && !self.is_closed() {
            let s = self.state();
            let echo = !cmd.is_empty() && (s.last.ends_with(cmd) || cmd.ends_with(&s.last)); // the whole line, or the tail of a wrapped one
            if s.pager && s.idle >= Duration::from_millis(500) {
                let _ = self.send(" ").await;
                self.touch();
            } else if (s.total > before && s.prompt && !echo && s.idle >= Duration::from_millis(250)) || s.idle >= quiet {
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
    fn port_forwards_are_parsed_and_bad_ones_refused() {
        assert_eq!(super::parse_forwards("8080:10.1.1.1:80\n\n# note\n 2222:core-1:22 ").unwrap(),
            vec![super::Forward { listen: 8080, host: "10.1.1.1".into(), port: 80 }, super::Forward { listen: 2222, host: "core-1".into(), port: 22 }]);
        assert_eq!(super::parse_forwards("8080:[2001:db8::1]:80").unwrap(), vec![super::Forward { listen: 8080, host: "2001:db8::1".into(), port: 80 }]);
        for bad in ["8080", "8080:host", "x:host:80", "8080:host:0", "0:host:80", "8080::80", "70000:h:80", "1:2:3:4", "8080:[::1:80", "8080:[]:80", "8080:[::1]:x", "8080:[a]b]:80"] {
            assert!(super::parse_forwards(bad).is_err(), "{bad}");
        }
    }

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

    fn cols(n: u16) -> std::num::NonZeroU16 {
        std::num::NonZeroU16::new(n).unwrap()
    }

    #[test]
    fn render_keeps_lines_that_wrap() {
        // 300 lines of 400 characters need 1,500 rows at 80 columns; the old renderer lost the start
        let lines: Vec<String> = (1..=300).map(|i| format!("{:<400}", format!("line {i} ")).replace(' ', "x")).collect();
        let bytes: Vec<u8> = lines.iter().flat_map(|l| format!("{l}\r\n").into_bytes()).collect();
        let out = super::render(&bytes, cols(80));
        assert_eq!(out, lines.join("\n"));
    }

    #[test]
    fn render_keeps_more_than_twenty_thousand_lines() {
        let bytes: Vec<u8> = (1..=25_000).flat_map(|i| format!("line {i}\r\n").into_bytes()).collect();
        let out = super::render(&bytes, cols(80));
        let got: Vec<&str> = out.lines().collect();
        assert_eq!(got.len(), 25_000);
        assert_eq!((got[0], got[24_999]), ("line 1", "line 25000"));
    }

    #[test]
    fn render_keeps_blank_lines_and_the_prompt_across_chunks() {
        // blank lines fall at every chunk boundary somewhere in here; the prompt with no newline ends the output
        let mut bytes: Vec<u8> = (1..=6_000).flat_map(|i| format!("l{i}\r\n\r\n").into_bytes()).collect();
        bytes.extend_from_slice(b"sw1#");
        let out = super::render(&bytes, cols(80));
        let want: String = (1..=6_000).map(|i| format!("l{i}\n\n")).collect::<String>() + "sw1#";
        assert_eq!(out, want);
    }

    #[test]
    fn render_applies_a_pager_erase_and_tabs() {
        let mut bytes: Vec<u8> = (1..=3_000).flat_map(|i| format!("a{i}\r\n").into_bytes()).collect();
        bytes.extend_from_slice(b" --More-- \r          \rnext\r\n");
        bytes.extend_from_slice(&[b'\t'; 400]);
        bytes.extend_from_slice(b"end\r\n");
        let out = super::render(&bytes, cols(80));
        assert!(out.starts_with("a1\n") && !out.contains("More"), "{}", &out[..40]);
        // the erase leaves spaces after "next"; tabs stop at the last column (they never wrap), so "end" starts there
        let tail = &out[out.len() - 100..];
        assert!(out.contains("a3000\nnext ") && tail.ends_with(&format!("\n{}end", " ".repeat(79))), "lost the end: {tail:?}");
    }

    #[test]
    fn render_keeps_one_line_longer_than_a_chunk() {
        // 1 MB with no newline at all, with multi-byte characters so a cut cannot split one
        let line = "é0123456789".repeat(80_000);
        let out = super::render(line.as_bytes(), cols(80));
        assert_eq!(out.replace('\n', ""), line);
        assert!(!out.contains('\u{FFFD}'));
    }

    #[test]
    fn render_of_nothing_is_empty() {
        assert_eq!(super::render(b"", cols(80)), "");
        assert_eq!(super::render(b"\r\n\r\n", cols(80)), "");
    }
}

/// A serial console tested against a simulated router, since no cable is needed to prove the session logic.
/// Tests against a real sshd, skipped unless SSHD_TEST is set to `user|private-key-file|port` (a throwaway sshd on 127.0.0.1 with that key authorized).
#[cfg(test)]
mod silent_host_tests {
    use super::*;

    #[tokio::test]
    async fn a_host_that_accepts_and_never_speaks_is_given_up_on() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { let _held = l.accept().await; tokio::time::sleep(Duration::from_secs(30)).await; });
        let e = Session::connect("127.0.0.1", port, "u", Auth::Password("p".into()), 24, 80, None, Net::default(), |_| {}, || {}).await.err().expect("must fail, not hang");
        assert!(e.to_string().contains("No answer from 127.0.0.1"), "{e}");
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn target() -> Option<(String, String, u16)> {
        let v = std::env::var("SSHD_TEST").ok()?;
        let p: Vec<&str> = v.split('|').collect();
        Some((p[0].to_string(), p[1].to_string(), p[2].parse().ok()?))
    }

    #[tokio::test]
    async fn a_local_port_forward_carries_a_connection_and_ends_with_the_session() {
        let Some((user, key, port)) = target() else { return };
        let net = Net { forwards: parse_forwards(&format!("18651:127.0.0.1:{port}")).unwrap(), ..Default::default() };
        let s = Session::connect("127.0.0.1", port, &user, Auth::Key { path: key, passphrase: None }, 24, 80, None, net, |_| {}, || {}).await.expect("connect");
        let mut c = tokio::net::TcpStream::connect("127.0.0.1:18651").await.expect("the forward listens");
        let mut banner = [0u8; 8];
        c.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner[..4], b"SSH-", "the far side answered through the tunnel");
        c.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        drop(c);
        drop(s); // closing the tab stops the listener and frees the port
        let mut gone = false;
        for _ in 0..50 {
            if tokio::net::TcpStream::connect("127.0.0.1:18651").await.is_err() { gone = true; break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "the forward still listens after the session was dropped");
    }

    // The proxy is a real `ssh -D` (a SOCKS5 server) pointed at the same sshd. Skipped when no ssh client is installed.
    #[tokio::test]
    async fn a_session_through_a_socks5_proxy_runs_a_command() {
        let Some((user, key, port)) = target() else { return };
        let Ok(mut proxy) = std::process::Command::new("ssh").args(["-N", "-D", "18700", "-i", &key, "-p", &port.to_string(), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", &format!("{user}@127.0.0.1")])
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() else { return };
        let mut up = false;
        for _ in 0..50 { if tokio::net::TcpStream::connect("127.0.0.1:18700").await.is_ok() { up = true; break; } tokio::time::sleep(Duration::from_millis(100)).await; }
        let res = if up {
            let net = Net { proxy: crate::proxy::parse("socks5://127.0.0.1:18700").unwrap(), ..Default::default() };
            match Session::connect("127.0.0.1", port, &user, Auth::Key { path: key, passphrase: None }, 24, 80, None, net, |_| {}, || {}).await {
                Ok(s) => s.run("echo via-proxy-$((20+22))", "", "", Duration::from_secs(15)).await.map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        } else { Err("the ssh -D proxy did not start".into()) };
        proxy.kill().ok();
        assert!(res.as_ref().is_ok_and(|o| o.contains("via-proxy-42")), "{res:?}");
    }

    #[tokio::test]
    async fn a_session_through_a_jump_host_runs_a_command() {
        let Some((user, key, port)) = target() else { return };
        let jump = Jump { host: "127.0.0.1".into(), port, user: user.clone(), auth: Auth::Key { path: key.clone(), passphrase: None }, keys: None };
        let net = Net { jump: Some(jump), keepalive: Some(Duration::from_secs(30)), ..Default::default() };
        let s = Session::connect("127.0.0.1", port, &user, Auth::Key { path: key, passphrase: None }, 24, 80, None, net, |_| {}, || {}).await.expect("connect through the jump");
        let out = s.run("echo through-the-jump-$((20+22))", "", "", Duration::from_secs(15)).await.unwrap(); // run() waits for the shell's prompt first
        assert!(out.contains("through-the-jump-42"), "{out}");
    }

    #[tokio::test]
    async fn the_file_browser_lists_uploads_downloads_and_deletes() {
        use tokio::io::AsyncWriteExt;
        let Some((user, key, port)) = target() else { return };
        let s = Session::connect("127.0.0.1", port, &user, Auth::Key { path: key, passphrase: None }, 24, 80, None, Net::default(), |_| {}, || {}).await.expect("connect");
        let sftp = s.sftp().await.expect("the sftp subsystem opens");
        let dir = format!("/tmp/crt-sftp-test-{}", std::process::id());
        sftp.create_dir(dir.clone()).await.unwrap();
        let mut f = sftp.create(format!("{dir}/hello.txt")).await.unwrap();
        f.write_all(b"hello over sftp").await.unwrap();
        f.shutdown().await.unwrap();
        let names: Vec<String> = sftp.read_dir(dir.clone()).await.unwrap().map(|e| e.file_name()).collect();
        assert!(names.contains(&"hello.txt".to_string()), "{names:?}");
        let mut back = String::new();
        sftp.open(format!("{dir}/hello.txt")).await.unwrap().read_to_string(&mut back).await.unwrap();
        assert_eq!(back, "hello over sftp");
        assert!(Arc::ptr_eq(&sftp, &s.sftp().await.unwrap()), "the channel is opened once and reused");
        sftp.rename(format!("{dir}/hello.txt"), format!("{dir}/bye.txt")).await.unwrap();
        sftp.remove_file(format!("{dir}/bye.txt")).await.unwrap();
        sftp.remove_dir(dir).await.unwrap();
    }

    #[tokio::test]
    async fn a_port_that_is_taken_is_reported_and_the_session_still_opens() {
        let Some((user, key, port)) = target() else { return };
        let _busy = std::net::TcpListener::bind("127.0.0.1:18652").unwrap();
        let said = Arc::new(Mutex::new(String::new()));
        let said2 = said.clone();
        let net = Net { forwards: parse_forwards(&format!("18652:127.0.0.1:{port}")).unwrap(), ..Default::default() };
        let s = Session::connect("127.0.0.1", port, &user, Auth::Key { path: key, passphrase: None }, 24, 80, None, net,
            move |d| said2.lock().unwrap().push_str(&String::from_utf8_lossy(d)), || {}).await.expect("connects anyway");
        assert!(said.lock().unwrap().contains("cannot listen on 127.0.0.1:18652"), "{}", said.lock().unwrap());
        drop(s);
    }
}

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
                        "show run | include #" => { // the echo ends in a prompt character, and the answer takes a moment
                            std::thread::sleep(Duration::from_secs(1));
                            let _ = out.send(b"hostname router#1\r\n".to_vec());
                        }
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
    async fn the_echo_of_a_command_ending_in_a_prompt_character_is_not_the_prompt() {
        let (s, _, _) = session();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        let out = s.run("show run | include #", "", "", Duration::from_secs(5)).await.unwrap();
        assert!(out.contains("hostname router#1"), "returned on the echo:\n{out}");
    }

    #[tokio::test]
    async fn a_run_on_a_closed_session_fails_at_once() {
        let (s, _, _) = session();
        s.closed.store(true, Ordering::SeqCst);
        let t = Instant::now();
        assert!(s.run("show version", "", "", Duration::from_secs(5)).await.is_err());
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_huge_screen_size_is_capped() {
        let (r, c) = dims(65535, 65535).unwrap();
        assert_eq!((r.get(), c.get()), (SIZE_MAX, SIZE_MAX));
        assert!(dims(0, 80).is_none());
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
