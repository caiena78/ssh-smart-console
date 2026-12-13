// A small built-in TFTP server (RFC 1350, with the blksize and tsize options) so a device can `copy` configs and code to
// and from this computer. It is OFF until the user turns it on (View → TFTP server) and the AI can see whether it is on
// (app_control tftp_status) but has no way to turn it on or off.
// One flat folder: names with a path in them are refused, so nothing outside the folder is reachable. TFTP has no login,
// so anything that can reach the port can read and overwrite the files in that folder while the server is on.
use serde_json::{json, Value};
use std::{net::IpAddr, path::{Path, PathBuf}, sync::{Arc, Mutex}, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::UdpSocket, task::{JoinHandle, JoinSet}};

const TIMEOUT: Duration = Duration::from_secs(3);
const TRIES: u32 = 5;
const MAX_WRITE: u64 = 4 << 30; // a device may upload at most 4 GiB in one file
const MAX_TRANSFERS: usize = 8;

type Fail = (u16, String); // TFTP error code and text

/// Who may use the server: asked with the address a request came from. TFTP has no login, so this is the only gate.
pub type Allow = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Does `host` (an address or a name) stand for `ip`? A name is looked up, which can take a moment: call this off the async threads.
pub fn resolves_to(host: &str, ip: IpAddr) -> bool {
    use std::net::ToSocketAddrs;
    match host.parse::<IpAddr>() {
        Ok(h) => h.to_canonical() == ip,
        Err(_) => (host, 0).to_socket_addrs().is_ok_and(|mut a| a.any(|s| s.ip().to_canonical() == ip)),
    }
}

#[cfg(test)]
pub fn anyone() -> Allow {
    Arc::new(|_| true)
}

/// The running server, and its optional connection log (off until the user turns it on; see connlog.rs).
#[derive(Default)]
pub struct Tftp {
    run: Mutex<Option<(u16, PathBuf, JoinHandle<()>)>>,
    pub log: Arc<crate::connlog::ConnLog>,
}

impl Tftp {
    pub async fn start(&self, dir: PathBuf, port: u16, allow: Allow) -> Result<(), String> {
        if self.run.lock().unwrap().is_some() {
            return Err("The TFTP server is already on.".into());
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("Could not use the folder {}: {e}", dir.display()))?;
        let sock = UdpSocket::bind(("0.0.0.0", port)).await
            .map_err(|e| format!("Could not listen on UDP port {port}: {e}. (Another TFTP server may be running, or the port needs more rights.)"))?;
        let port = sock.local_addr().map_err(|e| e.to_string())?.port();
        let task = tokio::spawn(listen(sock, dir.clone(), allow, self.log.clone()));
        *self.run.lock().unwrap() = Some((port, dir, task));
        Ok(())
    }

    /// Stops listening and abandons any transfer in progress.
    pub fn stop(&self) {
        if let Some((_, _, task)) = self.run.lock().unwrap().take() {
            task.abort();
        }
    }

    pub fn status(&self) -> Value {
        match &*self.run.lock().unwrap() {
            Some((port, dir, _)) => json!({"on": true, "port": port, "dir": dir.display().to_string(), "log": self.log.is_on(), "logFile": self.log.file()}),
            None => json!({"on": false, "log": self.log.is_on(), "logFile": self.log.file()}),
        }
    }
}

struct Req {
    write: bool,
    name: String,
    opts: Vec<(String, String)>,
}

fn parse(p: &[u8]) -> Option<Req> {
    let write = match p.get(..2)? { [0, 1] => false, [0, 2] => true, _ => return None };
    let mut f = p[2..].split(|b| *b == 0).map(|s| String::from_utf8_lossy(s).into_owned());
    let name = f.next()?;
    let mode = f.next()?.to_lowercase();
    if mode != "octet" && mode != "netascii" {
        return None;
    }
    let rest: Vec<String> = f.collect();
    let opts = rest.chunks_exact(2).map(|c| (c[0].to_lowercase(), c[1].clone())).collect();
    Some(Req { write, name, opts })
}

/// The file a request names, inside `dir`. One leading "/" is allowed (some devices send it); any other path is refused.
/// Hidden characters (bidi, zero-width) are refused too: the AI reads the folder's file names (tftp_status).
fn safe_path(dir: &Path, name: &str) -> Result<PathBuf, Fail> {
    let n = name.strip_prefix('/').unwrap_or(name);
    // Windows drops a trailing dot or space (`a.cfg.` is `a.cfg`), and a `.part` file is an upload still arriving
    if n.is_empty() || n.ends_with(['.', ' ']) || n.to_ascii_lowercase().ends_with(".part") || n.contains("..") || device(n) || n.chars().any(|c| matches!(c, '/' | '\\' | ':') || crate::connlog::hidden(c)) {
        return Err((2, "Access violation: only plain file names in the TFTP folder".into()));
    }
    Ok(dir.join(n))
}

/// A Windows device name (`COM1`, `con`, `nul.cfg`): opening it in any folder opens the device (a serial port, the console), not a file.
/// Refused on every system, so a folder shared with Windows behaves the same.
pub fn device(n: &str) -> bool {
    let stem = n.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    let numbered = |p: &str| stem.strip_prefix(p).is_some_and(|d| d.chars().count() == 1 && d.chars().all(|c| c.is_ascii_digit() || "¹²³".contains(c)));
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || numbered("COM") || numbered("LPT")
}

fn err_pkt(code: u16, msg: &str) -> Vec<u8> {
    [&[0, 5][..], &code.to_be_bytes(), msg.as_bytes(), &[0]].concat()
}
fn ack(n: u16) -> Vec<u8> {
    [&[0, 4][..], &n.to_be_bytes()].concat()
}
fn io(e: std::io::Error) -> Fail {
    (0, e.to_string())
}
fn is(p: &[u8], op: u8, n: u16) -> bool {
    p.len() >= 4 && p[0] == 0 && p[1] == op && p[2..4] == n.to_be_bytes()
}

async fn listen(sock: UdpSocket, dir: PathBuf, allow: Allow, log: Arc<crate::connlog::ConnLog>) {
    let mut set = JoinSet::new(); // dropped (so every transfer ends) when this task is aborted
    let mut buf = [0u8; 1024];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else { continue };
        while set.try_join_next().is_some() {}
        let Some(req) = parse(&buf[..n]) else { continue };
        let what = format!("{} {}", if req.write { "write" } else { "read" }, req.name);
        if set.len() >= MAX_TRANSFERS {
            log.write(&peer.ip().to_canonical().to_string(), "refused", &format!("{what}: too many transfers at once"));
            continue;
        }
        let (dir, allow, log) = (dir.clone(), allow.clone(), log.clone());
        set.spawn(async move {
            let Ok(s) = UdpSocket::bind("0.0.0.0:0").await else { return };
            if s.connect(peer).await.is_err() {
                return;
            }
            // shortcut: a stranger's request holds one of the MAX_TRANSFERS slots while its address is checked (a host name is looked up)
            let ip = peer.ip().to_canonical();
            let who = ip.to_string();
            if !tokio::task::spawn_blocking(move || allow(ip)).await.unwrap_or(false) {
                log.write(&who, "refused", &format!("{what}: this address is not allowed"));
                let _ = s.send(&err_pkt(2, "Access violation: this address is not allowed to use the TFTP server")).await;
                return;
            }
            let result = match safe_path(&dir, &req.name) {
                Ok(p) => transfer(&s, &req, &p).await,
                Err(e) => Err(e),
            };
            match &result {
                Ok(()) => log.write(&who, "done", &what),
                Err((_, msg)) => log.write(&who, "failed", &format!("{what}: {msg}")),
            }
            if let Err((code, msg)) = result {
                let _ = s.send(&err_pkt(code, &msg)).await;
            }
        });
    }
}

/// Send `out` until a packet that `want` accepts arrives. A packet from the client that is an ERROR ends it.
async fn exchange(sock: &UdpSocket, out: &[u8], buf: &mut [u8], want: impl Fn(&[u8]) -> bool) -> Result<usize, Fail> {
    for _ in 0..TRIES {
        sock.send(out).await.map_err(io)?;
        let end = tokio::time::Instant::now() + TIMEOUT;
        while let Ok(got) = tokio::time::timeout_at(end, sock.recv(buf)).await {
            let n = got.map_err(io)?;
            if n >= 2 && buf[..2] == [0, 5] {
                return Err((0, "the device ended the transfer".into()));
            }
            if want(&buf[..n]) {
                return Ok(n);
            }
        }
    }
    Err((0, "timed out waiting for the device".into()))
}

async fn transfer(sock: &UdpSocket, req: &Req, path: &Path) -> Result<(), Fail> {
    let mut blk = 512usize;
    let mut oack: Vec<(&str, String)> = vec![];
    for (k, v) in &req.opts {
        match (k.as_str(), v.parse::<usize>()) {
            ("blksize", Ok(n)) if (8..=65464).contains(&n) => { blk = n; oack.push(("blksize", n.to_string())); }
            ("tsize", Ok(n)) => {
                if req.write && n as u64 > MAX_WRITE {
                    return Err((3, "File too large".into()));
                }
                oack.push(("tsize", v.clone()));
            }
            _ => {}
        }
    }
    let mut buf = vec![0u8; blk + 4];
    if req.write { receive(sock, path, blk, oack, &mut buf).await } else { send(sock, path, blk, oack, &mut buf).await }
}

fn oack_pkt(opts: &[(&str, String)]) -> Vec<u8> {
    let mut p = vec![0, 6];
    for (k, v) in opts {
        p.extend_from_slice(k.as_bytes());
        p.push(0);
        p.extend_from_slice(v.as_bytes());
        p.push(0);
    }
    p
}

/// The device reads a file (get / copy tftp: flash:).
async fn send(sock: &UdpSocket, path: &Path, blk: usize, mut oack: Vec<(&str, String)>, buf: &mut [u8]) -> Result<(), Fail> {
    let mut f = tokio::fs::File::open(path).await
        .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { (1, "File not found".to_string()) } else { (2, e.to_string()) })?;
    let len = f.metadata().await.map_err(io)?.len();
    for o in oack.iter_mut().filter(|o| o.0 == "tsize") {
        o.1 = len.to_string();
    }
    if !oack.is_empty() {
        exchange(sock, &oack_pkt(&oack), buf, |p| is(p, 4, 0)).await?;
    }
    let mut data = vec![0u8; blk + 4];
    let mut n: u16 = 1;
    loop {
        let mut got = 0;
        while got < blk {
            match f.read(&mut data[4 + got..]).await.map_err(io)? { 0 => break, k => got += k }
        }
        data[..2].copy_from_slice(&[0, 3]);
        data[2..4].copy_from_slice(&n.to_be_bytes());
        exchange(sock, &data[..4 + got], buf, |p| is(p, 4, n)).await?;
        if got < blk {
            return Ok(()); // a short (or empty) block ends the file
        }
        n = n.wrapping_add(1);
    }
}

/// The device writes a file (put / copy running-config tftp:). An existing file of that name is replaced.
async fn receive(sock: &UdpSocket, path: &Path, blk: usize, oack: Vec<(&str, String)>, buf: &mut [u8]) -> Result<(), Fail> {
    // The data goes to a .part file that replaces the real one only when the whole file has arrived, so a transfer that fails (or is
    // faked with a write request and an error) never destroys the good copy already there. The local port keeps two uploads of one name apart.
    let port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let part = path.with_file_name(format!("{}.{port}.part", path.file_name().unwrap_or_default().to_string_lossy()));
    let r = receive_into(sock, &part, path, blk, oack, buf).await;
    if r.is_err() {
        let _ = tokio::fs::remove_file(&part).await;
    }
    r
}

async fn receive_into(sock: &UdpSocket, part: &Path, path: &Path, blk: usize, oack: Vec<(&str, String)>, buf: &mut [u8]) -> Result<(), Fail> {
    let mut f = tokio::fs::File::create(part).await.map_err(|e| (2, e.to_string()))?;
    let first = if oack.is_empty() { ack(0) } else { oack_pkt(&oack) };
    let mut n: u16 = 1;
    let mut got = exchange(sock, &first, buf, |p| p.len() >= 4 && p[..2] == [0, 3] && p[2..4] == 1u16.to_be_bytes()).await?;
    let mut total = 0u64;
    loop {
        total += (got - 4) as u64;
        if total > MAX_WRITE {
            return Err((3, "File too large".into()));
        }
        f.write_all(&buf[4..got]).await.map_err(|e| (3, e.to_string()))?;
        if got - 4 < blk {
            f.flush().await.map_err(io)?;
            drop(f);
            tokio::fs::rename(part, path).await.map_err(io)?; // before the last ACK, so the device is told "done" only when it is
            let _ = sock.send(&ack(n)).await; // the last ACK is not waited for
            return Ok(());
        }
        let next = n.wrapping_add(1);
        got = exchange(sock, &ack(n), buf, |p| is(p, 3, next)).await?;
        n = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(c: &UdpSocket, to: &str, pkt: &[u8]) -> (Vec<u8>, std::net::SocketAddr) {
        c.send_to(pkt, to).await.unwrap();
        let mut b = vec![0u8; 700];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), c.recv_from(&mut b)).await.unwrap().unwrap();
        b.truncate(n);
        (b, from)
    }

    #[test]
    fn only_plain_names_are_served() {
        let d = Path::new("t");
        for ok in ["a.cfg", "/a.cfg", "c9300-universalk9.17.09.04.SPA.bin"] {
            assert!(safe_path(d, ok).is_ok(), "{ok}");
        }
        for ok in ["console.cfg", "com10.bin", "nul-sw.cfg", "a.con"] {
            assert!(safe_path(d, ok).is_ok(), "{ok}");
        }
        for bad in ["", "/", "../a", "a/../b", "sub/a", "..\\a", "C:a", "/etc/passwd", "a\0b", "a.cfg:x", "COM1", "com1.cfg", "/nul", "CON .txt",
                    "lpt¹", "conout$", "a\u{202e}gfc.exe", "a\u{200b}.cfg", "a\u{2028}b",
                    "a.cfg.", "a.cfg ", "a.cfg.4242.part", "a.PART"] {
            assert!(safe_path(d, bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_device_can_put_then_get_a_file_and_cannot_leave_the_folder() {
        let dir = std::env::temp_dir().join(format!("ssh-claude-tftp-test-{}", std::process::id()));
        let t = Tftp::default();
        t.start(dir.clone(), 0, anyone()).await.unwrap();
        let server = format!("127.0.0.1:{}", t.status()["port"]);
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // put: WRQ, then ACK 0, DATA 1 (short, so the last), ACK 1
        let (a, peer) = get(&c, &server, b"\0\x02a.cfg\0octet\0").await;
        assert_eq!(a, ack(0));
        c.send_to(b"\0\x03\0\x01hello", peer).await.unwrap();
        let mut b = [0u8; 16];
        c.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..4], ack(1).as_slice());
        assert_eq!(std::fs::read(dir.join("a.cfg")).unwrap(), b"hello");

        // get: RRQ, then DATA 1
        let (d, peer) = get(&c, &server, b"\0\x01a.cfg\0octet\0").await;
        assert_eq!(d, b"\0\x03\0\x01hello");
        c.send_to(&ack(1), peer).await.unwrap();

        // outside the folder, and missing: an ERROR packet each
        assert_eq!(get(&c, &server, b"\0\x01../x\0octet\0").await.0[..4], [0, 5, 0, 2]);
        assert_eq!(get(&c, &server, b"\0\x01nope\0octet\0").await.0[..4], [0, 5, 0, 1]);

        t.stop();
        assert_eq!(t.status()["on"], false);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn connections_are_logged_only_when_the_log_is_turned_on() {
        let dir = std::env::temp_dir().join(format!("ssh-claude-tftp-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_file = std::env::temp_dir().join(format!("ssh-claude-tftp-log-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&log_file);
        let t = Tftp::default();
        assert_eq!(t.status()["log"], false, "off by default");
        t.log.set_path(log_file.clone());
        t.start(dir.clone(), 0, anyone()).await.unwrap();
        let server = format!("127.0.0.1:{}", t.status()["port"]);
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (d, _) = get(&c, &server, b" nope octet ").await; // refused with an error, and nothing is logged
        assert_eq!(d[..4], [0, 5, 0, 1]);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!log_file.exists(), "nothing is written while the log is off");
        t.log.set_on(true);
        assert_eq!(t.status()["log"], true);
        let _ = get(&c, &server, b" nope octet ").await;
        let _ = get(&c, &server, b" ../x octet ").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let text = std::fs::read_to_string(&log_file).unwrap();
        assert!(text.contains("| 127.0.0.1 | failed | read nope: File not found"), "{text}");
        assert!(text.contains("| failed | read ../x: Access violation"), "{text}");
        t.stop();
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_file(log_file);
    }

    #[test]
    fn a_host_stands_for_its_address() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(resolves_to("10.1.2.3", ip("10.1.2.3")) && !resolves_to("10.1.2.3", ip("10.1.2.4")));
        assert!(resolves_to("::ffff:10.1.2.3", ip("10.1.2.3")), "an IPv4 address that arrives mapped into IPv6 is still that address");
        assert!(resolves_to("127.0.0.1", ip("127.0.0.1")) && !resolves_to("no such host.invalid", ip("10.1.2.3")));
    }

    #[tokio::test]
    async fn an_address_that_is_not_allowed_is_refused_and_nothing_is_written() {
        let dir = std::env::temp_dir().join(format!("ssh-claude-tftp-deny-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = Tftp::default();
        let allow: Allow = Arc::new(|ip| ip != "127.0.0.1".parse::<IpAddr>().unwrap()); // the test client is the stranger
        t.start(dir.clone(), 0, allow).await.unwrap();
        std::fs::write(dir.join("a.cfg"), b"secret config").unwrap();
        let server = format!("127.0.0.1:{}", t.status()["port"]);
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(get(&c, &server, b"\0\x01a.cfg\0octet\0").await.0[..4], [0, 5, 0, 2], "a read is refused");
        assert_eq!(get(&c, &server, b"\0\x02b.cfg\0octet\0").await.0[..4], [0, 5, 0, 2], "a write is refused");
        assert!(!dir.join("b.cfg").exists());
        t.stop();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_upload_that_fails_leaves_the_file_that_was_there_and_no_part_file() {
        let dir = std::env::temp_dir().join(format!("ssh-claude-tftp-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = Tftp::default();
        t.start(dir.clone(), 0, anyone()).await.unwrap();
        std::fs::write(dir.join("core.cfg"), b"yesterday's good backup").unwrap();
        let server = format!("127.0.0.1:{}", t.status()["port"]);
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // a write request, one full block, then the device gives up: the old file must survive
        let (a, peer) = get(&c, &server, b" core.cfg octet ").await;
        assert_eq!(a, ack(0));
        let mut data = b"  ".to_vec();
        data.extend_from_slice(&[b'x'; 512]);
        let (a, _) = get(&c, &peer.to_string(), &data).await;
        assert_eq!(a, ack(1));
        let (e, _) = get(&c, &peer.to_string(), b"   stop ").await; // the device's ERROR; the server answers with its own
        assert_eq!(e[..2], [0, 5]);
        assert_eq!(std::fs::read(dir.join("core.cfg")).unwrap(), b"yesterday's good backup");
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["core.cfg"], "no .part file is left behind");

        // and a finished upload replaces it
        let (a, peer) = get(&c, &server, b" core.cfg octet ").await;
        assert_eq!(a, ack(0));
        c.send_to(b"  new", peer).await.unwrap();
        let mut b = [0u8; 16];
        c.recv_from(&mut b).await.unwrap();
        assert_eq!(std::fs::read(dir.join("core.cfg")).unwrap(), b"new");

        t.stop();
        let _ = std::fs::remove_dir_all(dir);
    }
}
