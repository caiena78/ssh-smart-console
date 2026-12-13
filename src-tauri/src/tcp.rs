// Telnet and raw TCP consoles (terminal servers, old switches). Like serial, the socket is handed to `ssh::Session::from_console`, which does
// the screen, command capture and pager handling. Telnet adds the protocol bytes on top: we answer option requests and hide them from the screen.
use crate::ssh::{Console, Err, Session};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const BRK: u8 = 243;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3; // suppress go-ahead
const OPT_TTYPE: u8 = 24; // terminal type
const OPT_NAWS: u8 = 31; // window size
const SUB_CAP: usize = 64; // a longer subnegotiation is not one we understand; the rest is dropped

/// Splits what the far end sent into screen text and the replies we owe it. Keeps its place between reads, since a command can be cut in two.
#[derive(Default)]
struct Telnet {
    state: St,
    verb: u8,
    sub: Vec<u8>,          // the subnegotiation being read, option byte first
    term: String,          // what to answer when asked for the terminal type
    size: Arc<AtomicU32>,  // rows << 16 | cols, kept up to date by the writer, so the first report after a resize is the new size
    naws: Arc<AtomicBool>, // window size was agreed: the writer may report resizes
    ttype: bool,
}

fn pack(rows: u16, cols: u16) -> u32 {
    (rows as u32) << 16 | cols as u32
}

/// The window size report: IAC SB NAWS cols rows IAC SE, with any 0xFF in the numbers doubled.
fn naws_report(rows: u16, cols: u16) -> Vec<u8> {
    let mut out = vec![IAC, SB, OPT_NAWS];
    for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) { out.push(b); if b == IAC { out.push(IAC); } }
    out.extend([IAC, SE]);
    out
}
#[derive(Default, Clone, Copy, PartialEq)]
enum St { #[default] Data, Iac, Opt, Sub, SubIac }

impl Telnet {
    fn new(term: &str, size: Arc<AtomicU32>, naws: Arc<AtomicBool>) -> Self {
        Self { term: if term.is_empty() { "xterm".into() } else { term.into() }, size, naws, ..Default::default() }
    }
    /// shortcut: we accept ECHO and suppress-go-ahead (what a line-mode console needs), and offer the window size and terminal type only once
    /// the device asks for them. Every other option is refused.
    fn feed(&mut self, input: &[u8], text: &mut Vec<u8>, replies: &mut Vec<u8>) {
        for &b in input {
            match self.state {
                St::Data if b == IAC => self.state = St::Iac,
                St::Data => text.push(b),
                St::Iac => match b {
                    IAC => { text.push(IAC); self.state = St::Data } // an escaped 0xFF in the data
                    WILL | WONT | DO | DONT => { self.verb = b; self.state = St::Opt }
                    SB => { self.sub.clear(); self.state = St::Sub }
                    _ => self.state = St::Data, // NOP, go-ahead and the like
                },
                St::Opt => {
                    match (self.verb, b) { // answer requests only, never answers, or two clients would loop forever
                        (WILL, OPT_ECHO | OPT_SGA) => replies.extend([IAC, DO, b]),
                        (WILL, _) => replies.extend([IAC, DONT, b]),
                        (DO, OPT_NAWS) => if !self.naws.swap(true, Ordering::SeqCst) { // swapped before the size is read, so a resize in between is reported by the writer
                            let s = self.size.load(Ordering::SeqCst);
                            replies.extend([IAC, WILL, b]);
                            replies.extend(naws_report((s >> 16) as u16, s as u16));
                        },
                        (DO, OPT_TTYPE) => if !std::mem::replace(&mut self.ttype, true) { replies.extend([IAC, WILL, b]); },
                        (DO, _) => replies.extend([IAC, WONT, b]),
                        _ => {}
                    }
                    self.state = St::Data;
                }
                St::Sub if b == IAC => self.state = St::SubIac,
                St::Sub => if self.sub.len() < SUB_CAP { self.sub.push(b) },
                St::SubIac if b == SE => {
                    if self.sub == [OPT_TTYPE, 1] && self.ttype { // SEND: answer IS <name>
                        replies.extend([IAC, SB, OPT_TTYPE, 0]);
                        replies.extend(self.term.bytes().filter(|&c| c != IAC));
                        replies.extend([IAC, SE]);
                    }
                    self.state = St::Data;
                }
                St::SubIac => { if b == IAC && self.sub.len() < SUB_CAP { self.sub.push(IAC); } self.state = St::Sub } // IAC IAC inside is a data byte
            }
        }
    }
}

struct Reader { sock: TcpStream, reply: TcpStream, telnet: Option<Telnet> }

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut raw = [0u8; 4096];
        let n = self.sock.read(&mut raw)?; // a timeout comes up as an error the session's reader knows to retry
        if n == 0 {
            return Err(std::io::ErrorKind::ConnectionAborted.into()); // closed by the other end; Ok(0) would mean "nothing yet"
        }
        let Some(t) = self.telnet.as_mut() else {
            buf[..n].copy_from_slice(&raw[..n]);
            return Ok(n);
        };
        let (mut text, mut replies) = (Vec::new(), Vec::new());
        t.feed(&raw[..n], &mut text, &mut replies);
        if !replies.is_empty() {
            self.reply.write_all(&replies)?;
        }
        if text.is_empty() {
            return Err(std::io::ErrorKind::TimedOut.into()); // only protocol bytes arrived
        }
        let k = text.len().min(buf.len());
        buf[..k].copy_from_slice(&text[..k]); // shortcut: a 4 KB read never grows past buf's 4 KB, so nothing is cut here
        Ok(k)
    }
}

struct Writer { sock: TcpStream, telnet: bool, naws: Arc<AtomicBool>, size: Arc<AtomicU32> }

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.telnet && buf.contains(&IAC) { // a literal 0xFF is doubled so it is not taken for a command
            let mut out = Vec::with_capacity(buf.len() + 4);
            for &b in buf { out.push(b); if b == IAC { out.push(IAC); } }
            self.sock.write_all(&out)?;
        } else {
            self.sock.write_all(buf)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { self.sock.flush() }
}

impl Console for Writer {
    fn set_break(&mut self, on: bool) -> Result<(), Err> {
        if !self.telnet { return Err("A break can only be sent on telnet or serial sessions.".into()); }
        if on { self.sock.write_all(&[IAC, BRK])?; } // telnet's own break; held and released are the same event, so send it once
        Ok(())
    }
    fn resize(&mut self, rows: u16, cols: u16) -> Result<(), Err> {
        self.size.store(pack(rows, cols), Ordering::SeqCst); // before naws is read: see Telnet::feed
        if self.telnet && self.naws.load(Ordering::SeqCst) { self.sock.write_all(&naws_report(rows, cols))?; }
        Ok(())
    }
}

/// Connect (blocking, so call it from a blocking task) and hand the socket to a session.
pub fn open(
    host: &str, port: u16, telnet: bool, term: &str, rows: u16, cols: u16,
    on_data: impl Fn(&[u8]) + Send + 'static, on_close: impl FnOnce() + Send + 'static,
) -> Result<Session, Err> {
    // every address the name has, in turn (a name with an IPv6 and an IPv4 address may answer on only one)
    let mut last = format!("Cannot find {host}.");
    let mut sock = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(s) => { sock = Some(s); break; }
            Err(e) => last = format!("Cannot connect to {host}:{port}: {e}."),
        }
    }
    let sock = sock.ok_or(last)?;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?; // lets the reader thread notice a closed tab
    sock.set_write_timeout(Some(Duration::from_secs(10)))?; // a device that stops reading must not hang typing (which holds a lock) or the reader's replies
    let (naws, size) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU32::new(pack(rows, cols))));
    let reader = Reader { sock: sock.try_clone()?, reply: sock.try_clone()?, telnet: telnet.then(|| Telnet::new(term, size.clone(), naws.clone())) };
    let probe = crate::netstat::Probe::owned(sock.try_clone()?, format!("{host}:{port}"));
    Ok(Session::from_console(reader, Box::new(Writer { sock, telnet, naws, size }), rows, cols, on_data, on_close)?.with_probe(probe))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(t: &mut Telnet, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut text, mut replies) = (vec![], vec![]);
        t.feed(input, &mut text, &mut replies);
        (text, replies)
    }

    #[test]
    fn options_are_answered_and_hidden_from_the_screen() {
        let mut t = Telnet::default();
        let (text, replies) = run(&mut t, &[IAC, WILL, OPT_ECHO, IAC, DO, 39, IAC, WILL, 31, b'h', b'i']);
        assert_eq!(text, b"hi");
        assert_eq!(replies, [IAC, DO, OPT_ECHO, IAC, WONT, 39, IAC, DONT, 31]);
    }

    #[test]
    fn a_command_cut_across_reads_still_works() {
        let mut t = Telnet::default();
        let mut all = (vec![], vec![]);
        for chunk in [&[b'a', IAC][..], &[WILL][..], &[OPT_SGA, b'b'][..]] {
            let (x, y) = run(&mut t, chunk);
            all.0.extend(x); all.1.extend(y);
        }
        assert_eq!((all.0, all.1), (b"ab".to_vec(), vec![IAC, DO, OPT_SGA]));
    }

    #[test]
    fn a_doubled_ff_is_one_byte_of_data_and_subnegotiations_are_skipped() {
        let mut t = Telnet::default();
        let (text, replies) = run(&mut t, &[b'x', IAC, IAC, IAC, SB, 24, 1, IAC, SE, b'y']);
        assert_eq!(text, [b'x', 255, b'y']);
        assert!(replies.is_empty());
    }

    #[test]
    fn window_size_and_terminal_type_are_offered_only_when_asked() {
        let naws = Arc::new(AtomicBool::new(false));
        let mut t = Telnet::new("vt100", Arc::new(AtomicU32::new(pack(255, 132))), naws.clone());
        let (_, r) = run(&mut t, &[IAC, DO, OPT_NAWS]);
        assert_eq!(r, [IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 132, 0, 255, 255, IAC, SE], "rows 255 are doubled");
        assert!(naws.load(Ordering::SeqCst));
        assert!(run(&mut t, &[IAC, DO, OPT_NAWS]).1.is_empty(), "asking twice is not answered twice");
        assert_eq!(run(&mut t, &[IAC, DO, OPT_TTYPE]).1, [IAC, WILL, OPT_TTYPE]);
        // the SEND request, cut in the middle
        assert!(run(&mut t, &[IAC, SB, OPT_TTYPE]).1.is_empty());
        let (_, r) = run(&mut t, &[1, IAC, SE, b'z']);
        assert_eq!(r, [&[IAC, SB, OPT_TTYPE, 0][..], b"vt100", &[IAC, SE]].concat());
        // a subnegotiation nobody asked about, and an overlong one, are swallowed
        let mut long = vec![IAC, SB, 99]; long.extend([7u8; 500]); long.extend([IAC, SE]);
        assert_eq!(run(&mut t, &long), (vec![], vec![]));
        // TTYPE SEND before the device asked for TTYPE is ignored
        assert!(run(&mut Telnet::default(), &[IAC, SB, OPT_TTYPE, 1, IAC, SE]).1.is_empty());
    }

    #[test]
    fn a_break_is_sent_once_for_hold_and_release() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut far, _) = l.accept().unwrap();
        let mut w = Writer { sock, telnet: true, naws: Default::default(), size: Default::default() };
        w.set_break(true).unwrap();
        w.set_break(false).unwrap();
        drop(w);
        let mut got = vec![];
        far.read_to_end(&mut got).unwrap();
        assert_eq!(got, [IAC, BRK]);
    }

    #[test]
    fn the_window_size_offered_is_the_size_after_a_resize() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (naws, size) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU32::new(pack(24, 80))));
        let mut w = Writer { sock, telnet: true, naws: naws.clone(), size: size.clone() };
        w.resize(50, 200).unwrap(); // before the device asks: nothing sent, but remembered
        let mut t = Telnet::new("", size, naws);
        assert_eq!(run(&mut t, &[IAC, DO, OPT_NAWS]).1, [&[IAC, WILL, OPT_NAWS][..], &naws_report(50, 200)].concat());
    }

    #[tokio::test]
    async fn a_name_is_tried_on_each_of_its_addresses() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); // IPv4 only, while localhost may list ::1 first
        let s = open("localhost", l.local_addr().unwrap().port(), false, "", 24, 80, |_| {}, || {});
        assert!(s.is_ok(), "{:?}", s.err().map(|e| e.to_string()));
    }

    #[test]
    fn answers_are_not_answered() {
        let mut t = Telnet::default();
        assert!(run(&mut t, &[IAC, WONT, 1, IAC, DONT, 3]).1.is_empty());
    }

    #[tokio::test]
    async fn a_telnet_session_runs_a_command_over_a_real_socket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(&[IAC, WILL, OPT_ECHO]).unwrap();
            c.write_all(b"router#").unwrap();
            let (mut buf, mut seen) = ([0u8; 64], vec![]);
            while !seen.contains(&b'\r') { // wait for the typed command's Enter
                let n = c.read(&mut buf).unwrap();
                if n == 0 { break; }
                seen.extend_from_slice(&buf[..n]);
            }
            c.write_all(b"\r\nFake IOS 1.0\r\nrouter#").unwrap();
            seen // the client's negotiation reply, then the command it typed
        });
        let s = open("127.0.0.1", port, true, "", 24, 80, |_| {}, || {}).unwrap();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        let out = s.run("show version", "", "", Duration::from_secs(5)).await.unwrap();
        assert!(out.contains("Fake IOS 1.0"), "{out}");
        let seen = server.join().unwrap();
        assert!(seen.starts_with(&[IAC, DO, OPT_ECHO]), "{seen:?}");
    }
}
