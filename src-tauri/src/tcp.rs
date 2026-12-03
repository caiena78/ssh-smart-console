// Telnet and raw TCP consoles (terminal servers, old switches). Like serial, the socket is handed to `ssh::Session::from_console`, which does
// the screen, command capture and pager handling. Telnet adds the protocol bytes on top: we answer option requests and hide them from the screen.
use crate::ssh::{Console, Err, Session};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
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

/// Splits what the far end sent into screen text and the replies we owe it. Keeps its place between reads, since a command can be cut in two.
#[derive(Default)]
struct Telnet {
    state: St,
    verb: u8,
}
#[derive(Default, Clone, Copy, PartialEq)]
enum St { #[default] Data, Iac, Opt, Sub, SubIac }

impl Telnet {
    /// shortcut: we accept only ECHO and suppress-go-ahead (what a line-mode console needs) and refuse every other option; no window size (NAWS)
    /// or terminal type is offered, so a device that insists on them shows a 80x24 dumb terminal. Add them if a device needs it.
    fn feed(&mut self, input: &[u8], text: &mut Vec<u8>, replies: &mut Vec<u8>) {
        for &b in input {
            match self.state {
                St::Data if b == IAC => self.state = St::Iac,
                St::Data => text.push(b),
                St::Iac => match b {
                    IAC => { text.push(IAC); self.state = St::Data } // an escaped 0xFF in the data
                    WILL | WONT | DO | DONT => { self.verb = b; self.state = St::Opt }
                    SB => self.state = St::Sub,
                    _ => self.state = St::Data, // NOP, go-ahead and the like
                },
                St::Opt => {
                    match (self.verb, b) { // answer requests only, never answers, or two clients would loop forever
                        (WILL, OPT_ECHO | OPT_SGA) => replies.extend([IAC, DO, b]),
                        (WILL, _) => replies.extend([IAC, DONT, b]),
                        (DO, _) => replies.extend([IAC, WONT, b]),
                        _ => {}
                    }
                    self.state = St::Data;
                }
                St::Sub if b == IAC => self.state = St::SubIac,
                St::Sub => {}
                St::SubIac => self.state = if b == SE { St::Data } else { St::Sub },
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

struct Writer { sock: TcpStream, telnet: bool }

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
    fn set_break(&mut self, _on: bool) -> Result<(), Err> {
        if !self.telnet { return Err("A break can only be sent on telnet or serial sessions.".into()); }
        self.sock.write_all(&[IAC, BRK])?; // telnet's own break; held and released are the same event, so send it once
        Ok(())
    }
}

/// Connect (blocking, so call it from a blocking task) and hand the socket to a session.
pub fn open(
    host: &str, port: u16, telnet: bool, rows: u16, cols: u16,
    on_data: impl Fn(&[u8]) + Send + 'static, on_close: impl FnOnce() + Send + 'static,
) -> Result<Session, Err> {
    let addr = (host, port).to_socket_addrs()?.next().ok_or_else(|| format!("Cannot find {host}."))?;
    let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| format!("Cannot connect to {host}:{port}: {e}."))?;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?; // lets the reader thread notice a closed tab
    let reader = Reader { sock: sock.try_clone()?, reply: sock.try_clone()?, telnet: telnet.then(Telnet::default) };
    Session::from_console(reader, Box::new(Writer { sock, telnet }), rows, cols, on_data, on_close)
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
        let (text, replies) = run(&mut t, &[IAC, WILL, OPT_ECHO, IAC, DO, 24, IAC, WILL, 31, b'h', b'i']);
        assert_eq!(text, b"hi");
        assert_eq!(replies, [IAC, DO, OPT_ECHO, IAC, WONT, 24, IAC, DONT, 31]);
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
        let s = open("127.0.0.1", port, true, 24, 80, |_| {}, || {}).unwrap();
        assert!(s.wait_for("router#", Duration::from_secs(3)).await);
        let out = s.run("show version", "", "", Duration::from_secs(5)).await.unwrap();
        assert!(out.contains("Fake IOS 1.0"), "{out}");
        let seen = server.join().unwrap();
        assert!(seen.starts_with(&[IAC, DO, OPT_ECHO]), "{seen:?}");
    }
}
