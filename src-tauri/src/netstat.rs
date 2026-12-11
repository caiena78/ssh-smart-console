// How healthy a session's network connection is: the operating system's own TCP counters for the socket (round trip, data sent again,
// timeouts), read every few seconds and judged over the last minute. It turns a tab's link light yellow; hovering the light shows the numbers.
//
// Only this computer's socket can be measured. Through a jump host or a proxy that socket goes to the jump host or the proxy, so a bad link
// beyond it does not show; the text says what was measured. A serial console has no socket and no reading.
//
// What each system counts (no admin rights needed on any of them, the socket is our own):
//   Windows 10 1703+  SIO_TCP_INFO          round trip, lowest round trip, bytes sent / sent again, timeouts, duplicate ACKs from the device
//   Linux             TCP_INFO              round trip, lowest round trip, bytes (or segments) sent / sent again, timeouts (6.7+),
//                                           packets that arrived out of order (5.4+); older kernels fill in fewer fields
//   macOS             TCP_CONNECTION_INFO   round trip, bytes sent / sent again, bytes that arrived out of order; no timeout count
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a session's counters are read.
pub const TICK: Duration = Duration::from_millis(2500);
/// The span the warnings are judged over, and how long a clean connection must stay clean before the light is green again.
const WINDOW: Duration = Duration::from_secs(60);
/// More than this share of the data sent in the window had to be sent again.
const RESENT_PCT: f64 = 2.0;
/// The round trip is this many times its normal level ...
const RTT_FACTOR: u64 = 3;
/// ... and at least this much above it (microseconds), so a LAN at 0.3 ms does not go yellow at 1 ms.
const RTT_FLOOR_US: u64 = 20_000;

/// One reading of a socket's counters. Counts only ever grow; `None` = this system does not report it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counters {
    pub rtt_us: Option<u64>,
    pub min_rtt_us: Option<u64>,
    pub sent: u64,   // data sent, in `unit`s
    pub resent: u64, // of that, sent again, in `unit`s
    pub packets: bool, // the unit is segments, not bytes (Linux before 4.19)
    pub timeouts: Option<u64>,
    pub dup_acks: Option<u64>,     // the device said a piece of what we sent is missing
    pub out_of_order: Option<u64>, // what the device sent arrived out of order (something before it was lost)
    pub out_of_order_packets: bool,
}

#[cfg(windows)]
type Raw = std::os::windows::io::RawSocket;
#[cfg(unix)]
type Raw = std::os::fd::RawFd;

#[cfg(windows)]
fn raw<S: std::os::windows::io::AsRawSocket>(s: &S) -> Raw {
    s.as_raw_socket()
}
#[cfg(unix)]
fn raw<S: std::os::fd::AsRawFd>(s: &S) -> Raw {
    s.as_raw_fd()
}

/// A value the system reports as unknown (no sample yet) is 0 or all ones.
fn known(v: u32) -> Option<u64> {
    (v != 0 && v != u32::MAX).then_some(v as u64)
}

#[cfg(windows)]
fn read_raw(s: Raw) -> Option<Counters> {
    use windows::Win32::Networking::WinSock::{WSAIoctl, SIO_TCP_INFO, SOCKET, TCP_INFO_v0};
    let version: u32 = 0;
    let mut i = TCP_INFO_v0::default();
    let mut got = 0u32;
    // SAFETY: both buffers are live locals of the sizes given; the socket is open (the Probe's lock keeps it so).
    let r = unsafe {
        WSAIoctl(SOCKET(s as usize), SIO_TCP_INFO, Some(&version as *const u32 as *const _), 4, Some(&mut i as *mut TCP_INFO_v0 as *mut _),
            std::mem::size_of::<TCP_INFO_v0>() as u32, &mut got, None, None)
    };
    (r == 0).then(|| Counters {
        rtt_us: known(i.RttUs), min_rtt_us: known(i.MinRttUs), sent: i.BytesOut, resent: i.BytesRetrans as u64, packets: false,
        timeouts: Some(i.TimeoutEpisodes as u64), dup_acks: Some(i.DupAcksIn as u64), out_of_order: None, out_of_order_packets: false,
    })
}

#[cfg(target_os = "linux")]
fn read_raw(fd: Raw) -> Option<Counters> {
    use std::mem::offset_of;
    // SAFETY: tcp_info is plain integers, so all zeros is a valid value.
    let mut i: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: the buffer and its length match; the kernel writes at most `len` bytes and says how many.
    let r = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut i as *mut _ as *mut libc::c_void, &mut len) };
    if r != 0 {
        return None;
    }
    // A field is real only if this kernel's struct reaches past it; the rest stay zero.
    let has = |end: usize| len as usize >= end;
    macro_rules! end { ($f:ident) => { offset_of!(libc::tcp_info, $f) + std::mem::size_of_val(&i.$f) } }
    let (sent, resent, packets) = if has(end!(tcpi_bytes_retrans)) {
        (i.tcpi_bytes_sent, i.tcpi_bytes_retrans, false)
    } else if has(end!(tcpi_data_segs_out)) {
        (i.tcpi_data_segs_out as u64, i.tcpi_total_retrans as u64, true)
    } else {
        (i.tcpi_segs_out as u64, i.tcpi_total_retrans as u64, true)
    };
    Some(Counters {
        rtt_us: known(i.tcpi_rtt),
        min_rtt_us: if has(end!(tcpi_min_rtt)) { known(i.tcpi_min_rtt) } else { None },
        sent, resent, packets,
        timeouts: has(end!(tcpi_total_rto)).then_some(i.tcpi_total_rto as u64),
        dup_acks: None,
        out_of_order: has(end!(tcpi_rcv_ooopack)).then_some(i.tcpi_rcv_ooopack as u64),
        out_of_order_packets: true,
    })
}

#[cfg(target_os = "macos")]
fn read_raw(fd: Raw) -> Option<Counters> {
    // SAFETY: tcp_connection_info is plain integers, so all zeros is a valid value.
    let mut i: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    // SAFETY: the buffer and its length match.
    let r = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONNECTION_INFO, &mut i as *mut _ as *mut libc::c_void, &mut len) };
    (r == 0).then(|| Counters {
        rtt_us: known(i.tcpi_srtt).map(|ms| ms * 1000), // macOS reports milliseconds
        min_rtt_us: None, sent: i.tcpi_txbytes, resent: i.tcpi_txretransmitbytes, packets: false,
        timeouts: None, dup_acks: None, out_of_order: Some(i.tcpi_rxoutoforderbytes), out_of_order_packets: false,
    })
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn read_raw(_: Raw) -> Option<Counters> {
    None
}

/// A way to read one socket's counters while the socket is open. The socket itself belongs to whoever reads and writes it (russh, or the
/// telnet threads); when that owner drops it, the probe is told first, under its lock, so a reading can never land on a closed socket or
/// on another socket that happens to get the same number.
pub struct Probe {
    sock: Mutex<Option<Raw>>,
    /// What was measured, for the hover text: "10.1.1.1:22", or the jump host or proxy the socket really goes to.
    pub what: String,
    _own: Option<std::net::TcpStream>, // telnet: a copy of the socket kept just for reading
}

impl Probe {
    /// For a socket whose other copies are owned elsewhere (telnet / raw TCP): the probe keeps a copy of its own.
    pub fn owned(sock: std::net::TcpStream, what: String) -> Arc<Probe> {
        Arc::new(Probe { sock: Mutex::new(Some(raw(&sock))), what, _own: Some(sock) })
    }

    pub fn read(&self) -> Option<Counters> {
        let g = self.sock.lock().unwrap();
        g.and_then(read_raw)
    }
}

/// An SSH connection's socket, handed to russh. It tells its probe when russh drops it.
pub struct Tracked {
    stream: tokio::net::TcpStream,
    probe: Arc<Probe>,
}

impl Tracked {
    pub fn new(stream: tokio::net::TcpStream, what: String) -> (Tracked, Arc<Probe>) {
        let probe = Arc::new(Probe { sock: Mutex::new(Some(raw(&stream))), what, _own: None });
        (Tracked { stream, probe: probe.clone() }, probe)
    }
}

impl Drop for Tracked {
    // Runs before `stream` is dropped (fields drop after this), and waits for any reading in progress.
    fn drop(&mut self) {
        *self.probe.sock.lock().unwrap() = None;
    }
}

impl tokio::io::AsyncRead for Tracked {
    fn poll_read(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Tracked {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
    fn poll_write_vectored(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// What the light shows: yellow or not, and the hover text.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub warn: bool,
    pub text: String,
}

/// The judgement for one session: readings over the last minute, and since the session was connected.
pub struct Health {
    what: String,
    started: Instant,
    first: Option<Counters>,
    hist: VecDeque<(Instant, Counters)>,
    lowest_rtt: Option<u64>,
    rtt_bad_at: Option<Instant>,
}

fn pct(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| part as f64 * 100.0 / whole as f64)
}

fn ms(us: u64) -> String {
    if us < 10_000 { format!("{:.1} ms", us as f64 / 1000.0) } else { format!("{} ms", (us + 500) / 1000) }
}

fn age(d: Duration) -> String {
    let m = d.as_secs() / 60;
    match m {
        0 => "under a minute".into(),
        1..=59 => format!("{m}m"),
        _ => format!("{}h {}m", m / 60, m % 60),
    }
}

fn opt_sub(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    Some(a?.saturating_sub(b.unwrap_or(0)))
}

impl Health {
    pub fn new(what: String, started: Instant) -> Self {
        Health { what, started, first: None, hist: VecDeque::new(), lowest_rtt: None, rtt_bad_at: None }
    }

    pub fn update(&mut self, now: Instant, c: Counters) -> Report {
        let first = *self.first.get_or_insert(c);
        self.hist.push_back((now, c));
        // keep the newest reading at or before the window's start as the base, and everything after it
        while self.hist.len() > 1 && now.duration_since(self.hist[1].0) >= WINDOW {
            self.hist.pop_front();
        }
        let base = self.hist[0].1;

        // the normal round trip: the system's own lowest if it keeps one, else the lowest seen here
        if let Some(r) = c.rtt_us {
            self.lowest_rtt = Some(self.lowest_rtt.map_or(r, |l| l.min(r)));
        }
        let normal = c.min_rtt_us.or(self.lowest_rtt);
        if let (Some(r), Some(n)) = (c.rtt_us, normal) {
            if r > n * RTT_FACTOR && r >= n + RTT_FLOOR_US {
                self.rtt_bad_at = Some(now);
            }
        }
        let rtt_bad = self.rtt_bad_at.is_some_and(|t| now.duration_since(t) < WINDOW);

        let (sent, resent) = (c.sent.saturating_sub(base.sent), c.resent.saturating_sub(base.resent));
        let resent_pct = pct(resent, sent);
        let timeouts = opt_sub(c.timeouts, base.timeouts);
        let mut why = vec![];
        if let Some(p) = resent_pct.filter(|&p| p > RESENT_PCT) {
            why.push(format!("{p:.1}% of the data sent had to be sent again (more than {RESENT_PCT}%)"));
        }
        if let Some(t) = timeouts.filter(|&t| t > 0) {
            why.push(format!("{t} timeout{} waiting for the other end", if t == 1 { "" } else { "s" }));
        }
        if rtt_bad {
            why.push(format!("the round trip went above {RTT_FACTOR} times its normal level"));
        }

        let mut t = vec![];
        if why.is_empty() {
            t.push("Connection healthy".to_string());
        } else {
            t.push("Connection problems in the last minute:".to_string());
            t.extend(why.iter().map(|w| format!("  • {w}")));
        }
        t.push(match (c.rtt_us, normal) {
            (Some(r), Some(n)) => format!("Round trip: {} (normal {})", ms(r), ms(n)),
            (Some(r), None) => format!("Round trip: {}", ms(r)),
            _ => "Round trip: not measured yet".into(),
        });
        let share = |p: Option<f64>| p.map_or("nothing sent".into(), |p| format!("{p:.1}%"));
        t.push(format!("Sent again: {} in the last minute, {} since connecting",
            share(resent_pct), share(pct(c.resent.saturating_sub(first.resent), c.sent.saturating_sub(first.sent)))));
        t.push(match (timeouts, opt_sub(c.timeouts, first.timeouts)) {
            (Some(w), Some(a)) => format!("Timeouts: {w} in the last minute, {a} since connecting"),
            _ => "Timeouts: not reported by this system".into(),
        });
        if let (Some(w), Some(a)) = (opt_sub(c.dup_acks, base.dup_acks), opt_sub(c.dup_acks, first.dup_acks)) {
            t.push(format!("Device reported missing data: {w} times in the last minute, {a} since connecting"));
        }
        if let Some(w) = opt_sub(c.out_of_order, base.out_of_order) {
            t.push(format!("Arrived out of order: {w} {} in the last minute", if c.out_of_order_packets { "packets" } else { "bytes" }));
        }
        t.push(format!("Measured on the connection to {}", self.what));
        t.push(format!("Connected for {}", age(now.duration_since(self.started))));
        Report { warn: !why.is_empty(), text: t.join("\n") }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(sent: u64, resent: u64, timeouts: u64, rtt_ms: u64) -> Counters {
        Counters { rtt_us: Some(rtt_ms * 1000), sent, resent, timeouts: Some(timeouts), dup_acks: Some(0), ..Default::default() }
    }

    /// Feed one reading per tick from `start`; returns the report for the last.
    fn run(h: &mut Health, start: Instant, readings: &[Counters]) -> Report {
        let mut r = None;
        for (i, x) in readings.iter().enumerate() {
            r = Some(h.update(start + TICK * i as u32, *x));
        }
        r.unwrap()
    }

    #[test]
    fn a_clean_connection_is_green() {
        let t0 = Instant::now();
        let mut h = Health::new("10.1.1.1:22".into(), t0);
        let r = run(&mut h, t0, &[c(0, 0, 0, 10), c(10_000, 0, 0, 11), c(20_000, 100, 0, 12)]);
        assert!(!r.warn, "{}", r.text);
        assert!(r.text.starts_with("Connection healthy") && r.text.contains("10.1.1.1:22") && r.text.contains("0.5%"), "{}", r.text);
    }

    #[test]
    fn more_than_two_percent_sent_again_is_yellow_and_clears_after_a_clean_minute() {
        let t0 = Instant::now();
        let mut h = Health::new("x".into(), t0);
        let mut v = vec![c(0, 0, 0, 10), c(10_000, 300, 0, 10)]; // 3%
        let r = run(&mut h, t0, &v);
        assert!(r.warn && r.text.contains("3.0% of the data"), "{}", r.text);
        // nothing more sent: the bad reading stays the window's base until a minute has passed after it (reading 1, at 2.5 s)
        for _ in 2..25 { v.push(c(10_000, 300, 0, 10)); } // the last is at 60 s
        assert!(run(&mut Health::new("x".into(), t0), t0, &v).warn);
        v.push(c(10_000, 300, 0, 10)); // 62.5 s: a clean minute since
        assert!(!run(&mut Health::new("x".into(), t0), t0, &v).warn);
    }

    #[test]
    fn two_percent_exactly_is_not_yellow() {
        let t0 = Instant::now();
        let r = run(&mut Health::new("x".into(), t0), t0, &[c(0, 0, 0, 10), c(10_000, 200, 0, 10)]);
        assert!(!r.warn, "{}", r.text);
    }

    #[test]
    fn any_timeout_is_yellow() {
        let t0 = Instant::now();
        let r = run(&mut Health::new("x".into(), t0), t0, &[c(0, 0, 0, 10), c(10_000, 0, 1, 10)]);
        assert!(r.warn && r.text.contains("1 timeout waiting"), "{}", r.text);
    }

    #[test]
    fn a_slow_round_trip_is_yellow_only_when_it_is_also_well_above_normal() {
        let t0 = Instant::now();
        let r = run(&mut Health::new("x".into(), t0), t0, &[c(0, 0, 0, 10), c(0, 0, 0, 40)]);
        assert!(r.warn && r.text.contains("Round trip: 40 ms (normal 10 ms)"), "{}", r.text);
        // 0.3 ms -> 1.5 ms is five times normal but a LAN wobble, under the 20 ms floor
        let lan = |us| Counters { rtt_us: Some(us), ..Default::default() };
        let r = run(&mut Health::new("x".into(), t0), t0, &[lan(300), lan(1_500)]);
        assert!(!r.warn, "{}", r.text);
    }

    #[test]
    fn the_systems_own_lowest_round_trip_is_the_normal_level() {
        let t0 = Instant::now();
        let x = Counters { rtt_us: Some(35_000), min_rtt_us: Some(10_000), ..Default::default() };
        let r = run(&mut Health::new("x".into(), t0), t0, &[x]);
        assert!(r.warn && r.text.contains("normal 10 ms"), "{}", r.text);
    }

    #[test]
    fn what_a_system_does_not_report_is_said_so() {
        let t0 = Instant::now();
        let mac = Counters { rtt_us: Some(5_000), sent: 100, out_of_order: Some(0), ..Default::default() };
        let r = run(&mut Health::new("x".into(), t0), t0, &[mac]);
        assert!(r.text.contains("Timeouts: not reported") && r.text.contains("Arrived out of order: 0 bytes") && !r.text.contains("Device reported"), "{}", r.text);
    }

    #[test]
    fn connected_time_reads_naturally() {
        assert_eq!(age(Duration::from_secs(30)), "under a minute");
        assert_eq!(age(Duration::from_secs(14 * 60)), "14m");
        assert_eq!(age(Duration::from_secs(2 * 3600 + 14 * 60 + 5)), "2h 14m");
    }

    #[tokio::test]
    async fn a_real_socket_can_be_read_and_the_probe_stops_when_it_closes() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (client, server) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        let (_server, _) = server.unwrap();
        let (mut t, probe) = Tracked::new(client.unwrap(), "here".into());
        use tokio::io::AsyncWriteExt;
        t.write_all(b"hello").await.unwrap();
        let got = probe.read();
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        assert!(got.is_some_and(|c| c.sent >= 5), "{got:?}");
        drop(t);
        assert!(probe.read().is_none(), "a closed socket must not be read");
    }
}
