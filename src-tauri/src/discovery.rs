// Neighbor discovery: listens (passively, it sends nothing) for CDP and LLDP frames on one network adapter and reports the
// switch that sent them: its name, management IP, the port you are plugged into and its software version.
// Capture goes through libpcap (Npcap on Windows), loaded when the user starts listening, so the app builds and runs
// without it and says what to install if it is missing. CDP/LLDP are link-local multicast: only the directly connected
// switch is heard, and a switch sends them every 30 to 60 seconds, so the first answer can take about a minute.
use libloading::Library;
use regex::Regex;
use serde_json::{json, Value};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex};
use std::time::Instant;

const HELP: &str = "Packet capture is not available. Windows: install Npcap from https://npcap.com (the default options are fine). \
Linux: install libpcap (for example `sudo apt install libpcap0.8`) and start the app as root, or give it the right with \
`sudo setcap cap_net_raw,cap_net_admin=eip <program>`. macOS: libpcap is included; run the app as root or make /dev/bpf* readable.";
// CDP goes to this multicast address; LLDP uses its own ethertype
const FILTER: &str = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc";
const MAX_NEIGHBORS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Neighbor {
    pub protocol: &'static str,
    pub device: String,
    pub ip: String,
    pub port: String,
    pub version: String,      // the short form, "17.9.4"
    pub version_full: String, // what the switch sent
    pub platform: String,
    pub ttl: u16, // seconds the switch says its information stays valid
}

// ---- reading the frames (pure, so it is tested with hand-made frames)

// Anyone on the link can send a frame: control, bidi and zero-width characters become spaces, as for NetBox text
// (line breaks stay: the version text has several lines, and its first is the short version when there is no "Version x")
fn text(v: &[u8]) -> String {
    let s: String = String::from_utf8_lossy(v).chars().map(|c| if c != '\n' && crate::connlog::hidden(c) { ' ' } else { c }).collect();
    s.trim().to_string()
}
fn mac(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}
fn ip_of(v: &[u8]) -> Option<String> {
    match v.len() {
        4 => Some(std::net::Ipv4Addr::new(v[0], v[1], v[2], v[3]).to_string()),
        16 => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(v).ok()?).to_string()),
        _ => None,
    }
}

/// "Cisco IOS Software [...], Version 17.9.4, RELEASE SOFTWARE" -> "17.9.4"; anything else: its first line.
fn short_version(full: &str) -> String {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new(); // once, not per frame: frames can arrive in a flood
    match RE.get_or_init(|| Regex::new(r"(?i)version\s+([^\s,]+)").unwrap()).captures(full) {
        Some(c) => c[1].to_string(),
        None => full.lines().next().unwrap_or("").trim().chars().take(80).collect(),
    }
}

fn cdp_addresses(v: &[u8]) -> Option<String> {
    let count = u32::from_be_bytes(v.get(..4)?.try_into().ok()?);
    let (mut i, mut first_v6) = (4, None);
    for _ in 0..count {
        let (ptype, plen) = (*v.get(i)?, *v.get(i + 1)? as usize);
        let proto = v.get(i + 2..i + 2 + plen)?;
        let alen = u16::from_be_bytes(v.get(i + 2 + plen..i + 4 + plen)?.try_into().ok()?) as usize;
        let addr = v.get(i + 4 + plen..i + 4 + plen + alen)?;
        i += 4 + plen + alen;
        if ptype == 1 && proto == [0xCC] && alen == 4 {
            return ip_of(addr); // an IPv4 address is what is wanted
        }
        if ptype == 2 && alen == 16 && first_v6.is_none() {
            first_v6 = ip_of(addr);
        }
    }
    first_v6
}

fn cdp(p: &[u8]) -> Option<Neighbor> {
    let mut n = Neighbor { protocol: "CDP", ttl: *p.get(1)? as u16, ..Default::default() };
    let (mut i, mut mgmt, mut addr) = (4, String::new(), String::new());
    while i + 4 <= p.len() {
        let (t, l) = (u16::from_be_bytes([p[i], p[i + 1]]), u16::from_be_bytes([p[i + 2], p[i + 3]]) as usize);
        if l < 4 || i + l > p.len() {
            break;
        }
        let v = &p[i + 4..i + l];
        match t {
            1 => n.device = text(v),
            2 => addr = cdp_addresses(v).unwrap_or_default(),
            3 => n.port = text(v),
            5 => n.version_full = text(v),
            6 => n.platform = text(v),
            0x16 => mgmt = cdp_addresses(v).unwrap_or_default(), // the management address is better than the sending interface's
            _ => {}
        }
        i += l;
    }
    n.ip = if mgmt.is_empty() { addr } else { mgmt };
    n.version = short_version(&n.version_full);
    (!n.device.is_empty()).then_some(n)
}

/// A chassis or port ID: a subtype byte, then the value. A MAC is shown as one; an address as an address; the rest as text.
fn lldp_id(v: &[u8], port: bool) -> (String, bool) {
    let (sub, rest) = (*v.first().unwrap_or(&0), v.get(1..).unwrap_or(&[]));
    let is_mac = if port { sub == 3 } else { sub == 4 };
    let is_addr = if port { sub == 4 } else { sub == 5 };
    if is_mac {
        (mac(rest), true)
    } else if is_addr {
        (rest.get(1..).and_then(ip_of).unwrap_or_else(|| mac(rest)), false) // first byte is the address family
    } else {
        (text(rest), false)
    }
}

fn lldp(p: &[u8]) -> Option<Neighbor> {
    let mut n = Neighbor { protocol: "LLDP", ..Default::default() };
    let (mut i, mut chassis, mut name, mut port_id, mut port_is_mac, mut port_desc) = (0, String::new(), String::new(), String::new(), false, String::new());
    while i + 2 <= p.len() {
        let h = u16::from_be_bytes([p[i], p[i + 1]]);
        let (t, l) = (h >> 9, (h & 0x1ff) as usize);
        let v = p.get(i + 2..i + 2 + l)?;
        i += 2 + l;
        match t {
            0 => break,
            1 => chassis = lldp_id(v, false).0,
            2 => (port_id, port_is_mac) = lldp_id(v, true),
            3 => n.ttl = u16::from_be_bytes(v.get(..2)?.try_into().ok()?),
            4 => port_desc = text(v),
            5 => name = text(v),
            6 => n.version_full = text(v),
            8 if n.ip.is_empty() => {
                // address length (counts the subtype byte), address subtype (1 = IPv4, 2 = IPv6), the address
                let alen = *v.first()? as usize;
                if alen >= 2 && matches!(v.get(1), Some(1 | 2)) {
                    n.ip = v.get(2..1 + alen).and_then(ip_of).unwrap_or_default();
                }
            }
            _ => {}
        }
    }
    n.device = if name.is_empty() { chassis } else { name };
    n.port = if port_is_mac && !port_desc.is_empty() { port_desc } else { port_id };
    n.version = short_version(&n.version_full);
    (!n.device.is_empty()).then_some(n)
}

/// One captured Ethernet frame: a CDP or LLDP neighbor, or None.
pub fn parse(f: &[u8]) -> Option<Neighbor> {
    let (mut et, mut off) = ([*f.get(12)?, *f.get(13)?], 14);
    if et == [0x81, 0x00] { // a VLAN tag
        et = [*f.get(16)?, *f.get(17)?];
        off = 18;
    }
    if et == [0x88, 0xcc] {
        return lldp(f.get(off..)?);
    }
    // CDP: an 802.3 length, then LLC/SNAP (AA AA 03, Cisco's 00 00 0C, protocol 0x2000)
    if f.get(0..6)? == [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc] && f.get(off..off + 8)? == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00] {
        return cdp(f.get(off + 8..)?);
    }
    None
}

// ---- libpcap, loaded at run time

#[repr(C)]
struct PcapIf { next: *mut PcapIf, name: *mut c_char, description: *mut c_char, addresses: *mut PcapAddr, flags: u32 }
#[repr(C)]
struct PcapAddr { next: *mut PcapAddr, addr: *const u8, netmask: *const u8, broadaddr: *const u8, dstaddr: *const u8 }
#[repr(C)]
struct BpfProgram { len: u32, insns: *mut c_void }
#[cfg(windows)]
type Stamp = [i32; 2];
#[cfg(not(windows))]
type Stamp = [i64; 2];
#[repr(C)]
struct PktHdr { ts: Stamp, caplen: u32, len: u32 }

fn load() -> Result<Library, String> {
    #[cfg(windows)]
    {
        use libloading::os::windows::Library as Win;
        // Only Npcap's folder and System32, never the plain search order: that also looks in the current folder and on PATH,
        // where a planted wpcap.dll would run inside the app. 0x900 = the DLL's own folder (Npcap's Packet.dll) + System32.
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        if let Ok(l) = unsafe { Win::load_with_flags(format!(r"{sys}\System32\Npcap\wpcap.dll"), 0x900) } {
            return Ok(l.into());
        }
        // WinPcap, or Npcap installed in WinPcap-compatible mode
        unsafe { Win::load_with_flags("wpcap.dll", 0x800) }.map(Into::into).map_err(|_| HELP.to_string())
    }
    #[cfg(not(windows))]
    {
        // macOS: a full path, since a bare name is also looked for in the current folder
        let names: &[&str] = if cfg!(target_os = "macos") { &["/usr/lib/libpcap.A.dylib", "/usr/lib/libpcap.dylib"] } else { &["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"] };
        names.iter().find_map(|n| unsafe { Library::new(n) }.ok()).ok_or_else(|| HELP.to_string())
    }
}

type Handle = *mut c_void;
unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() { String::new() } else { CStr::from_ptr(p).to_string_lossy().into_owned() }
}
macro_rules! sym {
    ($lib:expr, $name:literal, $t:ty) => {
        *$lib.get::<$t>(concat!($name, "\0").as_bytes()).map_err(|e| format!("This libpcap is missing {}: {e}", $name))?
    };
}

/// The IPv4 addresses of an adapter, from its sockaddr list. The family is a u16 (Windows, Linux) or a byte after a length byte
/// (macOS), AF_INET is 2 on all of them, and the address sits 4 bytes in.
unsafe fn ipv4s(mut a: *mut PcapAddr) -> Vec<String> {
    let mut out = vec![];
    while !a.is_null() {
        let sa = (*a).addr;
        if !sa.is_null() {
            let family = if cfg!(target_os = "macos") { *sa.add(1) as u16 } else { u16::from_ne_bytes([*sa, *sa.add(1)]) };
            if family == 2 {
                out.push(std::net::Ipv4Addr::new(*sa.add(4), *sa.add(5), *sa.add(6), *sa.add(7)).to_string());
            }
        }
        a = (*a).next;
    }
    out
}

/// The adapters that can be listened on: (name to open it by, description to show, its IPv4 addresses).
pub fn interfaces() -> Result<Vec<(String, String, Vec<String>)>, String> {
    let lib = load()?;
    unsafe {
        let find = sym!(lib, "pcap_findalldevs", unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int);
        let free = sym!(lib, "pcap_freealldevs", unsafe extern "C" fn(*mut PcapIf));
        let (mut all, mut err) = (std::ptr::null_mut(), [0 as c_char; 256]);
        if find(&mut all, err.as_mut_ptr()) != 0 {
            return Err(cstr(err.as_ptr()));
        }
        let (mut out, mut p) = (vec![], all);
        while !p.is_null() {
            let d = &*p;
            let (name, desc) = (cstr(d.name), cstr(d.description));
            let skip = ["Loopback", "loopback"].iter().any(|s| name.contains(s) || desc.contains(s)) || ["lo", "any", "nflog", "nfqueue", "dbus-system", "dbus-session"].contains(&name.as_str()) || name.starts_with("usbmon");
            if !skip {
                out.push((name, desc, ipv4s(d.addresses)));
            }
            p = d.next;
        }
        free(all);
        Ok(out)
    }
}

struct Entry {
    n: Neighbor,
    seen: Instant,
}

#[derive(Default)]
pub struct Discovery {
    run: Mutex<Option<Run>>,
    found: Arc<Mutex<Vec<Entry>>>,
}
struct Run {
    iface: String,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    problem: Arc<Mutex<Option<String>>>,
}

impl Discovery {
    /// Starts listening on one adapter. Everything that can fail on the way (no libpcap, no right to capture) is reported now.
    pub fn start(&self, iface: &str) -> Result<(), String> {
        let mut run = self.run.lock().unwrap();
        if run.as_ref().is_some_and(|r| !r.done.load(Ordering::SeqCst)) {
            return Err("Already listening. Stop first to change the adapter.".into());
        }
        let lib = load()?;
        let name = CString::new(iface).map_err(|_| "bad adapter name")?;
        let filter = CString::new(FILTER).unwrap();
        let handle = unsafe {
            let open = sym!(lib, "pcap_open_live", unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Handle);
            let compile = sym!(lib, "pcap_compile", unsafe extern "C" fn(Handle, *mut BpfProgram, *const c_char, c_int, u32) -> c_int);
            let set = sym!(lib, "pcap_setfilter", unsafe extern "C" fn(Handle, *mut BpfProgram) -> c_int);
            let free = sym!(lib, "pcap_freecode", unsafe extern "C" fn(*mut BpfProgram));
            let close = sym!(lib, "pcap_close", unsafe extern "C" fn(Handle));
            let mut err = [0 as c_char; 256];
            // promiscuous: a multicast frame is delivered without it, but some drivers need it; 500 ms so the loop can notice a stop
            let h = open(name.as_ptr(), 65535, 1, 500, err.as_mut_ptr());
            if h.is_null() {
                return Err(format!("Could not listen on that adapter: {}", cstr(err.as_ptr())));
            }
            let mut prog = BpfProgram { len: 0, insns: std::ptr::null_mut() };
            if compile(h, &mut prog, filter.as_ptr(), 1, 0xffff_ffff) != 0 || set(h, &mut prog) != 0 {
                close(h);
                return Err("Could not set the capture filter.".into());
            }
            free(&mut prog);
            h as usize
        };
        self.found.lock().unwrap().clear();
        let (stop, done, problem) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(None)));
        let (s, d, p, found) = (stop.clone(), done.clone(), problem.clone(), self.found.clone());
        std::thread::spawn(move || {
            if let Err(e) = capture(&lib, handle as Handle, &s, &found) {
                *p.lock().unwrap() = Some(e);
            }
            d.store(true, Ordering::SeqCst);
        });
        *run = Some(Run { iface: iface.to_string(), stop, done, problem });
        Ok(())
    }

    pub fn stop(&self) {
        if let Some(r) = self.run.lock().unwrap().take() {
            r.stop.store(true, Ordering::SeqCst);
        }
    }

    pub fn status(&self) -> Value {
        let run = self.run.lock().unwrap();
        let (running, iface, problem) = match &*run {
            Some(r) => (!r.done.load(Ordering::SeqCst), r.iface.clone(), r.problem.lock().unwrap().clone()),
            None => (false, String::new(), None),
        };
        let mut found = self.found.lock().unwrap();
        found.retain(|e| e.seen.elapsed().as_secs() <= (e.n.ttl as u64).max(60)); // a switch that went away drops off after its own hold time
        let list: Vec<Value> = found.iter().map(|e| json!({
            "protocol": e.n.protocol, "device": e.n.device, "ip": e.n.ip, "port": e.n.port, "version": e.n.version,
            "versionFull": e.n.version_full, "platform": e.n.platform, "age": e.seen.elapsed().as_secs()})).collect();
        json!({"running": running, "iface": iface, "problem": problem, "neighbors": list})
    }
}

fn capture(lib: &Library, h: Handle, stop: &AtomicBool, found: &Mutex<Vec<Entry>>) -> Result<(), String> {
    unsafe {
        let next = sym!(lib, "pcap_next_ex", unsafe extern "C" fn(Handle, *mut *mut PktHdr, *mut *const u8) -> c_int);
        let close = sym!(lib, "pcap_close", unsafe extern "C" fn(Handle));
        let geterr = sym!(lib, "pcap_geterr", unsafe extern "C" fn(Handle) -> *const c_char);
        let mut result = Ok(());
        while !stop.load(Ordering::SeqCst) {
            let (mut hdr, mut data): (*mut PktHdr, *const u8) = (std::ptr::null_mut(), std::ptr::null());
            match next(h, &mut hdr, &mut data) {
                1 => {
                    if let Some(n) = parse(std::slice::from_raw_parts(data, (*hdr).caplen as usize)) {
                        let mut f = found.lock().unwrap();
                        if stop.load(Ordering::SeqCst) {
                            break; // stopped while this frame was read: a new run may already have cleared the list for another adapter
                        }
                        let entry = Entry { n, seen: Instant::now() };
                        match f.iter().position(|e| (e.n.protocol, &e.n.device, &e.n.port) == (entry.n.protocol, &entry.n.device, &entry.n.port)) {
                            Some(i) => f[i] = entry,
                            None if f.len() < MAX_NEIGHBORS => f.push(entry),
                            // forged frames with ever new names must not grow the list without end; the one heard longest ago
                            // makes room, so a real switch is back at its next announcement even after a burst of forged ones
                            None => if let Some(old) = f.iter_mut().min_by_key(|e| e.seen) { *old = entry },
                        }
                    }
                }
                0 => {} // timed out: look at the stop flag again
                _ => { result = Err(format!("Listening stopped: {}", cstr(geterr(h)))); break; }
            }
        }
        close(h);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(t: u16, v: &[u8]) -> Vec<u8> {
        [&t.to_be_bytes()[..], &((v.len() + 4) as u16).to_be_bytes(), v].concat()
    }
    fn cdp_frame() -> Vec<u8> {
        let ip = |a: [u8; 4]| [&1u32.to_be_bytes()[..], &[1, 1, 0xCC], &4u16.to_be_bytes(), &a].concat();
        let body = [vec![2, 180, 0, 0], tlv(1, b"sw-core-1.example"), tlv(2, &ip([10, 0, 0, 5])), tlv(0x16, &ip([10, 1, 1, 1])), tlv(3, b"GigabitEthernet1/0/24"),
            tlv(5, b"Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4, RELEASE SOFTWARE (fc5)\nTechnical Support"), tlv(6, b"cisco C9300-24P")].concat();
        let mut f = vec![0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, 1, 2, 3, 4, 5, 6];
        f.extend(((body.len() + 8) as u16).to_be_bytes());
        f.extend([0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00]);
        f.extend(body);
        f
    }
    fn lldp_frame(tag: bool) -> Vec<u8> {
        let t = |ty: u16, v: &[u8]| [&((ty << 9) | v.len() as u16).to_be_bytes()[..], v].concat();
        let mut f = vec![0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e, 1, 2, 3, 4, 5, 6];
        if tag { f.extend([0x81, 0x00, 0x00, 0x0a]); }
        f.extend([0x88, 0xcc]);
        f.extend(t(1, &[4, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        f.extend(t(2, &[7, b'G', b'i', b'1', b'/', b'0', b'/', b'7']));
        f.extend(t(3, &[0, 120]));
        f.extend(t(5, b"edge-sw-2"));
        f.extend(t(6, b"Cisco IOS Software, Version 15.2(7)E4, RELEASE SOFTWARE"));
        f.extend(t(8, &[5, 1, 10, 9, 9, 9, 2, 0, 0, 0, 1, 0]));
        f.extend(t(0, &[]));
        f
    }

    /// Needs Npcap or libpcap: `cargo test --bin smart-ssh-console discovery -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn the_real_library_lists_adapters_and_listens_for_a_moment() {
        let list = interfaces().unwrap();
        for (n, d, ips) in &list { println!("{n}  {d}  {ips:?}"); }
        assert!(!list.is_empty());
        let d = Discovery::default();
        d.start(&list[0].0).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1200));
        println!("{}", d.status());
        d.stop();
    }

    #[test]
    fn cdp_gives_name_management_ip_port_and_version() {
        let n = parse(&cdp_frame()).unwrap();
        assert_eq!((n.protocol, n.device.as_str(), n.ip.as_str(), n.port.as_str(), n.version.as_str(), n.platform.as_str(), n.ttl),
                   ("CDP", "sw-core-1.example", "10.1.1.1", "GigabitEthernet1/0/24", "17.9.4", "cisco C9300-24P", 180));
        assert!(n.version_full.starts_with("Cisco IOS Software"));
    }

    #[test]
    fn lldp_gives_name_management_ip_port_and_version_with_or_without_a_vlan_tag() {
        for tag in [false, true] {
            let n = parse(&lldp_frame(tag)).unwrap();
            assert_eq!((n.protocol, n.device.as_str(), n.ip.as_str(), n.port.as_str(), n.version.as_str(), n.ttl), ("LLDP", "edge-sw-2", "10.9.9.9", "Gi1/0/7", "15.2(7)E4", 120), "tag={tag}");
        }
    }

    #[test]
    fn lldp_without_a_system_name_uses_the_chassis_mac_and_a_mac_port_uses_its_description() {
        let t = |ty: u16, v: &[u8]| [&((ty << 9) | v.len() as u16).to_be_bytes()[..], v].concat();
        let mut f = vec![0x01, 0x80, 0xc2, 0, 0, 0x0e, 1, 2, 3, 4, 5, 6, 0x88, 0xcc];
        f.extend(t(1, &[4, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        f.extend(t(2, &[3, 1, 2, 3, 4, 5, 6]));
        f.extend(t(4, b"uplink-1"));
        let n = parse(&f).unwrap();
        assert_eq!((n.device.as_str(), n.port.as_str()), ("aa:bb:cc:dd:ee:ff", "uplink-1"));
    }

    #[test]
    fn other_frames_and_damaged_ones_are_ignored_not_trusted() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[0u8; 14]), None);
        let mut f = cdp_frame();
        f.truncate(40);
        assert_eq!(parse(&f), None, "a cut-off CDP frame");
        let mut g = lldp_frame(false);
        g.truncate(20);
        assert_eq!(parse(&g), None, "a cut-off LLDP frame");
        let mut h = lldp_frame(false);
        h[14] = 0xff; // a TLV length running past the end
        let _ = parse(&h); // must not panic
        assert_eq!(short_version("NX-OS 9.3(8)\nmore"), "NX-OS 9.3(8)");
    }

    #[test]
    fn any_cut_or_changed_byte_of_a_frame_does_not_panic() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for f in [cdp_frame(), lldp_frame(false), lldp_frame(true)] {
            for cut in 0..=f.len() {
                let _ = parse(&f[..cut]);
            }
            for i in 12..f.len() {
                for b in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                    let mut g = f.clone();
                    g[i] = b;
                    let _ = parse(&g);
                }
            }
            for _ in 0..20_000 {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                let mut g = f.clone();
                g[12 + (seed as usize) % (f.len() - 12)] = (seed >> 32) as u8;
                g.truncate(12 + (seed >> 40) as usize % (f.len() - 11));
                let _ = parse(&g);
            }
        }
    }

    #[test]
    fn hidden_characters_from_a_frame_become_spaces() {
        let t = |ty: u16, v: &[u8]| [&((ty << 9) | v.len() as u16).to_be_bytes()[..], v].concat();
        let mut f = vec![0x01, 0x80, 0xc2, 0, 0, 0x0e, 1, 2, 3, 4, 5, 6, 0x88, 0xcc];
        f.extend(t(5, "core\u{202e}1-ws\x1b[2J".as_bytes()));
        assert_eq!(parse(&f).unwrap().device, "core 1-ws [2J");
    }
}
