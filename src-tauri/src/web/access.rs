// Which client addresses may connect (a list of addresses and ranges, or everyone).
use super::*;

// ---------- which clients may connect ----------

pub(crate) fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (ip, len) = match s.split_once('/') {
        Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l.parse::<u8>().ok()?)),
        None => (s.parse::<IpAddr>().ok()?, None),
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    if len > max {
        return None;
    }
    // ::ffff:10.0.0.0/104 is 10.0.0.0/8: the length counts the 96 bits of the prefix, which canonicalising drops (a range wider than
    // the mapped block is refused). Kept as /104, the IPv4 check below would subtract past zero and match every address.
    match (ip, ip.to_canonical()) {
        (IpAddr::V6(_), v4 @ IpAddr::V4(_)) => Some((v4, len.checked_sub(96)?)),
        (_, c) => Some((c, len)),
    }
}

pub(crate) fn cidr_contains(net: (IpAddr, u8), ip: IpAddr) -> bool {
    let bits = |ip: IpAddr| -> Option<u128> {
        match ip { IpAddr::V4(v) => Some(u32::from(v) as u128), IpAddr::V6(v) => Some(u128::from(v)) }
    };
    let (n, ip) = (net.0.to_canonical(), ip.to_canonical());
    if n.is_ipv4() != ip.is_ipv4() {
        return false;
    }
    let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
    let Some(shift) = width.checked_sub(net.1 as u32) else { return false }; // a length longer than the address matches nothing
    match (bits(n), bits(ip)) {
        (Some(a), Some(b)) => shift >= 128 || (a >> shift) == (b >> shift),
        _ => false,
    }
}

pub fn permits(cfg: &Config, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    cfg.open || ip.is_loopback() || cfg.allow.iter().filter_map(|a| parse_cidr(a)).any(|n| cidr_contains(n, ip))
}
