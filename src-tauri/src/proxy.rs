//! Reaching a device through a SOCKS5 or HTTP CONNECT proxy (what `ProxyCommand` / SecureCRT's firewall setting do).
//! shortcut: no proxy login (SOCKS5 "no authentication" and plain CONNECT only); add username/password when a proxy needs it.
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Debug, PartialEq)]
pub struct Proxy { pub socks: bool, pub host: String, pub port: u16 }

/// `socks5://host:port` or `http://host:port`; empty means no proxy.
pub fn parse(text: &str) -> Result<Option<Proxy>, String> {
    let t = text.trim();
    if t.is_empty() { return Ok(None); }
    let bad = || format!("The proxy \"{t}\" must look like socks5://host:port or http://host:port.");
    let (socks, rest) = if let Some(r) = t.strip_prefix("socks5://") { (true, r) } else if let Some(r) = t.strip_prefix("http://") { (false, r) } else { return Err(bad()) };
    let (host, port) = rest.trim_end_matches('/').rsplit_once(':').ok_or_else(bad)?;
    let port: u16 = port.parse().map_err(|_| bad())?;
    if host.is_empty() || port == 0 { return Err(bad()); }
    Ok(Some(Proxy { socks, host: host.trim_matches(|c| c == '[' || c == ']').to_string(), port }))
}

/// Open a connection to the proxy and ask it to connect on to `host:port`. Only the proxy's own reply is read, byte for byte, so nothing the
/// device sends first (the SSH banner) is swallowed.
pub async fn connect(p: &Proxy, host: &str, port: u16) -> Result<TcpStream, String> {
    let what = |e: &dyn std::fmt::Display| format!("the proxy {}:{}: {e}", p.host, p.port);
    let mut s = TcpStream::connect((p.host.as_str(), p.port)).await.map_err(|e| what(&e))?;
    s.set_nodelay(true).ok();
    let r = if p.socks { socks5(&mut s, host, port).await } else { http_connect(&mut s, host, port).await };
    r.map_err(|e| what(&e))?;
    Ok(s)
}

async fn socks5<S: AsyncReadExt + AsyncWriteExt + Unpin>(s: &mut S, host: &str, port: u16) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    if host.len() > 255 { return Err("the host name is too long".into()); }
    s.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    if r != [5, 0] { return Err("it does not accept SOCKS5 without a login".into()); }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes()); // the proxy resolves the name, so a private name works
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.map_err(io)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(io)?;
    if h[0] != 5 { return Err("that is not a SOCKS5 reply".into()); }
    if h[1] != 0 {
        return Err(match h[1] { 2 => "the proxy's rules do not allow that connection", 3 => "the network is unreachable", 4 => "the host is unreachable", 5 => "the connection was refused", _ => "it could not connect" }.into());
    }
    let skip = match h[3] { 1 => 4, 4 => 16, 3 => { let mut l = [0u8; 1]; s.read_exact(&mut l).await.map_err(io)?; l[0] as usize } _ => return Err("that is not a SOCKS5 reply".into()) } + 2;
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

async fn http_connect<S: AsyncReadExt + AsyncWriteExt + Unpin>(s: &mut S, host: &str, port: u16) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    // a host name from an import or NetBox must not add lines to the request
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) { return Err("the host name is not valid".into()); }
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.map_err(io)?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 { return Err("the reply is too long".into()); }
        head.push(s.read_u8().await.map_err(io)?);
    }
    let line = String::from_utf8_lossy(head.split(|&b| b == b'\r').next().unwrap_or(&[])).to_string();
    // any 2xx is success (some proxies answer 201 or 204)
    let ok = line.split_whitespace().nth(1).is_some_and(|c| c.len() == 3 && c.starts_with('2') && c.bytes().all(|b| b.is_ascii_digit()));
    if ok { Ok(()) } else { Err(format!("it refused the connection ({line})")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses() {
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(parse(" socks5://10.0.0.1:1080 ").unwrap(), Some(Proxy { socks: true, host: "10.0.0.1".into(), port: 1080 }));
        assert_eq!(parse("http://proxy.local:3128/").unwrap(), Some(Proxy { socks: false, host: "proxy.local".into(), port: 3128 }));
        for bad in ["10.0.0.1:1080", "socks5://host", "socks5://:1080", "http://h:0", "http://h:x", "ftp://h:1"] { assert!(parse(bad).is_err(), "{bad}"); }
    }

    // A stand-in proxy: checks the exact bytes it is sent, answers, then sends a banner straight away. The client must not eat the banner.
    async fn fake(socks: bool) -> (Proxy, tokio::task::JoinHandle<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut got = vec![];
            if socks {
                let mut b = [0u8; 3]; c.read_exact(&mut b).await.unwrap(); got.extend(b);
                c.write_all(&[5, 0]).await.unwrap();
                let mut b = [0u8; 5]; c.read_exact(&mut b).await.unwrap(); got.extend(b);
                let mut rest = vec![0u8; b[4] as usize + 2]; c.read_exact(&mut rest).await.unwrap(); got.extend(rest);
                c.write_all(&[5, 0, 0, 1, 1, 2, 3, 4, 0, 22]).await.unwrap();
            } else {
                let mut buf = vec![];
                while !buf.ends_with(b"\r\n\r\n") { buf.push(c.read_u8().await.unwrap()); }
                got = buf;
                c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            }
            c.write_all(b"SSH-2.0-banner\r\n").await.unwrap();
            got
        });
        (Proxy { socks, host: "127.0.0.1".into(), port }, h)
    }

    #[tokio::test]
    async fn socks5_and_http_connect() {
        for socks in [true, false] {
            let (p, h) = fake(socks).await;
            let mut s = connect(&p, "sw1.lab", 22).await.unwrap();
            let mut banner = [0u8; 16];
            s.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0-banner\r\n", "the device's first bytes must reach the caller (socks={socks})");
            let got = h.await.unwrap();
            if socks { assert_eq!(got, [&[5u8, 1, 0, 5, 1, 0, 3, 7][..], b"sw1.lab", &[0, 22]].concat()); }
            else { assert_eq!(got, b"CONNECT sw1.lab:22 HTTP/1.1\r\nHost: sw1.lab:22\r\n\r\n"); }
        }
    }

    #[tokio::test]
    async fn refusals_are_reported() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { loop { let (mut c, _) = l.accept().await.unwrap(); let mut b = [0u8; 64]; let _ = c.read(&mut b).await; let _ = c.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await; } });
        let e = connect(&Proxy { socks: false, host: "127.0.0.1".into(), port }, "h", 22).await.unwrap_err();
        assert!(e.contains("403"), "{e}");
    }

    #[tokio::test]
    async fn any_2xx_answer_is_a_connection() {
        for (reply, ok) in [("HTTP/1.1 200 OK", true), ("HTTP/1.0 201 Created", true), ("HTTP/1.1 204 No Content", true), ("HTTP/1.1 2000 x", false), ("HTTP/1.1 407 Auth", false)] {
            let (mut s, mut far) = tokio::io::duplex(1024);
            far.write_all(format!("{reply}\r\n\r\n").as_bytes()).await.unwrap();
            assert_eq!(http_connect(&mut s, "h", 22).await.is_ok(), ok, "{reply}");
        }
    }

    #[tokio::test]
    async fn a_host_name_cannot_add_lines_to_a_connect_request() {
        let (mut s, _far) = tokio::io::duplex(1024);
        let e = http_connect(&mut s, "h\r\nX-Evil: 1", 22).await.unwrap_err();
        assert!(e.contains("not valid"), "{e}");
    }
}
