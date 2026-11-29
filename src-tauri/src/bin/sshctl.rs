// sshctl: lets ANY AI CLI that can run shell commands drive the user's live SSH sessions in the Smart SSH Console app.
//   sshctl sessions                          list open sessions
//   sshctl send [--session NAME] "show version"   run a command, print what it printed
//   sshctl screen [--session NAME]           print the current screen
// Without --session the user's active tab is used.
use std::io::{Read, Write};
use std::net::TcpStream;

fn http(method: &str, path: &str, session: Option<&str>, body: &str) -> std::io::Result<(u16, String)> {
    let port = std::env::var("SSH_CLAUDE_PORT").unwrap_or_else(|_| "8765".into());
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}"))?;
    let token = std::env::var("SSH_CLAUDE_TOKEN").unwrap_or_default().replace(|c: char| c.is_control(), "");
    let extra = session
        .map(|n| format!("X-Session: {}\r\n", n.replace(|c: char| c.is_control(), " ")))
        .unwrap_or_default()
        + &format!("Authorization: Bearer {token}\r\n");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    Ok((code, body.to_string()))
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut session = None;
    if let Some(i) = args.iter().position(|a| a == "--session" || a == "-s") {
        if i + 1 < args.len() {
            session = Some(args.remove(i + 1));
        }
        args.remove(i);
    }
    let s = session.as_deref();
    let res = match args.first().map(String::as_str) {
        Some("send") if args.len() > 1 => http("POST", "/send", s, &args[1..].join(" ")),
        Some("screen") => http("GET", "/screen", s, ""),
        Some("sessions") => http("GET", "/sessions", None, ""),
        // sshctl app ACTION ['{"json":"args"}']: look at or change the app itself; changes wait for the user's approval.
        Some("app") if args.len() > 1 => {
            let a = args.get(2).map(String::as_str).unwrap_or("{}");
            match serde_json::from_str::<serde_json::Value>(a) {
                Ok(v) => http("POST", "/app", None, &serde_json::json!({"action": args[1], "args": v}).to_string()),
                Err(e) => {
                    eprintln!("the arguments must be JSON, like '{{\"name\":\"core-1\"}}': {e}");
                    std::process::exit(2);
                }
            }
        }
        _ => {
            eprintln!("usage: sshctl sessions | sshctl send [--session NAME] \"<command>\" | sshctl screen [--session NAME] | sshctl app ACTION ['{{json}}']");
            std::process::exit(2);
        }
    };
    match res {
        Ok((200, body)) => println!("{body}"),
        Ok((_, body)) => {
            eprintln!("{body}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("cannot reach the Smart SSH Console app ({e}); is it running?");
            std::process::exit(1);
        }
    }
}
