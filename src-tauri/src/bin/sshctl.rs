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

/// Take `--session NAME` / `-s NAME` from before the command text. One after it is refused: in `send ping 10.0.0.1 -s 1500` it may
/// be part of the command, and guessing either way could send the command to another device (session id 1500) or the wrong text.
fn split_session(mut args: Vec<String>) -> Result<(Option<String>, Vec<String>), String> {
    let (mut session, mut i, mut words) = (None, 0, 0);
    while i < args.len() {
        if args[i] == "--session" || args[i] == "-s" {
            args.remove(i);
            if i < args.len() {
                session = Some(args.remove(i));
            }
        } else if words == 1 {
            break; // the subcommand, then the first word of its text: options end here
        } else {
            words += 1;
            i += 1;
        }
    }
    if args[i.min(args.len())..].iter().any(|a| a == "--session" || a == "-s") {
        return Err("put --session NAME before the command, and quote the command: sshctl send --session NAME \"<command>\"".into());
    }
    Ok((session, args))
}

fn main() {
    let (session, args) = split_session(std::env::args().skip(1).collect()).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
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

#[cfg(test)]
mod tests {
    use super::split_session;

    fn split(a: &[&str]) -> Result<(Option<String>, Vec<String>), String> {
        split_session(a.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn the_session_option_comes_before_the_command_text() {
        let core = |rest: &[&str]| Ok((Some("core".to_string()), rest.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
        assert_eq!(split(&["send", "--session", "core", "show ver"]), core(&["send", "show ver"]));
        assert_eq!(split(&["-s", "core", "send", "show", "ver"]), core(&["send", "show", "ver"]));
        assert_eq!(split(&["screen", "-s", "core"]), core(&["screen"]));
        assert_eq!(split(&["send", "ping 1.1.1.1 -s 1500"]).unwrap().0, None, "inside the quoted command it is text");
        assert!(split(&["send", "ping", "10.0.0.1", "-s", "2"]).is_err(), "never a guess that could pick session id 2");
        assert!(split(&["send", "show ver", "--session", "core"]).is_err(), "refused rather than sent to the active tab");
    }
}
