// Import of SecureCRT sessions: its Sessions folder holds one .ini file per session, and sub-folders are the session tree.
// Only the address, port, login name, key file and serial line settings are read. SecureCRT's stored passwords are encrypted with its own
// key and are never imported: use a vault login instead.
//
// shortcut: written from SecureCRT's documented file format, not checked against a real install; a version that names a field differently
// shows up as "skipped". Not read: flow control, firewall types other than a saved session, per-session colours and fonts, scripts.
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;

/// `S:"Key"=text` and `D:"Key"=0000001f` lines, as key -> text.
fn fields(text: &str) -> HashMap<String, String> {
    text.lines().filter_map(|l| {
        let l = l.trim_start_matches('\u{feff}').trim();
        let (kind, rest) = l.split_once(":\"")?;
        let (key, val) = rest.split_once("\"=")?;
        matches!(kind, "S" | "D" | "Z" | "B").then(|| (key.to_string(), val.to_string()))
    }).collect()
}

fn num(f: &HashMap<String, String>, key: &str) -> Option<u32> {
    u32::from_str_radix(f.get(key)?.trim(), 16).ok()
}

/// One session file -> a saved session in this app's import format, or None when it is not a session this app can open.
pub fn parse(folder: &str, name: &str, text: &str) -> Option<Value> {
    let f = fields(text);
    let text = |k: &str| f.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
    let common = |t: Option<&str>| {
        let mut s = json!({"folder": folder, "name": name});
        if let Some(t) = t { s["type"] = json!(t); }
        s
    };
    match text("Protocol Name").to_lowercase().as_str() {
        "ssh2" | "ssh1" => {
            let (host, user) = (text("Hostname"), text("Username"));
            if host.is_empty() { return None; }
            let mut s = common(None);
            s["host"] = json!(host);
            s["user"] = json!(user);
            s["port"] = json!(num(&f, "[SSH2] Port").unwrap_or(22).to_string());
            let key = text("Identity Filename V2");
            if !key.is_empty() && !key.starts_with('<') { s["key"] = json!(key); }
            // "Firewall Name"=Session:Folder/Jump means: connect through that saved session
            if let Some(j) = text("Firewall Name").strip_prefix("Session:") {
                if let Some(n) = j.rsplit(['/', '\\']).next().filter(|n| !n.is_empty()) { s["jump"] = json!(n); }
            }
            Some(s)
        }
        p @ ("telnet" | "raw") => {
            let host = text("Hostname");
            if host.is_empty() { return None; }
            let mut s = common(Some(if p == "telnet" { "telnet" } else { "tcp" }));
            s["host"] = json!(host);
            s["port"] = json!(num(&f, "Port").unwrap_or(if p == "telnet" { 23 } else { 0 }).to_string());
            Some(s)
        }
        "serial" => {
            let port = text("Com Port");
            if port.is_empty() { return None; }
            let mut s = common(Some("serial"));
            s["port"] = json!(port);
            s["baud"] = json!(num(&f, "Baud Rate").unwrap_or(9600).to_string());
            s["data"] = json!(num(&f, "Data Bits").unwrap_or(8).to_string());
            s["parity"] = json!(match num(&f, "Parity") { Some(1) => "odd", Some(2) => "even", _ => "none" });
            s["stop"] = json!(if num(&f, "Stop Bits") == Some(2) { "2" } else { "1" });
            Some(s)
        }
        _ => None, // RLogin, TAPI and the like
    }
}

/// Every session under `root`, folders kept as the saved-session folder path. Returns the sessions and how many .ini files were not sessions.
pub fn read_tree(root: &Path) -> (Vec<Value>, usize) {
    fn walk(dir: &Path, rel: &str, depth: usize, out: &mut Vec<Value>, skipped: &mut usize) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let (path, fname) = (e.path(), e.file_name().to_string_lossy().to_string());
            if e.file_type().is_ok_and(|t| t.is_dir()) { // not a link or junction: one pointing back up would read the tree over and over
                if depth < 12 { walk(&path, &if rel.is_empty() { fname } else { format!("{rel}/{fname}") }, depth + 1, out, skipped); }
            } else if let Some(stem) = fname.strip_suffix(".ini") {
                if stem.starts_with("__") || stem == "Default" || stem == "Default_LocalShell" || out.len() >= 5000 { continue; } // SecureCRT's own bookkeeping
                let ok = std::fs::metadata(&path).is_ok_and(|m| m.len() < (1 << 20)) // a session file is a few KB
                    && std::fs::read(&path).ok().and_then(|b| parse(rel, stem, &String::from_utf8_lossy(&b))).map(|s| out.push(s)).is_some();
                if !ok { *skipped += 1; }
            }
        }
    }
    let (mut out, mut skipped) = (vec![], 0);
    walk(root, "", 0, &mut out, &mut skipped);
    (out, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSH: &str = "\u{feff}S:\"Username\"=netadmin\nS:\"Hostname\"=10.1.1.1\nS:\"Protocol Name\"=SSH2\nD:\"[SSH2] Port\"=000008ae\nS:\"Identity Filename V2\"=C:\\keys\\id_rsa\nS:\"Firewall Name\"=Session:Lab/Jump box\nS:\"Password V2\"=02:abcdef\n";

    #[test]
    fn an_ssh_session_keeps_its_address_login_key_and_jump_but_never_a_password() {
        let s = parse("Lab/Core", "sw1", SSH).unwrap();
        assert_eq!((s["host"].as_str(), s["user"].as_str(), s["port"].as_str()), (Some("10.1.1.1"), Some("netadmin"), Some("2222")));
        assert_eq!((s["folder"].as_str(), s["name"].as_str(), s["key"].as_str(), s["jump"].as_str()), (Some("Lab/Core"), Some("sw1"), Some("C:\\keys\\id_rsa"), Some("Jump box")));
        assert!(!s.to_string().contains("abcdef"), "{s}");
    }

    #[test]
    fn telnet_serial_and_unsupported_protocols() {
        let t = parse("", "old", "S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=10.2.2.2\n").unwrap();
        assert_eq!((t["type"].as_str(), t["port"].as_str()), (Some("telnet"), Some("23")));
        let c = parse("", "con", "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM4\nD:\"Baud Rate\"=0000e100\nD:\"Parity\"=00000002\nD:\"Stop Bits\"=00000002\n").unwrap();
        assert_eq!((c["port"].as_str(), c["baud"].as_str(), c["parity"].as_str(), c["stop"].as_str()), (Some("COM4"), Some("57600"), Some("even"), Some("2")));
        assert!(parse("", "x", "S:\"Protocol Name\"=RLogin\nS:\"Hostname\"=h\n").is_none());
        assert!(parse("", "x", "S:\"Protocol Name\"=SSH2\n").is_none(), "no host");
    }

    #[test]
    fn a_folder_tree_becomes_folders_and_skips_bookkeeping_files() {
        let root = std::env::temp_dir().join(format!("crt-import-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Lab").join("Core")).unwrap();
        std::fs::write(root.join("Lab").join("Core").join("sw1.ini"), SSH).unwrap();
        std::fs::write(root.join("Lab").join("__FolderData__.ini"), "S:\"x\"=y").unwrap();
        std::fs::write(root.join("Default.ini"), "S:\"x\"=y").unwrap();
        std::fs::write(root.join("bad.ini"), "nothing here").unwrap();
        let (list, skipped) = read_tree(&root);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!((list.len(), skipped), (1, 1));
        assert_eq!(list[0]["folder"], "Lab/Core");
    }
}
