// An optional log of connections, one line each: "time | client address | what | detail". One per service (the TFTP server and the web
// interface), each in its own file in the settings folder, and OFF until the user turns it on in that service's window.
// It records who connected and what they asked for, never file contents, passwords, cookies or the query part of a web address.
// It is a plain text file the user can read, so a file name or path a stranger sends is cleaned first (no line breaks, no "|").
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const ROTATE_AT: u64 = 1_000_000; // bytes: the file moves to <name>.1.log and a new one starts, so it cannot grow without end

/// Text a stranger sent, made safe for one line of a plain log: no control, bidi, zero-width or line-separator characters, no "|".
/// (Shared with web-audit.log.)
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '|' || hidden(c) { ' ' } else { c }).collect()
}

/// A control, bidi, zero-width or line-separator character. (Also used for NetBox text, netbox.rs.)
pub fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

#[derive(Default)]
pub struct ConnLog {
    path: Mutex<Option<PathBuf>>,
    on: AtomicBool,
}

impl ConnLog {
    pub fn with_path(path: PathBuf, on: bool) -> Self {
        Self { path: Mutex::new(Some(path)), on: AtomicBool::new(on) }
    }

    pub fn set_path(&self, path: PathBuf) {
        *self.path.lock().unwrap() = Some(path);
    }

    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
    }

    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    pub fn file(&self) -> Option<String> {
        self.path.lock().unwrap().as_ref().map(|p| p.display().to_string())
    }

    /// Add one line. Does nothing while the log is off, and never fails the connection it describes.
    pub fn write(&self, ip: &str, event: &str, detail: &str) {
        if !self.is_on() {
            return;
        }
        // held to the end: two writers at the size limit would otherwise both rotate, and the second would move the first's new file over the old one
        let guard = self.path.lock().unwrap();
        let Some(path) = guard.as_ref() else { return };
        use std::io::Write;
        if std::fs::metadata(path).map(|m| m.len() > ROTATE_AT).unwrap_or(false) {
            let _ = std::fs::rename(path, path.with_extension("1.log"));
        }
        let clean = |s: &str, max: usize| clean(s).chars().take(max).collect::<String>();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{} | {} | {} | {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), clean(ip, 60), clean(event, 40), clean(detail, 300));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshclaude-connlog-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("x.log")
    }

    #[test]
    fn it_writes_nothing_until_turned_on_and_cleans_what_strangers_send() {
        let path = temp("on");
        let log = ConnLog::with_path(path.clone(), false);
        log.write("10.0.0.1", "request", "get core.cfg");
        assert!(!path.exists(), "off by default: no file is even made");
        log.set_on(true);
        log.write("10.0.0.1", "request", "get a|b\r\nforged | line");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1, "a line break in a name cannot forge a second entry: {text:?}");
        assert!(text.contains("| 10.0.0.1 | request | get a b  forged   line"), "{text}");
        // a TFTP file name is any text a stranger sends: a line separator or a bidi override must not forge or disguise an entry
        log.write("10.0.0.1", "request", "get x\u{2028}2026-01-01 | 1.2.3.4 | done\u{202e}gfc.eroc\u{200b}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("| 10.0.0.1 | request | get x 2026-01-01   1.2.3.4   done gfc.eroc \n"), "{text:?}");
        log.set_on(false);
        log.write("10.0.0.1", "request", "later");
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2, "turning it off stops it at once");
    }

    #[test]
    fn a_big_log_moves_aside_and_starts_again() {
        let path = temp("rotate");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![b'x'; ROTATE_AT as usize + 1]).unwrap();
        let log = ConnLog::with_path(path.clone(), true);
        log.write("::1", "request", "fresh");
        assert!(path.with_extension("1.log").exists());
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
    }
}
