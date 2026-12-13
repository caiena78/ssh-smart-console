// Saving a session to a file, like PuTTY's session logging.
// Two formats: "text" (what you would read on screen: colours and cursor codes removed, backspaces applied) and
// "raw" (every byte the device sent). The file name can use &N (session name), &H (host), &Y &M &D (date), &T (time) and && (an ampersand).
// shortcut: a partly typed last line (a prompt waiting for input) is saved when the next newline arrives or the log stops,
// not instantly, so a crash can lose that one line.
use chrono::{DateTime, Local};
use serde::Deserialize;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Clone, Debug)]
pub struct Opts {
    /// The file name template. Empty means `<dir>/&N_&Y&M&D_&T.log`.
    #[serde(default)]
    pub file: String,
    /// The folder used when `file` is empty. Empty means `~/ssh-claude-logs`.
    #[serde(default)]
    pub dir: String,
    /// "text" (default) or "raw".
    #[serde(default)]
    pub format: String,
    /// Add to the end of an existing file (default) instead of replacing it.
    #[serde(default = "yes")]
    pub append: bool,
    /// Start every line with the time it was received.
    #[serde(default)]
    pub stamp: bool,
    /// Start a new file (`name.2.log`, `name.3.log`...) once the current one reaches this many MB. 0 = never.
    #[serde(default)]
    pub rotate_mb: u64,
}
fn yes() -> bool {
    true
}

/// A name that is safe in a file name: no path separators or characters Windows forbids.
fn safe(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_control() || "\\/:*?\"<>|".contains(c) { '_' } else { c }).collect();
    let t: String = t.trim().chars().take(80).collect();
    // `..` (or `.`) alone would be a folder step in a template like `logs/&N/x.log`
    if t.chars().all(|c| c == '.') { t.replace('.', "_") } else { t }
}

pub fn expand(template: &str, name: &str, host: &str, now: &DateTime<Local>) -> String {
    let mut out = String::new();
    let mut it = template.chars().peekable();
    while let Some(c) = it.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        match it.peek().copied() {
            Some('N') => out.push_str(&safe(name)),
            Some('H') => out.push_str(&safe(host)),
            Some('Y') => out.push_str(&now.format("%Y").to_string()),
            Some('M') => out.push_str(&now.format("%m").to_string()),
            Some('D') => out.push_str(&now.format("%d").to_string()),
            Some('T') => out.push_str(&now.format("%H%M%S").to_string()),
            Some('&') => out.push('&'),
            _ => {
                out.push('&'); // not a code: keep it as typed
                continue;
            }
        }
        it.next();
    }
    out
}

/// The file to write: the template expanded, `~` meaning the home folder, and a relative path taken from home.
pub fn resolve(o: &Opts, name: &str, host: &str, home: Option<&Path>, now: &DateTime<Local>) -> PathBuf {
    let dir = if o.dir.trim().is_empty() { "~/ssh-claude-logs" } else { o.dir.trim() };
    let template = if o.file.trim().is_empty() { format!("{}/&N_&Y&M&D_&T.log", dir.trim_end_matches(['/', '\\'])) } else { o.file.trim().to_string() };
    let s = expand(&template, name, host, now);
    let p = match (s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")), home) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => PathBuf::from(&s),
    };
    match home {
        Some(h) if p.is_relative() => h.join(p),
        _ => p,
    }
}

/// How many bytes of `b` can be shown now: all but a multi-byte character split at the end, held back until the next read.
/// Bytes that can never be UTF-8 are passed on (shown as �): holding them back stopped a terminal for good, and dropping them lost text.
pub fn utf8_ready(b: &[u8]) -> usize {
    let mut ok = 0;
    while let Err(e) = std::str::from_utf8(&b[ok..]) {
        match e.error_len() {
            Some(n) => ok += e.valid_up_to() + n,
            None => return ok + e.valid_up_to(),
        }
    }
    b.len()
}

#[derive(Clone, Copy, PartialEq)]
enum St {
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
    Skip1,
}

/// Turns terminal output into the text you would have read.
pub struct Cleaner {
    st: St,
    carry: Vec<u8>, // a UTF-8 character split between two reads
    line: String,
    osc: usize, // characters inside the current OSC/DCS string: one whose end was lost must not silence the log for good
}

impl Cleaner {
    pub fn new() -> Self {
        Self { st: St::Normal, carry: vec![], line: String::new(), osc: 0 }
    }

    /// Feed bytes; returns the lines that are complete (without their newline).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        self.carry.extend_from_slice(bytes);
        let ok = utf8_ready(&self.carry);
        let text = String::from_utf8_lossy(&self.carry[..ok]).into_owned();
        self.carry.drain(..ok);
        let mut lines = vec![];
        for c in text.chars() {
            match self.st {
                St::Normal => match c {
                    '\u{1b}' => self.st = St::Esc,
                    '\n' => lines.push(std::mem::take(&mut self.line)),
                    '\u{8}' => { self.line.pop(); }
                    '\t' => self.line.push('\t'),
                    c if c.is_control() => {}
                    c => {
                        self.line.push(c);
                        // output that never sends a newline (a `\r` progress bar) is saved in pieces instead of growing in memory
                        if self.line.len() >= 64 * 1024 { lines.push(std::mem::take(&mut self.line)); }
                    }
                },
                St::Esc => {
                    self.st = match c {
                        '[' => St::Csi,
                        ']' | 'P' | '^' | '_' => { self.osc = 0; St::Osc }
                        '(' | ')' | '*' | '+' => St::Skip1,
                        _ => St::Normal,
                    }
                }
                St::Csi => {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        self.st = St::Normal;
                    }
                }
                St::Osc | St::OscEsc if self.osc >= 64 * 1024 => self.st = St::Normal, // far beyond a title or a DCS reply
                St::Osc => match c {
                    '\u{7}' => self.st = St::Normal,
                    '\u{1b}' => self.st = St::OscEsc,
                    _ => self.osc += 1,
                },
                St::OscEsc => self.st = if c == '\\' { St::Normal } else { St::Osc },
                St::Skip1 => self.st = St::Normal,
            }
        }
        lines
    }

    /// What is left on the line that never got a newline.
    pub fn rest(&mut self) -> String {
        std::mem::take(&mut self.line)
    }
}

/// Create-if-missing; a new log file is readable by its owner only on macOS and Linux (logs can hold device configs and secrets).
fn owner_only() -> OpenOptions {
    let mut f = OpenOptions::new();
    f.create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut f, 0o600);
    f
}

pub struct Logger {
    file: File,
    pub path: PathBuf,
    text: bool,
    stamp: bool,
    clean: Cleaner,
    limit: u64,   // bytes at which the file rotates; 0 = never
    written: u64, // bytes in the current file
    base: PathBuf,
    part: u32,
    append: bool, // also for the numbered files: overwrite must not add to an old name.2.log
}

impl Logger {
    pub fn open(path: &Path, o: &Opts) -> std::io::Result<Self> {
        // `CON.log` or `COM1.log` (a serial tab named after its port, with a template of `&N.log`) would open the device on Windows, not a file
        if cfg!(windows) && path.file_name().is_some_and(|n| crate::tftp::device(&n.to_string_lossy())) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "that file name is a Windows device name (CON, NUL, COM1...); add something to it in the template"));
        }
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = owner_only();
        f.write(true);
        if o.append { f.append(true); } else { f.truncate(true); }
        let file = f.open(path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self { file, path: path.to_path_buf(), text: o.format != "raw", stamp: o.stamp, clean: Cleaner::new(), limit: o.rotate_mb.saturating_mul(1 << 20), written, base: path.to_path_buf(), part: 1, append: o.append })
    }

    /// Switch to `name.<n>.ext` next to the original file, so no single log grows without bound.
    fn rotate(&mut self) -> std::io::Result<()> {
        self.file.flush()?;
        self.part += 1;
        let stem = self.base.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let ext = self.base.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        let next = self.base.with_file_name(format!("{stem}.{}{ext}", self.part));
        let mut f = owner_only();
        if self.append { f.append(true); } else { f.write(true).truncate(true); }
        self.file = f.open(&next)?;
        self.path = next;
        self.written = 0;
        Ok(())
    }

    fn put(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.file.write_all(bytes)?;
        self.written += bytes.len() as u64;
        if self.limit > 0 && self.written >= self.limit { self.rotate()?; }
        Ok(())
    }

    pub fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.write_at(bytes, &Local::now())
    }

    pub fn write_at(&mut self, bytes: &[u8], now: &DateTime<Local>) -> std::io::Result<()> {
        if !self.text {
            return self.put(bytes);
        }
        let prefix = if self.stamp { now.format("[%Y-%m-%d %H:%M:%S] ").to_string() } else { String::new() };
        let mut out = String::new();
        for l in self.clean.feed(bytes) {
            out.push_str(&prefix);
            out.push_str(&l);
            out.push('\n');
        }
        if out.is_empty() { Ok(()) } else { self.put(out.as_bytes()) }
    }

    /// Save the unfinished last line and flush. Called when logging stops or the session ends.
    pub fn finish(&mut self) {
        if self.text {
            let rest = self.clean.rest();
            if !rest.trim().is_empty() {
                let prefix = if self.stamp { Local::now().format("[%Y-%m-%d %H:%M:%S] ").to_string() } else { String::new() };
                let _ = self.file.write_all(format!("{prefix}{rest}\n").as_bytes());
            }
        }
        let _ = self.file.flush();
    }
}

impl Drop for Logger {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn clean(chunks: &[&[u8]]) -> String {
        let mut c = Cleaner::new();
        let mut out: Vec<String> = chunks.iter().flat_map(|b| c.feed(b)).collect();
        let rest = c.rest();
        if !rest.is_empty() { out.push(rest); }
        out.join("\n")
    }

    #[test]
    fn colours_cursor_codes_and_titles_are_removed() {
        assert_eq!(clean(&[b"\x1b[1;32mgreen\x1b[0m plain\r\nnext\x1b[2K\x1b[10;5Hline\r\n"]), "green plain\nnextline");
        assert_eq!(clean(&[b"\x1b]0;window title\x07shown\r\n"]), "shown");
        assert_eq!(clean(&[b"\x1b]0;title\x1b\\shown\r\n"]), "shown", "an OSC ended by ESC backslash");
        assert_eq!(clean(&[b"\x1b(Bplain\r\n"]), "plain", "a character-set switch");
    }

    #[test]
    fn a_split_escape_sequence_and_a_split_utf8_character_survive() {
        assert_eq!(clean(&[b"ab\x1b[3", b"1mcd\r\n"]), "abcd");
        let eur = "€uro".as_bytes(); // the euro sign is three bytes
        assert_eq!(clean(&[&eur[..2], &eur[2..], b"\r\n"]), "€uro");
        assert_eq!(clean(&[b"caf\xe9 up\r\nnext\r\n"]), "caf\u{fffd} up\nnext", "an invalid byte loses nothing after it");
    }

    #[test]
    fn a_bad_byte_is_passed_on_and_a_split_character_waits() {
        assert_eq!(utf8_ready(b"abc"), 3);
        assert_eq!(utf8_ready(&"a€".as_bytes()[..3]), 1, "a split euro sign waits");
        assert_eq!(utf8_ready(b"a\xffb"), 3, "an invalid byte is passed on");
        assert_eq!(utf8_ready(b"\xff\xe2\x82"), 1, "the invalid byte goes, the split character after it waits");
    }

    #[test]
    fn backspaces_are_applied_so_a_pager_prompt_leaves_nothing() {
        let more = b"line one\r\n --More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08        \x08\x08\x08\x08\x08\x08\x08\x08\x08line two\r\n";
        assert_eq!(clean(&[more]), "line one\nline two");
        assert_eq!(clean(&[b"shwo\x08\x08ow ver\r\n"]), "show ver");
    }

    #[test]
    fn crlf_tabs_and_stray_controls() {
        assert_eq!(clean(&[b"a\tb\r\nc\x07\x00d\r\n"]), "a\tb\ncd");
        assert_eq!(clean(&[b"prompt#"]), "prompt#", "the unfinished line is kept for finish()");
        let mut c = Cleaner::new();
        assert_eq!(c.feed(&vec![b'x'; 70 * 1024]).len(), 1, "a line with no end is cut, not kept in memory");
    }

    #[test]
    fn an_osc_that_never_ends_does_not_silence_the_log_for_good() {
        let mut lost = b"\x1b]0;a title whose BEL was lost".to_vec();
        lost.extend(vec![b'y'; 70 * 1024]);
        lost.extend(b"\r\nback\r\n");
        assert!(clean(&[&lost]).ends_with("back"), "text after the cap is saved again");
        assert_eq!(clean(&[b"\x1b]0;t\x07a\x1b]0;u\x07b\r\n"]), "ab", "two short OSCs, the text between them kept");
    }

    #[test]
    fn template_codes() {
        let now = Local.with_ymd_and_hms(2026, 11, 28, 9, 5, 7).unwrap();
        assert_eq!(expand("&N-&H_&Y&M&D_&T && done &Q", "core 1", "10.0.0.1", &now), "core 1-10.0.0.1_20261128_090507 & done &Q");
        assert_eq!(expand("&N", "a/b\\c:d*e?", "h", &now), "a_b_c_d_e_", "no path characters from a session name");
        assert_eq!(expand("&N", &"x".repeat(200), "h", &now).len(), 80);
        assert_eq!(expand("logs/&N/&H.log", "..", " . ", &now), "logs/__/_.log", "a name of dots is not a folder step");
        assert_eq!(expand("&N", "v1.2..", "h", &now), "v1.2..");
    }

    #[test]
    fn where_the_file_goes() {
        let now = Local.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let home = PathBuf::from("/home/u");
        let o = |file: &str, dir: &str| Opts { file: file.into(), dir: dir.into(), format: "text".into(), append: true, stamp: false, rotate_mb: 0 };
        assert_eq!(resolve(&o("", ""), "sw", "h", Some(&home), &now), home.join("ssh-claude-logs").join("sw_20260102_030405.log"));
        assert_eq!(resolve(&o("", "~/mylogs/"), "sw", "h", Some(&home), &now), home.join("mylogs").join("sw_20260102_030405.log"));
        assert_eq!(resolve(&o("~/x/&H.log", ""), "sw", "10.1.1.1", Some(&home), &now), home.join("x").join("10.1.1.1.log"));
        assert_eq!(resolve(&o("rel/&N.log", ""), "sw", "h", Some(&home), &now), home.join("rel").join("sw.log"), "a relative path is taken from home");
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ssh-claude-log-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }
    fn opts(format: &str, append: bool, stamp: bool) -> Opts {
        Opts { file: String::new(), dir: String::new(), format: format.into(), append, stamp, rotate_mb: 0 }
    }

    #[test]
    fn a_text_log_with_time_stamps_and_a_last_line_saved_on_finish() {
        let d = tmp("text");
        let p = d.join("deep").join("s.log"); // the folders are created
        let now = Local.with_ymd_and_hms(2026, 11, 28, 9, 5, 7).unwrap();
        {
            let mut l = Logger::open(&p, &opts("text", true, true)).unwrap();
            l.write_at(b"\x1b[32mshow ver\x1b[0m\r\nCisco\r\nsw#", &now).unwrap();
            assert_eq!(std::fs::read_to_string(&p).unwrap(), "[2026-11-28 09:05:07] show ver\n[2026-11-28 09:05:07] Cisco\n");
        } // dropped: the unfinished prompt is saved
        assert!(std::fs::read_to_string(&p).unwrap().ends_with("sw#\n"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn raw_keeps_every_byte_and_append_or_replace_is_honoured() {
        let d = tmp("raw");
        let p = d.join("r.log");
        { Logger::open(&p, &opts("raw", true, false)).unwrap().write(b"\x1b[1mone\r\n").unwrap(); }
        { Logger::open(&p, &opts("raw", true, false)).unwrap().write(b"two\r\n").unwrap(); }
        assert_eq!(std::fs::read(&p).unwrap(), b"\x1b[1mone\r\ntwo\r\n", "appended");
        { Logger::open(&p, &opts("raw", false, false)).unwrap().write(b"fresh").unwrap(); }
        assert_eq!(std::fs::read(&p).unwrap(), b"fresh", "replaced");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_big_log_continues_in_a_numbered_file() {
        let d = tmp("rotate");
        let p = d.join("s.log");
        let mut l = Logger::open(&p, &Opts { rotate_mb: 1, ..opts("raw", true, false) }).unwrap();
        let chunk = vec![b'x'; 600 * 1024];
        for _ in 0..3 { l.write(&chunk).unwrap(); } // 1.8 MB: the second write crosses 1 MB, the third starts the next file
        assert_eq!(l.path, d.join("s.2.log"));
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 1200 * 1024);
        assert_eq!(std::fs::metadata(d.join("s.2.log")).unwrap().len(), 600 * 1024);
        drop(l);
        // overwrite chosen: an old s.2.log from an earlier run is replaced, not added to
        let mut l = Logger::open(&p, &Opts { rotate_mb: 1, ..opts("raw", false, false) }).unwrap();
        for _ in 0..3 { l.write(&chunk).unwrap(); }
        drop(l);
        assert_eq!(std::fs::metadata(d.join("s.2.log")).unwrap().len(), 600 * 1024);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_windows_device_name_is_refused() {
        let d = tmp("device");
        for bad in ["COM1.log", "con.log", "NUL"] {
            assert_eq!(Logger::open(&d.join(bad), &opts("text", true, false)).is_err(), cfg!(windows), "{bad}: refused on Windows, a plain file elsewhere");
        }
        assert!(Logger::open(&d.join("COM1_20261212.log"), &opts("text", true, false)).is_ok(), "the default template's name is a file");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unwritable_place_is_an_error_not_a_panic() {
        let d = tmp("bad");
        std::fs::create_dir_all(&d).unwrap();
        assert!(Logger::open(&d, &opts("text", true, false)).is_err(), "a folder is not a file");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
