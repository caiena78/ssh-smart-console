// Setting up the web interface from the command line, for a computer with no screen (see the headless mode in main.rs):
//   smart-ssh-console web add-user NAME --role admin     smart-ssh-console web enable --bind 0.0.0.0 --allow 10.0.0.0/8     smart-ssh-console web status
// It reads and writes the same web.json the app uses. Passwords are never taken as arguments (they would show in the process list):
// they are prompted for, or read from standard input, or from SSH_CLAUDE_PASSWORD.
use crate::{lock, web};
use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const USAGE: &str = "\
Smart SSH Console

  smart-ssh-console                          open the desktop app
  smart-ssh-console --headless               run the server without a window (needs the web interface turned on, see below)

Set up the web interface without the desktop app (stop a running app first):
  smart-ssh-console web status               what is configured
  smart-ssh-console web users                the users
  smart-ssh-console web add-user NAME --role admin|operator|viewer
  smart-ssh-console web set-password NAME
  smart-ssh-console web set-role NAME admin|operator|viewer
  smart-ssh-console web disable-user NAME | enable-user NAME | delete-user NAME
  smart-ssh-console web enable [--bind ADDRESS] [--port N] [--allow ADDRESS_OR_RANGE]... [--open]
  smart-ssh-console web disable
  smart-ssh-console web visibility shared|own-desktop|own-admins|own-strict
                                             who sees which sessions and terminals: everyone the same (the default), or each web user only
                                             their own (the desktop window seeing all, the desktop window and admins seeing all, or no one)
  smart-ssh-console web fingerprint          the certificate's SHA-256 fingerprint (to compare in the desktop app)

Passwords are asked for, or read from standard input, or from the SSH_CLAUDE_PASSWORD variable; never given as arguments.
--bind 127.0.0.1 = only this computer, 0.0.0.0 = every network interface. Listening beyond this computer needs --allow (one or more
addresses or ranges such as 10.1.2.3 or 10.20.0.0/16) or --open (every address).
SSH_CLAUDE_CONFIG_DIR chooses the settings folder.
";

struct Null;

impl web::Backend for Null {
    fn invoke(&self, _: &str, _: serde_json::Value, _: web::Role, _: &str) -> web::Fut {
        Box::pin(async { Err("This is the command line, not a running server.".to_string()) })
    }
    fn event_allowed(&self, _: &str, _: web::Role, _: &str, _: &serde_json::Value) -> bool {
        true
    }
    fn asset(&self, _: &str) -> Option<(Vec<u8>, String)> {
        None
    }
}

/// The settings folder is named after the app's identifier (tauri.conf.json). It was `dev.sshclaude.poc` before the rename.
const ID: &str = "dev.smartsshconsole.poc";
const OLD_ID: &str = "dev.sshclaude.poc";

/// First run under the new name: move the old settings folder (vault, sessions, plugins...) to it, so nothing saved is lost.
/// If it cannot be moved (the old program is still running and holds a file), copy it and leave the old one alone.
pub fn adopt_old_dir(new: &Path) {
    let old = new.with_file_name(OLD_ID);
    if new.exists() || !old.is_dir() {
        return;
    }
    fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)?.flatten() {
            let (s, d) = (e.path(), to.join(e.file_name()));
            if s.is_dir() { copy(&s, &d)? } else if e.file_name() != "app.lock" { std::fs::copy(&s, &d)?; }
        }
        Ok(())
    }
    if std::fs::rename(&old, new).is_err() {
        // copy beside it and rename when whole, so a failed copy is not mistaken for a finished move on the next start
        let tmp = new.with_file_name(format!("{ID}.tmp"));
        let _ = std::fs::remove_dir_all(&tmp);
        if let Err(e) = copy(&old, &tmp).and_then(|_| std::fs::rename(&tmp, new)) {
            eprintln!("could not bring {} over to {}: {e}", old.display(), new.display());
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}

#[cfg(windows)]
fn default_dir() -> PathBuf {
    PathBuf::from(std::env::var("APPDATA").unwrap_or_default()).join(ID)
}

#[cfg(target_os = "macos")]
fn default_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Library/Application Support").join(ID)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_dir() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME").ok().filter(|d| !d.is_empty()).map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config")).join(ID)
}

/// The settings folder: the same one the app uses (SSH_CLAUDE_CONFIG_DIR, if set, overrides it for both).
pub fn config_dir() -> PathBuf {
    match std::env::var("SSH_CLAUDE_CONFIG_DIR") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => { let d = default_dir(); adopt_old_dir(&d); d }
    }
}

type Password<'a> = &'a mut dyn FnMut(&str, bool) -> Result<String, String>;

/// Where passwords come from: SSH_CLAUDE_PASSWORD, else a prompt (twice, hidden) on a terminal, else one line of standard input.
fn ask_password(prompt: &str, confirm: bool) -> Result<String, String> {
    if let Ok(p) = std::env::var("SSH_CLAUDE_PASSWORD") {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    if std::io::stdin().is_terminal() {
        let p = rpassword::prompt_password(format!("{prompt}: ")).map_err(|e| e.to_string())?;
        if confirm && *Zeroizing::new(rpassword::prompt_password("Repeat the password: ").map_err(|e| e.to_string())?) != p {
            return Err("The two passwords are different.".into());
        }
        return Ok(p);
    }
    let mut line = Zeroizing::new(String::new()); // wiped once the trimmed copy is made
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// `smart-ssh-console web ...`. Returns the exit code.
pub fn web(args: &[String]) -> i32 {
    match run(&config_dir(), args, &mut ask_password, &mut std::io::stdout()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Splits `args` into plain words and `--flag value` pairs. `bool_flags` take no value.
fn split(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<(Vec<String>, HashMap<String, Vec<String>>), String> {
    let (mut words, mut flags) = (vec![], HashMap::<String, Vec<String>>::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.strip_prefix("--") {
            Some(f) if bool_flags.contains(&f) => flags.entry(f.into()).or_default().push(String::new()),
            Some(f) if value_flags.contains(&f) => flags.entry(f.into()).or_default().push(it.next().ok_or_else(|| format!("--{f} needs a value."))?.clone()),
            Some(f) => return Err(format!("Unknown option --{f}.")),
            None => words.push(a.clone()),
        }
    }
    Ok((words, flags))
}

pub fn run(dir: &Path, args: &[String], password: Password, out: &mut dyn Write) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        write!(out, "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(());
    };
    let mutating = ["add-user", "set-password", "set-role", "enable-user", "disable-user", "delete-user", "enable", "disable", "fingerprint", "visibility"];
    // A change holds the lock for the whole run (through any password prompt), so an app cannot start halfway and overwrite it, and a
    // lock that cannot be taken for any reason means "cannot tell": refuse.
    let _lock = if mutating.contains(&cmd.as_str()) {
        Some(lock::hold(dir).map_err(|e| format!("The app is running with this configuration, or its settings folder cannot be locked ({e}). Stop the app first (or use its Web users window), so it does not overwrite the change."))?)
    } else { None };
    let w = web::Web::new(dir.to_path_buf(), Arc::new(Null));
    let say = |out: &mut dyn Write, s: String| writeln!(out, "{s}").map_err(|e| e.to_string());
    let one = |words: &[String], what: &str| words.first().cloned().ok_or_else(|| format!("Say which {what}."));
    let role_of = |s: &str| web::Role::parse(s).ok_or_else(|| "The role must be admin, operator or viewer.".to_string());
    match cmd.as_str() {
        "help" | "--help" | "-h" => write!(out, "{USAGE}").map_err(|e| e.to_string()),
        "status" => {
            let s = w.status();
            say(out, format!("Web interface: {}", if s["enabled"] == true { "on (it is served when the app runs)" } else { "off" }))?;
            say(out, format!("Listens on:    {}:{}", s["bind"].as_str().unwrap_or(""), s["port"]))?;
            let allow: Vec<&str> = s["allow"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
            say(out, format!("Who may connect: {}", if s["open"] == true { "every address".to_string() } else if allow.is_empty() { "only this computer".to_string() } else { format!("{} (and this computer)", allow.join(", ")) }))?;
            say(out, format!("Who sees which sessions and terminals: {}", s["visibility"].as_str().unwrap_or("shared")))?;
            say(out, format!("Users: {}{}", s["users"], if s["hasAdmin"] == true { "" } else { " (no admin yet: add one with web add-user NAME --role admin)" }))?;
            say(out, format!("Certificate fingerprint: {}", s["fingerprint"].as_str().unwrap_or("none yet; it is made when the server first starts, or by web fingerprint")))
        }
        "users" => {
            let list = w.users_list();
            let users = list.as_array().cloned().unwrap_or_default();
            if users.is_empty() { return say(out, "No users.".into()); }
            for u in users {
                say(out, format!("{:<24} {:<9} {:<9} last sign-in: {}", u["name"].as_str().unwrap_or(""), u["role"].as_str().unwrap_or(""),
                    if u["disabled"] == true { "disabled" } else { "active" }, u["lastLogin"].as_str().filter(|s| !s.is_empty()).unwrap_or("never")))?;
            }
            Ok(())
        }
        "add-user" => {
            let (words, flags) = split(rest, &["role"], &[])?;
            let name = one(&words, "user name")?;
            let role = role_of(flags.get("role").and_then(|v| v.first()).ok_or("Say the role: --role admin, operator or viewer.")?)?;
            let pw = Zeroizing::new(password(&format!("Password for {name}"), true)?); // wiped when the command ends
            w.users_add(&name, &pw, role)?;
            say(out, format!("Added {name} ({}).", role.name()))
        }
        "set-password" => {
            let name = one(&split(rest, &[], &[])?.0, "user name")?;
            let pw = Zeroizing::new(password(&format!("New password for {name}"), true)?);
            w.users_set(&name, None, None, Some(pw.as_str()))?;
            say(out, format!("Changed the password of {name}."))
        }
        "set-role" => {
            let (words, _) = split(rest, &[], &[])?;
            let (name, role) = (one(&words, "user name")?, role_of(words.get(1).map(String::as_str).unwrap_or(""))?);
            w.users_set(&name, Some(role), None, None)?;
            say(out, format!("{name} is now {}.", role.name()))
        }
        "disable-user" | "enable-user" => {
            let name = one(&split(rest, &[], &[])?.0, "user name")?;
            w.users_set(&name, None, Some(cmd == "disable-user"), None)?;
            say(out, format!("{name} is {}.", if cmd == "disable-user" { "disabled" } else { "enabled" }))
        }
        "delete-user" => {
            let name = one(&split(rest, &[], &[])?.0, "user name")?;
            w.users_delete(&name)?;
            say(out, format!("Deleted {name}."))
        }
        "enable" | "disable" => {
            let (_, flags) = split(rest, &["bind", "port", "allow"], &["open"])?;
            let cur = w.status();
            let mut s = web::Settings { enabled: cmd == "enable", bind: cur["bind"].as_str().unwrap_or("127.0.0.1").into(), port: cur["port"].as_u64().unwrap_or(8443) as u16,
                open: cur["open"] == true, allow: cur["allow"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default() };
            if cmd == "enable" {
                if let Some(b) = flags.get("bind").and_then(|v| v.last()) { s.bind = b.clone(); }
                if let Some(p) = flags.get("port").and_then(|v| v.last()) { s.port = p.parse().map_err(|_| "The port must be a number from 1 to 65535.")?; }
                if let Some(a) = flags.get("allow") { s.allow = a.clone(); s.open = false; } // naming addresses means only those
                if flags.contains_key("open") { s.open = true; }
            }
            w.apply(&s, None)?;
            if cmd == "enable" {
                say(out, format!("The web interface is on: {}:{}. Run `smart-ssh-console --headless` (or open the desktop app) to serve it.", s.bind, s.port))?;
                say(out, "Check the certificate fingerprint on the first connection: `smart-ssh-console web fingerprint`.".into())
            } else {
                say(out, "The web interface is off.".into())
            }
        }
        "visibility" => {
            let mode = one(&split(rest, &[], &[])?.0, "setting (shared, own-desktop, own-admins or own-strict)")?;
            let m = crate::scope::Mode::parse(&mode)?;
            w.set_visibility(m)?;
            say(out, format!("Who sees which sessions and terminals: {}.", m.name()))
        }
        "fingerprint" => say(out, w.certificate_fingerprint()?),
        other => Err(format!("Unknown command {other:?}. Run `smart-ssh-console web help`.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sshclaude-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Run a command with a fixed password; returns (what it printed, or its error).
    fn go(d: &Path, line: &str) -> Result<String, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        let mut out = Vec::new();
        let mut pw = |_: &str, _: bool| Ok::<String, String>("a long test password".to_string());
        run(d, &args, &mut pw, &mut out).map(|_| String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_server_can_be_set_up_from_nothing_without_a_window() {
        let d = dir("setup");
        assert!(go(&d, "").unwrap().contains("--headless"), "no arguments: the usage");
        assert!(go(&d, "status").unwrap().contains("Web interface: off"));
        // you cannot turn it on without someone to sign in, and an address beyond this computer needs saying who may connect
        assert!(go(&d, "enable").unwrap_err().contains("admin user name and password"));
        assert!(go(&d, "add-user root").unwrap_err().contains("Say the role"));
        assert!(go(&d, "add-user root --role boss").unwrap_err().contains("admin, operator or viewer"));
        assert_eq!(go(&d, "add-user root --role admin").unwrap().trim(), "Added root (admin).");
        assert!(go(&d, "add-user op --role operator").unwrap().contains("operator"));
        assert!(go(&d, "enable --bind 0.0.0.0").unwrap_err().contains("Say who may connect"));
        assert!(go(&d, "enable --bind 0.0.0.0 --allow nonsense").unwrap_err().contains("not an address"));
        assert!(go(&d, "enable --port 99999").unwrap_err().contains("number from 1 to 65535"));
        assert!(go(&d, "enable --bogus").unwrap_err().contains("Unknown option"));
        let on = go(&d, "enable --bind 0.0.0.0 --port 9443 --allow 10.1.2.3 --allow 10.20.0.0/16").unwrap();
        assert!(on.contains("0.0.0.0:9443") && on.contains("--headless"), "{on}");
        let st = go(&d, "status").unwrap();
        assert!(st.contains("on (it is served when the app runs)") && st.contains("0.0.0.0:9443") && st.contains("10.1.2.3, 10.20.0.0/16 (and this computer)") && st.contains("Users: 2"), "{st}");
        // the web.json it wrote is the one the app reads: the same code loads it
        let w = web::Web::new(d.clone(), Arc::new(Null));
        assert!(w.enabled() && w.users_list().as_array().unwrap().len() == 2);
        assert!(!std::fs::read_to_string(d.join("web.json")).unwrap().contains("a long test password"), "no password is stored");
        // flags not given keep what was set; naming addresses replaces the list; --open means every address
        go(&d, "enable --port 8444").unwrap();
        assert!(go(&d, "status").unwrap().contains("0.0.0.0:8444") && go(&d, "status").unwrap().contains("10.1.2.3, 10.20.0.0/16"));
        go(&d, "enable --open").unwrap();
        assert!(go(&d, "status").unwrap().contains("every address"));
        assert!(go(&d, "disable").unwrap().contains("off") && go(&d, "status").unwrap().contains("Web interface: off"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn users_are_managed_and_the_last_admin_is_protected() {
        let d = dir("users");
        go(&d, "add-user root --role admin").unwrap();
        go(&d, "add-user op --role operator").unwrap();
        assert!(go(&d, "users").unwrap().contains("op") && go(&d, "users").unwrap().contains("operator"));
        assert!(go(&d, "delete-user root").unwrap_err().contains("one enabled admin"));
        assert!(go(&d, "disable-user root").unwrap_err().contains("one enabled admin"));
        assert!(go(&d, "set-role root viewer").unwrap_err().contains("one enabled admin"));
        assert!(go(&d, "disable-user op").unwrap().contains("disabled") && go(&d, "users").unwrap().contains("disabled"));
        assert!(go(&d, "enable-user op").unwrap().contains("enabled"));
        assert!(go(&d, "set-role op admin").unwrap().contains("admin"));
        assert!(go(&d, "set-password op").unwrap().contains("Changed"));
        assert!(go(&d, "delete-user root").unwrap().contains("Deleted"), "with a second admin, the first can go");
        assert!(go(&d, "delete-user nobody").unwrap_err().contains("no such user"));
        assert!(go(&d, "add-user").unwrap_err().contains("Say which user name"));
        assert!(go(&d, "frobnicate").unwrap_err().contains("Unknown command"));
        // a password prompt that fails (different answers) stops the command and adds nobody
        let mut bad = |_: &str, _: bool| Err::<String, String>("The two passwords are different.".into());
        assert!(run(&d, &["add-user".into(), "x".into(), "--role".into(), "viewer".into()], &mut bad, &mut Vec::new()).is_err());
        assert!(!go(&d, "users").unwrap().contains("x "));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_command_line_will_not_edit_users_under_a_running_app_but_can_still_look() {
        let d = dir("lock");
        go(&d, "add-user root --role admin").unwrap();
        let running = lock::hold(&d).unwrap();
        for c in ["add-user x --role viewer", "set-password root", "enable", "disable", "delete-user root", "fingerprint"] {
            assert!(go(&d, c).unwrap_err().contains("is running"), "{c}");
        }
        assert!(go(&d, "status").is_ok() && go(&d, "users").is_ok(), "looking is fine");
        drop(running);
        assert!(go(&d, "add-user x --role viewer").is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_certificate_fingerprint_is_made_on_demand_and_stays_the_same() {
        let d = dir("fp");
        let a = go(&d, "fingerprint").unwrap();
        assert_eq!(a.trim().len(), 95, "32 bytes as AA:BB:..: {a}");
        assert_eq!(go(&d, "fingerprint").unwrap(), a, "the same certificate is kept");
        assert!(go(&d, "status").unwrap().contains(a.trim()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_settings_folder_follows_the_variable() {
        assert!(config_dir().to_string_lossy().contains("dev.smartsshconsole.poc") || std::env::var("SSH_CLAUDE_CONFIG_DIR").is_ok());
        assert!(default_dir().to_string_lossy().ends_with("dev.smartsshconsole.poc"));
    }
}
