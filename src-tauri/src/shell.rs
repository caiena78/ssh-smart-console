// Which shell a terminal runs on each OS, and how to start a command inside it.
use portable_pty::CommandBuilder;
use std::collections::HashSet;
use std::path::Path;

/// The system's default interactive shell: PowerShell on Windows.
#[cfg(windows)]
pub fn default_shell() -> String {
    "powershell.exe".into()
}

/// The system's default interactive shell: $SHELL on macOS and Linux. A GUI launch may not set it,
/// so fall back to what each OS ships (zsh on macOS, sh on Linux).
#[cfg(not(windows))]
pub fn default_shell() -> String {
    std::env::var("SHELL").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        if cfg!(target_os = "macos") { "/bin/zsh".into() } else { "/bin/sh".into() }
    })
}

/// "C:\...\powershell.exe" -> "powershell", "/bin/zsh" -> "zsh".
pub fn shell_name(path: &str) -> String {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path).to_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// Quote `s` as one literal argument in the given shell's own syntax.
pub fn quote(shell: &str, s: &str) -> String {
    match shell_name(shell).as_str() {
        // PowerShell also ends a '...' string at the typographic quotes ‘ ’ ‚ ‛ (a folder like O’Brien), so those are doubled too
        "powershell" | "pwsh" => format!("'{}'", s.chars().flat_map(|c| if "'‘’‚‛".contains(c) { vec![c, c] } else { vec![c] }).collect::<String>()),
        // shortcut: a `%NAME%` inside the path is still expanded by cmd; Windows paths with `%` are rare, quote it if one turns up
        "cmd" => format!("\"{s}\""),
        "fish" => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")), // fish reads \\ and \' inside '...'
        _ => format!("'{}'", s.replace('\'', "'\\''")), // bash, zsh, sh, ...
    }
}

/// Start `shell`; with a non-empty `command`, run it and stay at the shell prompt afterwards
/// (like a VS Code terminal task). Each shell family takes its command differently.
pub fn build_command(shell: &str, command: &str) -> CommandBuilder {
    let mut cmd = CommandBuilder::new(shell);
    let command = command.trim();
    match shell_name(shell).as_str() {
        "powershell" | "pwsh" => {
            cmd.arg("-NoLogo");
            if !command.is_empty() {
                cmd.args(["-NoExit", "-Command", command]);
            }
        }
        "cmd" => {
            if !command.is_empty() {
                // portable-pty writes a `"` inside an argument as `\"`, which cmd does not understand. So cmd gets its quotes from a
                // variable it expands while reading the line; /s strips only the outer quotes portable-pty adds.
                cmd.env("SSH_CLAUDE_Q", "\"");
                cmd.args(["/s", "/k", &command.replace('"', "%SSH_CLAUDE_Q%")]);
            }
        }
        _ => {
            // POSIX-style shells. macOS terminals start login shells, and an app launched from the Dock
            // otherwise has a bare PATH that cannot find tools like claude.
            let login: &[&str] = if cfg!(target_os = "macos") { &["-l"] } else { &[] };
            cmd.args(login);
            if !command.is_empty() {
                let again = format!("exec {} {}", quote(shell, shell), login.join(" "));
                // -i as well: with -c a login shell skips ~/.zshrc, where claude's folder is usually added to PATH.
                if cfg!(target_os = "macos") { cmd.arg("-i"); }
                // a new line, not `;`: a command ending in `&` or a `# comment` would otherwise break or swallow the exec
                cmd.args(["-c", &format!("{command}\n{again}")]);
            }
        }
    }
    cmd
}

#[cfg(windows)]
fn find_in_path(exe: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(exe)).find(|p| p.is_file()).map(|p| p.display().to_string())
}

/// Shells installed on this machine, for the terminal menu and settings.
pub fn list_shells() -> Vec<String> {
    let mut out: Vec<String> = vec![];
    #[cfg(windows)]
    {
        for exe in ["powershell.exe", "pwsh.exe", "cmd.exe"] {
            out.extend(find_in_path(exe));
        }
        let git_bash = r"C:\Program Files\Git\bin\bash.exe";
        if Path::new(git_bash).is_file() {
            out.push(git_bash.into());
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/shells") {
            for line in text.lines().map(str::trim) {
                if line.starts_with('/') && !line.ends_with("nologin") && !line.ends_with("/false") && Path::new(line).is_file() {
                    out.push(line.into());
                }
            }
        }
    }
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert(p.to_lowercase()));
    out
}

/// Put `dir` first on the PATH the shell starts with, so a program there (sshctl) runs by name in PowerShell, cmd, bash and zsh.
pub fn put_on_path(cmd: &mut CommandBuilder, dir: &std::path::Path) {
    let current = cmd.get_env("PATH").map(|v| v.to_os_string()).or_else(|| std::env::var_os("PATH")).unwrap_or_default();
    let mut paths = vec![dir.to_path_buf()];
    paths.extend(std::env::split_paths(&current));
    if let Ok(joined) = std::env::join_paths(paths) {
        cmd.env("PATH", joined);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(shell_name("/bin/zsh"), "zsh");
        assert_eq!(shell_name(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"), "powershell");
        assert_eq!(shell_name("pwsh"), "pwsh");
        assert_eq!(shell_name("CMD.EXE"), "cmd");
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("pwsh", "it's"), "'it''s'");
        assert_eq!(quote("/bin/bash", "it's"), "'it'\\''s'");
        assert_eq!(quote("cmd.exe", "a b"), "\"a b\"");
        assert_eq!(quote("powershell.exe", "O’Brien‘s"), "'O’’Brien‘‘s'", "typographic quotes also end a PowerShell string");
        assert_eq!(quote("/usr/bin/fish", r"a\'b\"), r"'a\\\'b\\'");
    }

    #[test]
    fn commands() {
        let argv = |s: &str, c: &str| -> Vec<String> {
            build_command(s, c).get_argv().iter().map(|a| a.to_string_lossy().into_owned()).collect()
        };
        assert_eq!(argv("pwsh", ""), ["pwsh", "-NoLogo"]);
        assert_eq!(argv("powershell.exe", "claude x"), ["powershell.exe", "-NoLogo", "-NoExit", "-Command", "claude x"]);
        assert_eq!(argv("cmd.exe", "dir"), ["cmd.exe", "/s", "/k", "dir"]);
        assert_eq!(argv("cmd.exe", r#"x "a b""#), ["cmd.exe", "/s", "/k", "x %SSH_CLAUDE_Q%a b%SSH_CLAUDE_Q%"]);
        let z = argv("/bin/zsh", "claude x &");
        assert!(z.contains(&"-c".to_string()), "{z:?}");
        assert!(z.last().unwrap().starts_with("claude x &\nexec '/bin/zsh'"), "{z:?}");
        assert_eq!(argv("/bin/zsh", "").len(), if cfg!(target_os = "macos") { 2 } else { 1 });
    }

    /// A real terminal of each Windows shell finds a program in the folder we put on PATH, by its bare name.
    #[cfg(windows)]
    #[test]
    fn a_program_in_the_added_folder_runs_by_name_in_powershell_and_cmd() {
        use portable_pty::{native_pty_system, PtySize};
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("ssh-claude-path-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sshctl.cmd"), "@echo FOUND-%RANDOM%-SSHCTL
").unwrap();
        for shell in ["powershell.exe", "cmd.exe"] {
            let pair = native_pty_system().openpty(PtySize { rows: 24, cols: 100, pixel_width: 0, pixel_height: 0 }).unwrap();
            let mut cmd = build_command(shell, "sshctl");
            put_on_path(&mut cmd, &dir);
            let mut child = pair.slave.spawn_command(cmd).unwrap();
            let mut reader = pair.master.try_clone_reader().unwrap();
            let mut writer = pair.master.take_writer().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || { let mut b = [0u8; 4096]; while let Ok(n) = reader.read(&mut b) { if n == 0 || tx.send(String::from_utf8_lossy(&b[..n]).into_owned()).is_err() { break; } } });
            let (mut seen, end) = (String::new(), std::time::Instant::now() + std::time::Duration::from_secs(20));
            while !seen.contains("-SSHCTL") && std::time::Instant::now() < end {
                if let Ok(c) = rx.recv_timeout(std::time::Duration::from_millis(500)) {
                    if c.contains("[6n") { let _ = writer.write_all(b"[1;1R"); } // the terminal answers the cursor-position query, as xterm.js does
                    seen.push_str(&c);
                }
            }
            let _ = child.kill();
            assert!(seen.contains("FOUND-"), "{shell} did not find sshctl by name; it printed: {seen:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A program started from cmd gets a quoted path with a space as one argument (no `\"`), and `%NAME%` typed by the user still expands.
    #[cfg(windows)]
    #[test]
    fn cmd_passes_a_quoted_path_as_one_argument() {
        use portable_pty::{native_pty_system, PtySize};
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("ssh-claude-cmdq-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let show = dir.join("show.cmd");
        std::fs::write(&show, "@echo GOT-[%~1]-[%~2]-END\r\n").unwrap();
        let pair = native_pty_system().openpty(PtySize { rows: 24, cols: 200, pixel_width: 0, pixel_height: 0 }).unwrap();
        let line = format!("{} {} %USERNAME%", quote("cmd.exe", &show.display().to_string()), quote("cmd.exe", r"C:\a b\x.json"));
        let mut cmd = build_command("cmd.exe", &line);
        cmd.env("USERNAME", "uu");
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let mut b = [0u8; 4096]; while let Ok(n) = reader.read(&mut b) { if n == 0 || tx.send(String::from_utf8_lossy(&b[..n]).into_owned()).is_err() { break; } } });
        let (mut seen, end) = (String::new(), std::time::Instant::now() + std::time::Duration::from_secs(20));
        while !seen.contains("-END") && std::time::Instant::now() < end {
            if let Ok(c) = rx.recv_timeout(std::time::Duration::from_millis(500)) {
                if c.contains("[6n") { let _ = writer.write_all(b"\x1b[1;1R"); }
                seen.push_str(&c);
            }
        }
        let _ = child.kill();
        let _ = std::fs::remove_dir_all(dir);
        assert!(seen.contains(r"GOT-[C:\a b\x.json]-[uu]-END"), "cmd printed: {seen:?}");
    }

    #[test]
    fn default_is_something() {
        assert!(!default_shell().is_empty());
    }
}
