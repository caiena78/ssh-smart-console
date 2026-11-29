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
        "powershell" | "pwsh" => format!("'{}'", s.replace('\'', "''")),
        "cmd" => format!("\"{s}\""),
        _ => format!("'{}'", s.replace('\'', "'\\''")), // bash, zsh, fish, sh, ...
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
                cmd.args(["/k", command]);
            }
        }
        _ => {
            // POSIX-style shells. macOS terminals start login shells, and an app launched from the Dock
            // otherwise has a bare PATH that cannot find tools like claude.
            let login: &[&str] = if cfg!(target_os = "macos") { &["-l"] } else { &[] };
            cmd.args(login);
            if !command.is_empty() {
                let again = format!("exec {} {}", quote(shell, shell), login.join(" "));
                cmd.args(["-c", &format!("{command}; {again}")]);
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
    }

    #[test]
    fn commands() {
        let argv = |s: &str, c: &str| -> Vec<String> {
            build_command(s, c).get_argv().iter().map(|a| a.to_string_lossy().into_owned()).collect()
        };
        assert_eq!(argv("pwsh", ""), ["pwsh", "-NoLogo"]);
        assert_eq!(argv("powershell.exe", "claude x"), ["powershell.exe", "-NoLogo", "-NoExit", "-Command", "claude x"]);
        assert_eq!(argv("cmd.exe", "dir"), ["cmd.exe", "/k", "dir"]);
        let z = argv("/bin/zsh", "claude x");
        assert!(z.contains(&"-c".to_string()), "{z:?}");
        assert!(z.last().unwrap().starts_with("claude x; exec '/bin/zsh'"), "{z:?}");
        assert_eq!(argv("/bin/zsh", "").len(), if cfg!(target_os = "macos") { 2 } else { 1 });
    }

    #[test]
    fn default_is_something() {
        assert!(!default_shell().is_empty());
    }
}
