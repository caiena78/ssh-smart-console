// The instructions Claude gets when the app starts it (passed with --append-system-prompt-file).
// They live in an ordinary file the user can edit: `prompt.md` in the config folder, or any file the user picks.
// The built-in text is only used to create that file the first time and for "Reset"; an existing file is never overwritten
// except by Reset, which keeps the old copy as `<name>.bak`.
use std::path::{Path, PathBuf};

pub const FILE: &str = "prompt.md";

/// The file in use: the chosen path, or `prompt.md` in the config folder.
pub fn wanted(config_dir: &Path, chosen: Option<&str>) -> PathBuf {
    match chosen.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => config_dir.join(FILE),
    }
}

/// Create the file with the built-in text if it does not exist. Never touches an existing file.
pub fn ensure(path: &Path, builtin: &str) -> std::io::Result<()> {
    if path.is_file() {
        return Ok(());
    }
    if path.is_dir() {
        return Err(std::io::Error::other("that is a folder, not a file"));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, builtin)
}

/// The file to hand to Claude. If the chosen one cannot be created or read, falls back to the default and says why.
pub fn resolve(config_dir: &Path, chosen: Option<&str>, builtin: &str) -> (PathBuf, Option<String>) {
    let path = wanted(config_dir, chosen);
    let problem = match ensure(&path, builtin).and_then(|_| std::fs::read(&path).map(|_| ())) {
        Ok(()) => return (path, None),
        Err(e) => format!("Could not use the prompt file {}: {e}. Using the default one instead.", path.display()),
    };
    let default = config_dir.join(FILE);
    let _ = ensure(&default, builtin);
    (default, Some(problem))
}

/// Put the built-in text back. The file as it was is kept as `<name>.bak`.
pub fn reset(path: &Path, builtin: &str) -> std::io::Result<()> {
    if path.is_file() {
        let mut bak = path.as_os_str().to_owned();
        bak.push(".bak");
        std::fs::copy(path, PathBuf::from(bak))?;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    // via a temp file and rename, so a crash mid-write cannot leave a truncated prompt
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    { use std::io::Write; let mut f = std::fs::File::create(&tmp)?; f.write_all(builtin.as_bytes())?; f.sync_all()?; }
    std::fs::rename(&tmp, path).inspect_err(|_| { let _ = std::fs::remove_file(&tmp); })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ssh-claude-prompt-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_default_file_is_created_once_and_then_left_alone() {
        let d = tmp("default");
        let (p, problem) = resolve(&d, None, "built-in");
        assert_eq!((p.clone(), problem), (d.join("prompt.md"), None));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "built-in");
        std::fs::write(&p, "my own words").unwrap();
        resolve(&d, None, "built-in");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "my own words", "an edited file is never overwritten");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_chosen_location_is_used_and_created_with_its_folders() {
        let d = tmp("chosen");
        let want = d.join("sub").join("notes.txt");
        let (p, problem) = resolve(&d, Some(&format!("  {}  ", want.display())), "built-in");
        assert_eq!((p, problem), (want.clone(), None));
        assert!(want.is_file());
        assert!(!d.join("prompt.md").exists(), "the default is not created when another file is chosen");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unusable_choice_falls_back_to_the_default_and_says_so() {
        let d = tmp("bad");
        let (p, problem) = resolve(&d, Some(d.to_str().unwrap()), "built-in"); // a folder, not a file
        assert_eq!(p, d.join("prompt.md"));
        assert!(problem.unwrap().contains("Using the default one"));
        assert!(p.is_file());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reset_restores_the_built_in_text_and_keeps_a_backup() {
        let d = tmp("reset");
        let p = d.join("prompt.md");
        std::fs::write(&p, "edited").unwrap();
        reset(&p, "built-in").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "built-in");
        assert_eq!(std::fs::read_to_string(d.join("prompt.md.bak")).unwrap(), "edited");
        assert!(!d.join("prompt.md.tmp").exists(), "written through a temp file that is renamed into place");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
