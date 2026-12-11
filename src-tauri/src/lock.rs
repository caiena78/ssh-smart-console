// One running copy of the app per settings folder. The running app holds an exclusive lock on app.lock for as long as it lives (the
// operating system drops it if the program dies), so the command-line setup (cli.rs) can tell that the app is running and refuse to edit
// the web users underneath it, and two headless servers cannot share one configuration.
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::Path;

/// Held while the app runs. Dropping it releases the lock.
pub struct Guard(#[allow(dead_code)] File);

fn open(dir: &Path) -> Result<File, String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700); // the settings folder holds the vault, logs and AI tokens: owner only (an existing folder is left as it is)
    b.create(dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("app.lock")).map_err(|e| format!("Could not open the lock file: {e}"))
}

/// Take the lock for this settings folder, or say that another copy has it.
pub fn hold(dir: &Path) -> Result<Guard, String> {
    let mut f = open(dir)?;
    match f.try_lock() {
        Ok(()) => {
            let _ = f.set_len(0);
            let _ = write!(f, "{}", std::process::id()); // for a person looking at the file
            Ok(Guard(f))
        }
        Err(TryLockError::WouldBlock) => Err("Another copy of the app is already running with this configuration.".into()),
        Err(TryLockError::Error(e)) => Err(format!("Could not lock the settings folder: {e}")),
    }
}

/// Is a copy of the app running with this settings folder? (Only the test uses it now: the command-line setup holds the lock instead.)
#[cfg(test)]
fn held_by_other(dir: &Path) -> bool {
    let Ok(f) = open(dir) else { return false };
    match f.try_lock() {
        Ok(()) => { let _ = f.unlock(); false }
        Err(TryLockError::WouldBlock) => true,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_copy_holds_a_settings_folder_and_others_can_tell() {
        let d = std::env::temp_dir().join(format!("sshclaude-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(!held_by_other(&d), "nothing running, and the folder is made when asked");
        let g = hold(&d).unwrap();
        assert!(held_by_other(&d), "a running copy is seen");
        assert!(hold(&d).err().unwrap().contains("already running"));
        #[cfg(unix)] // Windows does not let a second handle read a locked file
        assert_eq!(std::fs::read_to_string(d.join("app.lock")).unwrap(), std::process::id().to_string());
        drop(g);
        assert!(!held_by_other(&d), "the lock goes with the program");
        assert!(hold(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
