// Remembered SSH host keys, so a device that answers later with a different key (a fake, or a man in the middle) is refused
// before any password is sent.
//
// The first connection to a host:port saves its key's SHA-256 fingerprint ("trust on first use", like OpenSSH's
// StrictHostKeyChecking=accept-new). Every later connection must present the same key. The file is known_hosts.json in the
// settings folder: {"10.1.1.1:22": "SHA256:..."}. A damaged file refuses the connection instead of being started over, because
// starting over would silently forget every key.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Reading, changing and writing the file is one step: sessions that open together (NetBox sync, "open all") would otherwise each read the
/// old file and the last write would drop the other's new key, so that host would be trusted as new again on its next connection.
static FILE: Mutex<()> = Mutex::new(());

/// Where the keys are kept and which entry this connection is. A session without one does no checking.
#[derive(Clone)]
pub struct HostKeys {
    pub file: PathBuf,
    pub id: String,
}

pub fn id(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim().to_lowercase())
}

fn load(file: &Path) -> Result<BTreeMap<String, String>, String> {
    match std::fs::read(file) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| format!("{} is damaged. Fix or delete it, then connect again.", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!("Cannot read {}: {e}", file.display())),
    }
}

fn save(file: &Path, m: &BTreeMap<String, String>) -> Result<(), String> {
    crate::vault::write_atomic(file, &serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?)
}

/// Accept `fp` for `id` if it is the saved key, or save it if this host has none yet. The error says what changed. The text
/// "host key has changed" is matched by the window to offer replacing the saved key, so keep it.
pub fn check(file: &Path, id: &str, fp: &str) -> Result<(), String> {
    let _one_at_a_time = FILE.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = load(file)?;
    match m.get(id) {
        Some(old) if old == fp => Ok(()),
        Some(old) => Err(format!(
            "The host key has changed for {id}, so the connection was refused before any password was sent.\nSaved: {old}\nNow:   {fp}\nIf the device was replaced or reset, forget the saved key and connect again. If not, someone may be intercepting the connection."
        )),
        None => {
            m.insert(id.to_string(), fp.to_string());
            save(file, &m)
        }
    }
}

/// Forget a host's saved key, so the next connection saves whatever it presents. False if there was none.
pub fn forget(file: &Path, id: &str) -> Result<bool, String> {
    let _one_at_a_time = FILE.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = load(file)?;
    let had = m.remove(id).is_some();
    if had {
        save(file, &m)?;
    }
    Ok(had)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshclaude-hostkeys-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("known_hosts.json")
    }

    #[test]
    fn first_key_is_saved_the_same_key_passes_and_a_different_one_is_refused() {
        let f = temp("tofu");
        let i = id(" 10.1.1.1 ", 22);
        assert_eq!(i, "10.1.1.1:22");
        check(&f, &i, "SHA256:aaa").unwrap();
        check(&f, &i, "SHA256:aaa").unwrap();
        let e = check(&f, &i, "SHA256:bbb").unwrap_err();
        assert!(e.contains("host key has changed") && e.contains("SHA256:aaa") && e.contains("SHA256:bbb"), "{e}");
        check(&f, &id("10.1.1.2", 22), "SHA256:bbb").unwrap(); // another host, or another port, is its own entry
        check(&f, &id("10.1.1.1", 2222), "SHA256:bbb").unwrap();
    }

    #[test]
    fn forgetting_lets_the_new_key_in() {
        let f = temp("forget");
        let i = id("sw1", 22);
        assert!(!forget(&f, &i).unwrap());
        check(&f, &i, "SHA256:aaa").unwrap();
        assert!(forget(&f, &i).unwrap());
        check(&f, &i, "SHA256:bbb").unwrap();
        assert!(check(&f, &i, "SHA256:aaa").is_err());
    }

    #[test]
    fn a_damaged_file_refuses_instead_of_forgetting_every_key() {
        let f = temp("damaged");
        std::fs::write(&f, b"not json").unwrap();
        assert!(check(&f, "h:22", "SHA256:aaa").unwrap_err().contains("damaged"));
        assert_eq!(std::fs::read(&f).unwrap(), b"not json", "the file is left alone");
    }
}
