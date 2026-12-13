// The vault's commands: create, unlock, lock, change the password, the saved logins, the NetBox address and token, a backup, and
// the auto-lock. (The encrypted file itself is vault.rs.)
use crate::*;

/// Run `f` on the open vault, or fail with "locked". Counts as activity.
pub fn with_vault<T>(st: &App, f: impl FnOnce(&mut vault::Unlocked) -> Result<T, String>) -> Result<T, String> {
    let mut guard = st.vault.lock().unwrap();
    let v = guard.as_mut().ok_or("The vault is locked.")?;
    touch(st);
    f(v)
}

/// The console server port at the end of a typed username: ":port03" or "+port03" (case ignored), else "".
fn port_suffix(user: &str) -> &str {
    let Some(i) = user.rfind([':', '+']) else { return "" };
    let rest = &user[i + 1..];
    match rest.get(..4) {
        Some(p) if p.eq_ignore_ascii_case("port") && rest.len() > 4 && rest[4..].bytes().all(|b| b.is_ascii_digit()) => &user[i..],
        _ => "",
    }
}

/// Username and auth for a connection. A vault login, when chosen, overrides the typed username and password;
/// the secret never leaves this process.
pub fn resolve_login(st: &App, credential: &str, user: String, key: &str, password: String) -> Result<(String, ssh::Auth), String> {
    if credential.is_empty() {
        let auth = if key.is_empty() { ssh::Auth::Password(password) } else { ssh::Auth::Key { path: key.into(), passphrase: None } };
        return Ok((user, auth));
    }
    with_vault(st, |v| {
        let (name, auth) = login_from(&v.content, credential, key)?;
        // A console server port is chosen by the login "user+port03": the saved login supplies the user, the session keeps "+port03".
        Ok((format!("{name}{}", port_suffix(&user)), auth))
    })
}

/// What a vault login means for one connection. Sessions hold only the login's id, so this runs on every connect and
/// always sees the current username, password and passphrase: change the login once and every session using it follows.
pub fn login_from(content: &vault::Content, credential: &str, key: &str) -> Result<(String, ssh::Auth), String> {
    let c = content.credentials.iter().find(|c| c.id == credential).ok_or("That login is no longer in the vault.")?;
    let auth = if key.is_empty() {
        ssh::Auth::Password(c.password.clone())
    } else {
        ssh::Auth::Key { path: key.into(), passphrase: Some(c.passphrase.clone()).filter(|p| !p.is_empty()) }
    };
    Ok((c.username.clone(), auth))
}

#[cfg(test)]
mod login_tests {
    use super::*;

    #[test]
    fn a_console_port_suffix_is_kept_and_nothing_else() {
        assert_eq!(port_suffix("chad:port01"), ":port01");
        assert_eq!(port_suffix("chad+PORT12"), "+PORT12");
        for none in ["chad", "chad:port", "chad:portx1", "a+b", "port01", "chad.aiena", "é"] {
            assert_eq!(port_suffix(none), "", "{none}");
        }
    }

    fn cred(id: &str, user: &str, pw: &str, pass: &str) -> vault::Credential {
        vault::Credential { id: id.into(), name: "n".into(), username: user.into(), password: pw.into(), passphrase: pass.into(), notes: String::new() }
    }
    fn content(creds: Vec<vault::Credential>) -> vault::Content {
        vault::Content { credentials: creds, netbox: None, variables: vec![] }
    }
    fn password(a: &ssh::Auth) -> Option<&str> {
        if let ssh::Auth::Password(p) = a { Some(p) } else { None }
    }

    #[test]
    fn a_login_gives_its_username_and_password() {
        let c = content(vec![cred("a", "netadmin", "pw-1", "")]);
        let (user, auth) = login_from(&c, "a", "").unwrap();
        assert_eq!((user.as_str(), password(&auth)), ("netadmin", Some("pw-1")));
    }

    #[test]
    fn changing_the_login_once_changes_what_every_session_using_it_gets() {
        let mut c = content(vec![cred("shared", "netadmin", "old-password", ""), cred("other", "someone", "x", "")]);
        // Two different sessions use the same login; neither stores the password.
        let before: Vec<_> = (0..2).map(|_| login_from(&c, "shared", "").unwrap()).collect();
        assert!(before.iter().all(|(u, a)| u == "netadmin" && password(a) == Some("old-password")));
        // The user edits the login in the vault.
        c.credentials[0].password = "new-password".into();
        c.credentials[0].username = "renamed-admin".into();
        let after: Vec<_> = (0..2).map(|_| login_from(&c, "shared", "").unwrap()).collect();
        assert!(after.iter().all(|(u, a)| u == "renamed-admin" && password(a) == Some("new-password")), "every session follows the edit");
        // A session using a different login is untouched.
        let (u, a) = login_from(&c, "other", "").unwrap();
        assert_eq!((u.as_str(), password(&a)), ("someone", Some("x")));
    }

    #[test]
    fn a_key_file_uses_the_passphrase_and_not_the_password() {
        let c = content(vec![cred("k", "u", "pw", "key-passphrase"), cred("k2", "u", "pw", "")]);
        match login_from(&c, "k", "/keys/id_ed25519").unwrap().1 {
            ssh::Auth::Key { path, passphrase } => assert_eq!((path.as_str(), passphrase.as_deref()), ("/keys/id_ed25519", Some("key-passphrase"))),
            _ => panic!("a key path must select key authentication"),
        }
        match login_from(&c, "k2", "/keys/id").unwrap().1 {
            ssh::Auth::Key { passphrase, .. } => assert_eq!(passphrase, None, "an empty passphrase means none"),
            _ => panic!(),
        }
    }

    #[test]
    fn a_deleted_login_is_reported_not_guessed() {
        let c = content(vec![cred("a", "u", "pw", "")]);
        assert_eq!(login_from(&c, "gone", "").err().as_deref(), Some("That login is no longer in the vault."));
    }
}

// ---------- vault ----------

#[tauri::command]
pub fn vault_status(app: tauri::AppHandle, st: State<App>) -> Result<Value, String> {
    Ok(json!({"exists": config_dir(&app)?.join("vault.json").exists(), "unlocked": st.vault.lock().unwrap().is_some()}))
}

pub const SHORT_PASSWORD: &str = "Use at least 10 characters. Four or five random words work well.";

// Async so the (deliberately slow) key derivation does not freeze the window.
#[tauri::command]
pub async fn vault_create(app: tauri::AppHandle, st: State<'_, App>, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    if password.chars().count() < 10 {
        return Err(SHORT_PASSWORD.into());
    }
    let v = vault::create(&config_dir(&app)?.join("vault.json"), &password, vault::DEFAULT_COST)?;
    touch(&st); // before storing it, so the auto-lock cannot take it in between
    *st.vault.lock().unwrap() = Some(v);
    Ok(())
}

#[tauri::command]
pub async fn vault_unlock(app: tauri::AppHandle, st: State<'_, App>, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    let v = vault::unlock(&config_dir(&app)?.join("vault.json"), &password)?;
    touch(&st);
    st.vault.lock().unwrap().get_or_insert(v); // already open (another window): keep that one, this copy may predate its last save
    Ok(())
}

// ---- Windows Hello / Touch ID. Desktop only: a browser cannot reach these.

#[tauri::command]
pub fn vault_bio_status(app: tauri::AppHandle) -> Result<Value, String> {
    Ok(json!({"kind": biometric::KIND, "available": biometric::available(), "enrolled": vault::has_bio(&config_dir(&app)?.join("vault.json"))}))
}

/// Turn it on. The vault must be open (you just typed the password). The person is asked twice: once to create the key, once to prove
/// that the same key comes back, so a setup that cannot work never replaces anything.
#[tauri::command]
pub async fn vault_bio_enable(st: State<'_, App>) -> Result<(), String> {
    let key = tokio::task::spawn_blocking(biometric::enroll).await.map_err(|e| e.to_string())??;
    if let Err(e) = with_vault(&st, |v| v.set_bio(Some(&key))) {
        let _ = with_vault(&st, |v| v.set_bio(None)); // a failed save left the sealed copy in memory
        biometric::forget(); // the vault locked (or the save failed) during the prompt: do not leave the new OS key enrolled
        return Err(e);
    }
    let again = tokio::task::spawn_blocking(biometric::fetch).await.map_err(|e| e.to_string())?;
    if again.as_ref().map(|k| vault::same(&k[..], &key[..])).unwrap_or(false) {
        return Ok(());
    }
    let _ = with_vault(&st, |v| v.set_bio(None));
    biometric::forget();
    Err(match again { Err(e) => e, Ok(_) => "This computer gave a different key the second time, so it cannot be used to unlock the vault.".into() })
}

#[tauri::command]
pub fn vault_bio_disable(st: State<App>) -> Result<(), String> {
    with_vault(&st, |v| v.set_bio(None))?;
    biometric::forget();
    Ok(())
}

#[tauri::command]
pub async fn vault_unlock_bio(app: tauri::AppHandle, st: State<'_, App>) -> Result<(), String> {
    let key = tokio::task::spawn_blocking(biometric::fetch).await.map_err(|e| e.to_string())??;
    let v = vault::unlock_with_key(&config_dir(&app)?.join("vault.json"), &key)?;
    touch(&st);
    st.vault.lock().unwrap().get_or_insert(v); // as in vault_unlock
    Ok(())
}

#[tauri::command]
pub fn vault_lock(app: tauri::AppHandle, st: State<App>) {
    if st.vault.lock().unwrap().take().is_some() { // dropping wipes the secrets
        emit_all(&app, "vault-locked", json!("manual")); // other windows show it locked too
    }
}

#[tauri::command]
pub async fn vault_change_password(app: tauri::AppHandle, st: State<'_, App>, old: String, new: String) -> Result<(), String> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    if new.chars().count() < 10 {
        return Err(SHORT_PASSWORD.into());
    }
    let path = config_dir(&app)?.join("vault.json");
    vault::unlock(&path, &old).map_err(|_| "The current password is wrong.".to_string())?;
    let had_bio = vault::has_bio(&path);
    with_vault(&st, |v| v.change_password(&new))?;
    if had_bio {
        biometric::forget(); // change_password turned the biometric copy off; drop the OS key too
    }
    Ok(())
}

/// The UI only ever sees names and usernames, never a password.
#[tauri::command]
pub fn vault_list(st: State<App>) -> Result<Vec<Value>, String> {
    with_vault(&st, |v| {
        Ok(v.content.credentials.iter().map(|c| json!({
            "id": c.id, "name": c.name, "username": c.username, "notes": c.notes,
            "hasPassword": !c.password.is_empty(), "hasPassphrase": !c.passphrase.is_empty(),
        })).collect())
    })
}

#[derive(serde::Deserialize)]
pub struct CredIn {
    id: Option<String>,
    name: String,
    username: String,
    password: Option<String>,   // None = keep the stored one
    passphrase: Option<String>, // None = keep the stored one
    #[serde(default)]
    notes: String,
}

#[tauri::command]
pub fn vault_save_credential(st: State<App>, cred: CredIn) -> Result<String, String> {
    if cred.name.trim().is_empty() || cred.username.trim().is_empty() {
        return Err("Enter a name and a username.".into());
    }
    with_vault(&st, |v| {
        let id = cred.id.clone().unwrap_or_else(vault::new_id);
        match v.content.credentials.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.name = cred.name.trim().into();
                c.username = cred.username.trim().into();
                if let Some(p) = cred.password { zeroize::Zeroize::zeroize(&mut c.password); c.password = p; } // wipe the old one first
                if let Some(p) = cred.passphrase { zeroize::Zeroize::zeroize(&mut c.passphrase); c.passphrase = p; }
                c.notes = cred.notes;
            }
            None => v.content.credentials.push(vault::Credential {
                id: id.clone(), name: cred.name.trim().into(), username: cred.username.trim().into(),
                password: cred.password.unwrap_or_default(), passphrase: cred.passphrase.unwrap_or_default(), notes: cred.notes,
            }),
        }
        v.save()?;
        Ok(id)
    })
}

#[tauri::command]
pub fn vault_delete_credential(st: State<App>, id: String) -> Result<(), String> {
    with_vault(&st, |v| {
        v.content.credentials.retain(|c| c.id != id);
        v.save()
    })
}

/// For the user's own "show" and "copy" buttons. Nothing the AI can call ever reaches this.
#[tauri::command]
pub fn vault_reveal(st: State<App>, id: String, field: String) -> Result<String, String> {
    with_vault(&st, |v| {
        let c = v.content.credentials.iter().find(|c| c.id == id).ok_or("That login is not in the vault.")?;
        match field.as_str() {
            "password" => Ok(c.password.clone()),
            "passphrase" => Ok(c.passphrase.clone()),
            _ => Err("Unknown field.".into()),
        }
    })
}

#[tauri::command]
pub fn vault_netbox_get(st: State<App>) -> Result<Value, String> {
    with_vault(&st, |v| {
        Ok(match &v.content.netbox {
            Some(n) => json!({"url": n.url, "hasToken": !n.token.is_empty()}),
            None => json!({"url": "", "hasToken": false}),
        })
    })
}

/// An empty URL removes the entry. `token` None keeps the stored token; the token is never sent back to the UI.
#[tauri::command]
pub fn vault_netbox_set(st: State<App>, url: String, token: Option<String>) -> Result<(), String> {
    with_vault(&st, |v| {
        let url = url.trim().trim_end_matches('/').to_string();
        if url.is_empty() {
            v.content.netbox = None;
        } else {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err("The NetBox address must start with https:// (http:// also works, but sends the token unencrypted).".into());
            }
            let old = v.content.netbox.take();
            let token = token.filter(|t| !t.is_empty()).or_else(|| old.as_ref().map(|n| n.token.clone())).unwrap_or_default();
            v.content.netbox = Some(vault::NetBox { url, token });
        }
        v.save()
    })
}

/// Copies the encrypted vault file (still encrypted) to a place the user picks.
#[tauri::command]
pub async fn vault_backup(app: tauri::AppHandle) -> Result<bool, String> {
    let source = config_dir(&app)?.join("vault.json");
    if !source.exists() {
        return Err("There is no vault to back up yet.".into());
    }
    let Some(file) = app.dialog().file().add_filter("Vault", &["json"]).set_file_name("ssh-claude-vault-backup.json").blocking_save_file() else {
        return Ok(false);
    };
    std::fs::copy(source, file.into_path().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub fn vault_set_idle(st: State<App>, minutes: u64) {
    st.idle_mins.store(if minutes == 0 { 0 } else { minutes.clamp(1, 240) }, Ordering::Relaxed); // 0 = never
}

/// The UI reports user activity (throttled), so a vault you are actively using does not auto-lock.
#[tauri::command]
pub fn vault_touch(st: State<App>) {
    touch(&st);
}

