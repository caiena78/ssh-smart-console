// The commands for secrets: the HashiCorp Vault sign-in, filling in {{secret:...}} placeholders, and the local copies kept in the vault.
// (The HashiCorp client is hashicorp.rs; the placeholders themselves are secrets.rs.)
use crate::*;

// ---------- HashiCorp Vault and secret placeholders (see secrets.rs) ----------

/// A secret by path: HashiCorp Vault if signed in and reachable, else the copy in the local vault.
pub fn secret_doc(hc: &Mutex<Option<hashicorp::HcSession>>, vault: &Mutex<Option<vault::Unlocked>>, kv: &str, path: &str) -> Result<(Value, secrets::Source), String> {
    if !secrets::valid_path(path) {
        return Err(format!("{path:?} is not a valid secret path."));
    }
    // a variable typed into the local vault is the user's own value: HashiCorp does not shadow it
    if let Some(v) = vault.lock().unwrap().as_ref() {
        if let Some(x) = v.content.variables.iter().find(|x| x.path == path && x.synced == "manual") {
            return Ok((serde_json::from_str(&x.data).map_err(|e| format!("The local copy of {path} is damaged: {e}"))?,
                       secrets::Source { path: path.into(), from: "local".into(), synced: x.synced.clone() }));
        }
    }
    let session = hc.lock().unwrap().as_ref().filter(|s| s.valid()).cloned();
    // the chain: HashiCorp (built in), then the helper programs in <settings>/providers in name order, then the local vault copy below
    let mut chain = vec![provider::hashicorp(session, kv)];
    chain.extend(provider::load(&cli::config_dir()));
    let why = match provider::read_any(&chain, path) {
        Some(Ok((d, name))) => return Ok((d, secrets::Source { path: path.into(), from: name, synced: String::new() })),
        Some(Err(e)) => e,
        None => String::new(),
    };
    let guard = vault.lock().unwrap();
    match guard.as_ref() {
        None => Err(format!("{why} The local vault is locked, so its copy cannot be used either.")),
        Some(v) => match v.content.variables.iter().find(|x| x.path == path) {
            Some(x) => Ok((serde_json::from_str(&x.data).map_err(|e| format!("The local copy of {path} is damaged: {e}"))?,
                           secrets::Source { path: path.into(), from: "local".into(), synced: x.synced.clone() })),
            None => Err(format!("{why} The local vault has no copy of {path}.")),
        },
    }
}

/// The field patterns the local vault marks secret for `path` (empty if locked or none).
pub fn vault_secret_fields(vault: &Mutex<Option<vault::Unlocked>>, path: &str) -> Vec<String> {
    vault.lock().unwrap().as_ref().and_then(|v| v.content.variables.iter().find(|x| x.path == path).map(|x| x.secret.clone())).unwrap_or_default()
}

/// Non-secret defaults for the settings window, from the environment.
#[tauri::command]
pub fn hc_defaults() -> Value {
    let get = |k: &str| std::env::var(k).unwrap_or_default();
    json!({"addr": get("VAULT_ADDR"), "namespace": get("VAULT_NAMESPACE"), "kv": Some(get("VAULT_MOUNT")).filter(|m| !m.is_empty()).unwrap_or_else(|| "secret".into()), "path": get("VAULT_PATH")})
}

pub fn hc_state(st: &App) -> Value {
    match st.hc.lock().unwrap().as_ref().filter(|s| s.valid()) {
        Some(s) => json!({"signedIn": true, "who": s.who, "addr": s.addr, "minutesLeft": s.minutes_left()}),
        None => json!({"signedIn": false}),
    }
}

#[tauri::command]
pub fn hc_status(st: State<App>) -> Value {
    hc_state(&st)
}

/// Keep the new sign-in; the one it replaces is revoked, as Sign out would (unless it is the same token).
fn signed_in(hc: &Mutex<Option<hashicorp::HcSession>>, s: hashicorp::HcSession) {
    let old = hc.lock().unwrap().replace(s.clone());
    if let Some(o) = old.filter(|o| !o.same_token(&s)) {
        hashicorp::revoke(&o);
    }
}

/// Sign in with the vault CLI (OIDC) in a private browser window. Waits for the user to finish.
#[tauri::command]
pub async fn hc_login(st: State<'_, App>, addr: String, namespace: String, mount: String, role: String, browser: String) -> Result<Value, String> {
    let hc = st.hc.clone();
    tauri::async_runtime::spawn_blocking(move || hashicorp::login(&addr, &namespace, &mount, &role, &browser).map(|s| signed_in(&hc, s))).await.map_err(|e| e.to_string())??;
    Ok(hc_state(&st))
}

/// Use the login the user made with `vault login` in a terminal.
#[tauri::command]
pub async fn hc_use_cli(st: State<'_, App>, addr: String, namespace: String) -> Result<Value, String> {
    let hc = st.hc.clone();
    tauri::async_runtime::spawn_blocking(move || hashicorp::use_cli_login(&addr, &namespace).map(|s| signed_in(&hc, s))).await.map_err(|e| e.to_string())??;
    Ok(hc_state(&st))
}

#[tauri::command]
pub async fn hc_logout(st: State<'_, App>) -> Result<(), String> {
    let old = st.hc.lock().unwrap().take();
    if let Some(s) = old {
        let _ = tauri::async_runtime::spawn_blocking(move || hashicorp::revoke(&s)).await;
    }
    Ok(())
}

/// Fill the {{secret:...}} placeholders in text the user is about to paste. The values go to the terminal and nowhere else:
/// they are also remembered so the AI never reads them back off the screen.
#[tauri::command]
pub async fn secret_resolve(st: State<'_, App>, text: String, allowed: Vec<String>, kv: String) -> Result<Value, String> {
    let (hc, vault, hub, typed) = (st.hc.clone(), st.vault.clone(), st.hub.clone(), st.typed.clone());
    let r = tauri::async_runtime::spawn_blocking(move || secrets::resolve(&text, &allowed, &mut |p| match p.strip_prefix("ask/") {
        Some(id) => typed.lock().unwrap().get(id).map(|d| (d, secrets::Source { path: p.into(), from: "typed".into(), synced: String::new() }))
            .ok_or_else(|| "What you typed in for this has expired. Run the plugin again.".to_string()),
        None => secret_doc(&hc, &vault, &kv, p),
    })).await.map_err(|e| e.to_string())??;
    hub.add_secrets(r.values.clone());
    Ok(json!({"text": r.text, "sources": r.sources.iter().map(|s| json!({"path": s.path, "from": s.from, "synced": s.synced})).collect::<Vec<_>>()}))
}

/// The local copies: path, the top-level names inside, when copied. Never the values.
#[tauri::command]
pub fn secret_list(st: State<App>) -> Result<Value, String> {
    with_vault(&st, |v| Ok(Value::Array(v.content.variables.iter().map(|x| {
        let keys: Vec<String> = serde_json::from_str::<Value>(&x.data).ok().and_then(|d| d.as_object().map(|o| o.keys().cloned().collect())).unwrap_or_default();
        json!({"path": x.path, "keys": keys, "synced": x.synced, "secret": x.secret})
    }).collect())))
}

/// Add or replace a local copy from JSON typed in by the user.
#[tauri::command]
pub fn secret_set(st: State<App>, path: String, json: String, secret: Option<Vec<String>>) -> Result<(), String> {
    let secret: Vec<String> = secret.unwrap_or_default().into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if secret.iter().any(|s| s.len() > 200 || !s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-*".contains(c))) {
        return Err("A secret field pattern may use letters, digits and _ . - *, for example *.users.*.auth_pass.".into());
    }
    let path = path.trim().to_string();
    if !secrets::valid_path(&path) {
        return Err("The path may use letters, digits and _ . - with / between parts, for example team/service.".into());
    }
    if json.len() > 200_000 || !serde_json::from_str::<Value>(&json).is_ok_and(|v| v.is_object()) {
        return Err("The contents must be one JSON object, such as {\"users\": [...]}.".into());
    }
    with_vault(&st, |v| {
        let item = vault::Variable { path: path.clone(), data: json.clone(), synced: "manual".into(), secret: secret.clone() };
        match v.content.variables.iter_mut().find(|x| x.path == path) { Some(x) => *x = item, None => v.content.variables.push(item) }
        v.save()
    })
}

#[tauri::command]
pub fn secret_delete(st: State<App>, path: String) -> Result<(), String> {
    with_vault(&st, |v| {
        let before = v.content.variables.len();
        v.content.variables.retain(|x| x.path != path);
        if v.content.variables.len() == before { return Err("There is no such copy.".into()); }
        v.save()
    })
}

/// Copy secrets from HashiCorp Vault into the local vault (while the network is up) so they can be used when it is not.
#[tauri::command]
pub async fn secret_sync(st: State<'_, App>, kv: String, paths: Vec<String>) -> Result<String, String> {
    if paths.is_empty() {
        return Err("Add the paths under \"Allowed paths\" in the HashiCorp Vault settings first.".into());
    }
    let hc = st.hc.clone();
    let docs = tauri::async_runtime::spawn_blocking(move || {
        let s = hc.lock().unwrap().as_ref().filter(|s| s.valid()).cloned().ok_or("Sign in to HashiCorp Vault first.")?;
        paths.iter().map(|p| hashicorp::kv_read(&s, &kv, p).map(|d| (p.clone(), d))).collect::<Result<Vec<_>, String>>()
    }).await.map_err(|e| e.to_string())??;
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let mut copied = 0;
    with_vault(&st, |v| {
        for (p, d) in &docs {
            let old = v.content.variables.iter_mut().find(|x| &x.path == p);
            if old.as_ref().is_some_and(|x| x.synced == "manual") { continue; } // never overwrite what the user typed in
            copied += 1;
            match old { Some(x) => { x.data = d.to_string(); x.synced = now.clone(); } // keeps the vault's secret flags
                        None => v.content.variables.push(vault::Variable { path: p.clone(), data: d.to_string(), synced: now.clone(), secret: vec![] }) }
        }
        v.save()
    })?;
    Ok(format!("Copied {copied} secret{} into the local vault; {} you typed in {} left alone.", if copied == 1 { "" } else { "s" },
        docs.len() - copied, if docs.len() - copied == 1 { "was" } else { "were" }))
}

/// The layout (names and types, no values) of the secrets at `paths`, for an AI the user has just let look.
#[tauri::command]
pub async fn secret_layout(st: State<'_, App>, kv: String, paths: Vec<String>) -> Result<Value, String> {
    let (hc, vault) = (st.hc.clone(), st.vault.clone());
    tauri::async_runtime::spawn_blocking(move || {
        Ok(Value::Object(paths.iter().map(|p| (p.clone(), match secret_doc(&hc, &vault, &kv, p) {
            Ok((d, _)) => secrets::layout(&d),
            Err(e) => json!({"error": e}),
        })).collect()))
    }).await.map_err(|e| e.to_string())?
}

