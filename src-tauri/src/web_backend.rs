// The web interface's side of the app: what a signed-in web user may run (web_dispatch, by role), and the desktop-only settings of the web server.
#![allow(unused_imports)]
use super::*;

// ---------- the web interface (see web/): the same commands, behind a sign-in and a role check ----------

macro_rules! arg {
    ($a:expr, $k:literal) => {
        serde_json::from_value($a.get($k).cloned().unwrap_or(Value::Null)).map_err(|e| format!("Bad argument {}: {e}", $k))?
    };
}

pub fn jv<T: serde::Serialize>(v: T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

/// Run one command for a web client. web/roles.rs has already checked the caller's role against required_role(); a command named
/// there but missing here simply fails. Arguments use the names the page sends (camelCase, as the desktop window sends them).
/// Is this connection one of the saved sessions in `cfg` (the saved config)? The host, port, user, saved login and key file must all match.
/// A saved session that is SSH: not a serial console, telnet or raw TCP entry.
pub fn is_ssh(s: &Value) -> bool {
    !matches!(s["type"].as_str(), Some("serial" | "telnet" | "tcp"))
}

pub fn is_saved_session(cfg: &Value, cmd: &str, a: &Value) -> bool {
    let text = |v: &Value| match v { Value::String(s) => s.trim().to_string(), Value::Number(n) => n.to_string(), _ => String::new() };
    let port = |v: &Value| Some(text(v)).filter(|p| !p.is_empty()).unwrap_or_else(|| "22".into());
    cfg["sessions"].as_array().is_some_and(|list| list.iter().any(|s| {
        if cmd == "tcp_connect" { // the saved entry's type says telnet or raw, so a page cannot turn one into the other
            let kind = if a["telnet"] == true { "telnet" } else { "tcp" };
            return s["type"] == kind && !text(&a["host"]).is_empty() && text(&s["host"]) == text(&a["host"]) && text(&s["port"]) == text(&a["port"]);
        }
        if cmd == "serial_connect" {
            return s["type"] == "serial" && !text(&a["port"]).is_empty() && text(&s["port"]) == text(&a["port"]);
        }
        // the options must match too, or an operator could add their own jump host (or the agent) to a saved session
        // ...and only as an object: ssh_connect also reads an array, by position, which the lookups by name below would see as empty
        let opt = |v: &Value, k: &str| text(&v["opts"][k]);
        let same_opts = (a["opts"].is_null() || a["opts"].is_object()) && text(&s["jump"]) == opt(a, "jump") && (s["agent"] == true) == (a["opts"]["agent"] == true) && text(&s["forwards"]) == opt(a, "forwards") && text(&s["proxy"]) == opt(a, "proxy");
        is_ssh(s) && same_opts && !text(&a["host"]).is_empty() && text(&s["host"]) == text(&a["host"]) && port(&s["port"]) == port(&a["port"])
            && text(&s["user"]) == text(&a["user"]) && text(&s["credential"]) == text(&a["credential"]) && text(&s["key"]) == text(&a["key"])
    }))
}

/// An operator may only open sessions an admin has saved. Otherwise they could reach any address from this computer, with any saved login.
pub fn saved_session_allows(app: &tauri::AppHandle, cmd: &str, a: &Value) -> Result<(), String> {
    if is_saved_session(&config_load(app.clone())?, cmd, a) { Ok(()) } else { Err("Operators can only open sessions an admin has saved. Ask an admin to save this one.".into()) }
}

/// The HashiCorp Vault choices an admin saved (Vault → HashiCorp Vault...): the secret paths that may be filled in, and the KV mount.
/// A web user never supplies these: they come from config.json, the way the window reads them from its own settings.
pub fn hc_from_config(cfg: &Value) -> (Vec<String>, String) {
    let hc = &cfg["settings"]["hc"];
    let allowed = hc["allowed"].as_str().unwrap_or("").split(|c: char| c.is_whitespace() || c == ',')
        .map(|p| p.trim_matches('/').to_string()).filter(|p| !p.is_empty()).collect();
    let kv = hc["kv"].as_str().filter(|k| !k.is_empty()).unwrap_or("secret").to_string();
    (allowed, kv)
}

/// Logging a session to a file is an admin's choice (log_start is admin-only). An operator's connect may still ask for a log, but only in the
/// default log folder under a name made from the session's name: never a path of their own, which could overwrite any file the app can write.
pub fn operator_log(role: web::Role, log: Option<log::Opts>) -> Option<log::Opts> {
    log.map(|o| if role >= web::Role::Admin { o } else { log::Opts { file: String::new(), dir: String::new(), ..o } })
}

pub async fn web_dispatch(app: tauri::AppHandle, cmd: &str, a: Value, role: web::Role) -> Result<Value, String> {
    if matches!(cmd, "ssh_connect" | "serial_connect" | "tcp_connect") && role < web::Role::Admin {
        saved_session_allows(&app, cmd, &a)?;
    }
    let st = app.state::<App>();
    match cmd {
        "ssh_list" => jv(ssh_list(st)),
        "ssh_snapshot" => ssh_snapshot(st, arg!(a, "id")),
        "ssh_connect" => jv(ssh_connect(app.clone(), st, arg!(a, "name"), arg!(a, "host"), arg!(a, "port"), arg!(a, "user"), arg!(a, "key"), arg!(a, "password"),
            arg!(a, "credential"), arg!(a, "poff"), arg!(a, "pon"), arg!(a, "rows"), arg!(a, "cols"), operator_log(role, arg!(a, "log")), arg!(a, "opts")).await?),
        "serial_connect" => jv(serial_connect(app.clone(), st, arg!(a, "name"), arg!(a, "port"), arg!(a, "baud"), arg!(a, "dataBits"), arg!(a, "parity"), arg!(a, "stopBits"),
            arg!(a, "flow"), arg!(a, "poff"), arg!(a, "pon"), arg!(a, "rows"), arg!(a, "cols"), operator_log(role, arg!(a, "log"))).await?),
        "tcp_connect" => jv(tcp_connect(app.clone(), st, arg!(a, "name"), arg!(a, "host"), arg!(a, "port"), arg!(a, "telnet"), arg!(a, "poff"), arg!(a, "pon"),
            arg!(a, "rows"), arg!(a, "cols"), operator_log(role, arg!(a, "log")), arg!(a, "term")).await?),
        "serial_ports" => jv(serial_ports()),
        "serial_break" => jv(serial_break(st, arg!(a, "id")).await?),
        "ssh_write" => jv(ssh_write(st, arg!(a, "id"), arg!(a, "data")).await?),
        "ssh_resize" => jv(ssh_resize(st, arg!(a, "id"), arg!(a, "rows"), arg!(a, "cols")).await?),
        "ssh_send_login" => jv(ssh_send_login(st, arg!(a, "id"), arg!(a, "credential"), arg!(a, "field")).await?),
        "ssh_forget_host_key" => jv(ssh_forget_host_key(app.clone(), arg!(a, "host"), arg!(a, "port"))?),
        "ssh_close" => { ssh_close(app.clone(), st, arg!(a, "id")); Ok(Value::Null) }
        "ssh_rename" => jv(ssh_rename(app.clone(), st, arg!(a, "id"), arg!(a, "name"))?),
        "log_start" => jv(log_start(st, arg!(a, "id"), arg!(a, "name"), arg!(a, "host"), arg!(a, "opts"))?),
        "log_stop" => jv(log_stop(st, arg!(a, "id"))),
        "set_active" => { set_active(st, arg!(a, "id")); Ok(Value::Null) }
        "set_pager" => { set_pager(st, arg!(a, "id"), arg!(a, "off"), arg!(a, "on")); Ok(Value::Null) }
        "mcp_status" => jv(mcp_status(st)),
        "policy_get" => Ok(policy_get(st)),
        "policy_set" => policy_set(app.clone(), st, arg!(a, "policy")),
        "policy_test" => policy_test(st, arg!(a, "text"), arg!(a, "source"), arg!(a, "policy")),
        "policy_summary" => Ok(policy_summary(st)),
        "policy_preset" => policy_preset(arg!(a, "name")),
        "set_app_control" => { set_app_control(st, arg!(a, "on")); Ok(Value::Null) }
        "set_review_timeout" => { set_review_timeout(st, arg!(a, "secs")); Ok(Value::Null) }
        "app_reply" => { app_reply(st, arg!(a, "id"), arg!(a, "ok"), arg!(a, "value")); Ok(Value::Null) }
        "app_claim" => jv(app_claim(st, arg!(a, "id"))),
        "config_load" => config_load(app.clone()),
        "config_save" => jv(config_save(app.clone(), arg!(a, "config"))?),
        "vault_status" => vault_status(app.clone(), st),
        "vault_create" => jv(vault_create(app.clone(), st, arg!(a, "password")).await?),
        "vault_unlock" => jv(vault_unlock(app.clone(), st, arg!(a, "password")).await?),
        "vault_lock" => { vault_lock(app.clone(), st); Ok(Value::Null) }
        "vault_change_password" => jv(vault_change_password(app.clone(), st, arg!(a, "old"), arg!(a, "new")).await?),
        "vault_list" => jv(vault_list(st)?),
        "vault_save_credential" => jv(vault_save_credential(st, arg!(a, "cred"))?),
        "vault_delete_credential" => jv(vault_delete_credential(st, arg!(a, "id"))?),
        "vault_reveal" => jv(vault_reveal(st, arg!(a, "id"), arg!(a, "field"))?),
        "vault_netbox_get" => vault_netbox_get(st),
        "vault_netbox_set" => jv(vault_netbox_set(st, arg!(a, "url"), arg!(a, "token"))?),
        "vault_set_idle" => { vault_set_idle(st, arg!(a, "minutes")); Ok(Value::Null) }
        "vault_touch" => { vault_touch(st); Ok(Value::Null) }
        "netbox_test" => jv(netbox_test(st).await?),
        "netbox_fetch" => netbox_fetch(st, arg!(a, "query"), arg!(a, "includeVms"), arg!(a, "vmQuery")).await,
        "plugin_list" => plugin_list(app.clone()),
        "plugin_run" => plugin_run(app.clone(), st, arg!(a, "name"), arg!(a, "args"), arg!(a, "session"), arg!(a, "host"), Some(hc_from_config(&config_load(app.clone())?).1), arg!(a, "answers"), arg!(a, "secrets"), arg!(a, "intoArgs")).await,
        "plugin_read" => plugin_read(app.clone(), arg!(a, "name")),
        "plugin_write" => jv(plugin_write(app.clone(), arg!(a, "name"), arg!(a, "files"))?),
        "plugin_remove" => jv(plugin_remove(app.clone(), arg!(a, "name"))?),
        "plugin_sync" => plugin_sync(app.clone()).await, // downloads plugin code that later runs as Python: admin only, like plugin_write
        "hc_defaults" => Ok(hc_defaults()),
        "hc_status" => Ok(hc_status(st)),
        "hc_login" => hc_login(st, arg!(a, "addr"), arg!(a, "namespace"), arg!(a, "mount"), arg!(a, "role"), arg!(a, "browser")).await,
        "hc_use_cli" => hc_use_cli(st, arg!(a, "addr"), arg!(a, "namespace")).await,
        "hc_logout" => jv(hc_logout(st).await?),
        "secret_resolve" => { let (allowed, kv) = hc_from_config(&config_load(app.clone())?); secret_resolve(st, arg!(a, "text"), allowed, kv).await } // never the caller's own list: an operator could name any path
        "secret_list" => secret_list(st),
        "secret_set" => jv(secret_set(st, arg!(a, "path"), arg!(a, "json"), arg!(a, "secret"))?),
        "secret_delete" => jv(secret_delete(st, arg!(a, "path"))?),
        "secret_sync" => jv(secret_sync(st, arg!(a, "kv"), arg!(a, "paths")).await?),
        "secret_layout" => secret_layout(st, arg!(a, "kv"), arg!(a, "paths")).await,
        "prompt_info" => prompt_info(app.clone(), st, arg!(a, "path")),
        "prompt_use_default" => prompt_use_default(app.clone(), st),
        "prompt_reset" => prompt_reset(app.clone(), st),
        "prompt_read" => prompt_read(app.clone(), st),
        "prompt_write" => prompt_write(app.clone(), st, arg!(a, "text")),
        "pty_start" => jv(pty_start(app.clone(), st, arg!(a, "rows"), arg!(a, "cols"), arg!(a, "command"), arg!(a, "shell"), arg!(a, "dir"))?),
        "pty_write" => { pty_write(st, arg!(a, "id"), arg!(a, "data")); Ok(Value::Null) }
        "pty_resize" => { pty_resize(st, arg!(a, "id"), arg!(a, "rows"), arg!(a, "cols")); Ok(Value::Null) }
        "pty_kill" => { pty_kill(st, arg!(a, "id")); Ok(Value::Null) }
        "pty_list" => Ok(pty_list(st)),
        "pty_snapshot" => jv(pty_snapshot(st, arg!(a, "id"))?),
        "shells" => Ok(shells()),
        "app_info" => Ok(app_info()),
        other => Err(format!("The web interface has no command {other:?}.")),
    }
}

pub struct WebBackend(pub tauri::AppHandle);

impl web::Backend for WebBackend {
    fn invoke(&self, cmd: &str, args: Value, role: web::Role, user: &str) -> web::Fut {
        let (app, cmd) = (self.0.clone(), cmd.to_string());
        // everything the command does, including opening a session or a terminal, is done as this user
        let who = scope::Viewer::web(user, role == web::Role::Admin);
        Box::pin(scope::VIEWER.scope(who, async move { web_dispatch(app, &cmd, args, role).await }))
    }

    fn event_allowed(&self, user: &str, role: web::Role, name: &str, payload: &Value) -> bool {
        self.0.state::<App>().hub.scope.event_visible(&scope::Viewer::web(user, role == web::Role::Admin), name, payload)
    }

    fn user_gone(&self, user: &str) {
        let st = self.0.state::<App>();
        let ids: Vec<u32> = st.ptys.lock().unwrap().keys().copied().filter(|id| st.hub.scope.owner(scope::Kind::Pty, *id) == user).collect();
        for id in ids {
            end_pty(&st, id); // as pty_kill: not under the terminal list's lock, and reaped
            drop_user_token(&st.hub, id);
        }
    }

    fn asset(&self, path: &str) -> Option<(Vec<u8>, String)> {
        let r = self.0.asset_resolver();
        r.get(path.to_string()).or_else(|| r.get(format!("/{path}"))).map(|a| (a.bytes.to_vec(), a.mime_type))
    }
}

// The settings of the web interface: only the desktop window can reach these (they are not in web_dispatch, so no web user can
// turn it off, widen who may connect, or create users through them).

#[tauri::command]
pub fn web_status(web: State<Arc<web::Web>>) -> Value {
    web.status()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn web_configure(web: State<'_, Arc<web::Web>>, enabled: bool, bind: String, port: u16, open: bool, allow: Vec<String>,
                       admin_name: Option<String>, admin_password: Option<String>) -> Result<Value, String> {
    let first = match (admin_name, admin_password) { (Some(n), Some(p)) if !n.trim().is_empty() => Some((n.trim().to_string(), p)), _ => None };
    web.configure(web::Settings { enabled, bind, port, open, allow }, first).await?;
    Ok(web.status())
}

/// The web connection log: on or off at once, saved. Only the desktop window can change it (it is not in web_dispatch).
#[tauri::command]
pub fn web_set_log(web: State<Arc<web::Web>>, on: bool) -> Result<Value, String> {
    web.set_log(on)?;
    Ok(web.status())
}

/// Who sees which sessions and terminals (see scope.rs). Takes effect at once, without restarting the web server. Only the desktop
/// window can change it (it is not in web_dispatch).
#[tauri::command]
pub fn web_set_visibility(app: tauri::AppHandle, web: State<Arc<web::Web>>, st: State<App>, mode: String) -> Result<Value, String> {
    let m = scope::Mode::parse(&mode)?;
    let saved = web.set_visibility(m); // a failed save still changes the setting in memory (and the window shows it): enforce what it shows
    st.hub.scope.set_mode(m);
    emit_all(&app, "scope-changed", json!({"mode": m.name()})); // every window looks again at what it may see
    saved?;
    Ok(web.status())
}

#[tauri::command]
pub fn web_users_list(web: State<Arc<web::Web>>) -> Value {
    web.users_list()
}

#[tauri::command]
pub fn web_users_add(web: State<Arc<web::Web>>, name: String, password: String, role: String) -> Result<(), String> {
    web.users_add(&name, &password, web::Role::parse(&role).ok_or("The role must be admin, operator or viewer.")?)
}

#[tauri::command]
pub fn web_users_set(web: State<Arc<web::Web>>, name: String, role: Option<String>, disabled: Option<bool>, password: Option<String>) -> Result<(), String> {
    let role = match role { Some(r) => Some(web::Role::parse(&r).ok_or("The role must be admin, operator or viewer.")?), None => None };
    web.users_set(&name, role, disabled, password.as_deref())
}

#[tauri::command]
pub fn web_users_delete(web: State<Arc<web::Web>>, name: String) -> Result<(), String> {
    web.users_delete(&name)
}

#[tauri::command]
pub fn web_audit(web: State<Arc<web::Web>>) -> Vec<String> {
    web.audit_tail(200)
}


#[cfg(test)]
mod web_tests {
    use super::*;

    /// The commands the app registers, read from this file's own source.
    fn registered() -> Vec<String> {
        let src = include_str!("main.rs");
        let from = src.find("generate_handler![").unwrap() + "generate_handler![".len();
        let list = &src[from..from + src[from..].find(']').unwrap()];
        list.split(',').map(|c| c.trim().rsplit("::").next().unwrap_or("").to_string()).filter(|c| !c.is_empty()).collect() // `vault_cmds::vault_status` is vault_status
    }

    #[test]
    fn every_command_is_either_given_a_web_role_and_a_dispatch_arm_or_closed_to_the_web() {
        let src = include_str!("web_backend.rs");
        let dispatch = &src[src.find("async fn web_dispatch").unwrap()..src.find("struct WebBackend").unwrap()];
        // closed on purpose: they open a dialog or an editor on this computer, end the app, or change the web interface itself
        let closed = ["quit", "vault_bio_status", "vault_bio_enable", "vault_bio_disable", "vault_unlock_bio", "startup_session", "session_shortcut", "export_sessions", "export_netbox", "import_sessions", "import_securecrt", "window_open", "sftp_list", "sftp_download", "sftp_upload", "sftp_mkdir", "sftp_rename", "sftp_remove", "vault_backup", "prompt_choose", "prompt_open", "web_status", "web_configure", "web_set_visibility", "web_set_log", "tftp_set_log", "remote_probe", "remote_open", "remote_invoke", "tftp_status", "tftp_set", "open_repo", "discovery_interfaces", "discovery_status", "discovery_start", "discovery_stop"];
        let cmds = registered();
        assert!(cmds.len() > 60, "found only {} commands", cmds.len());
        for c in &cmds {
            if closed.contains(&c.as_str()) {
                assert_eq!(web::required_role(c), None, "{c} must stay closed to the web");
            } else if c.starts_with("web_users_") || c == "web_audit" {
                assert_eq!(web::required_role(c), Some(web::Role::Admin), "{c}: user management is for admins");
            } else {
                assert!(web::required_role(c).is_some(), "{c} has no web role: decide who may use it in web::required_role");
                assert!(dispatch.contains(&format!("\"{c}\" =>")), "{c} has a web role but no arm in web_dispatch");
            }
        }
        // and nothing closed is dispatched
        for c in closed {
            assert!(!dispatch.contains(&format!("\"{c}\" =>")), "{c} must not be in web_dispatch");
        }
    }

    #[test]
    fn an_operator_may_only_open_what_an_admin_saved() {
        let cfg = json!({"sessions": [
            {"name": "core", "host": "10.1.1.1", "port": "22", "user": "admin", "credential": "c1", "key": ""},
            {"name": "edge", "host": "10.2.2.2", "user": "ops"},
            {"name": "console", "type": "serial", "port": "COM3"}]});
        let ssh = |h: &str, p: Value, u: &str, c: &str| json!({"host": h, "port": p, "user": u, "credential": c, "key": ""});
        assert!(is_saved_session(&cfg, "ssh_connect", &ssh("10.1.1.1", json!(22), "admin", "c1")), "the page sends the port as a number");
        assert!(is_saved_session(&cfg, "ssh_connect", &ssh("10.2.2.2", json!(22), "ops", "")), "no saved port means 22");
        assert!(is_saved_session(&cfg, "serial_connect", &json!({"port": "COM3"})));
        // anything else is refused: another host, another login, another user, another port, a serial port that was not saved
        for bad in [ssh("10.9.9.9", json!(22), "admin", "c1"), ssh("10.1.1.1", json!(22), "admin", "c2"), ssh("10.1.1.1", json!(22), "root", "c1"),
                    ssh("10.1.1.1", json!(2222), "admin", "c1"), ssh("10.1.1.1", json!(22), "admin", ""), ssh("", json!(22), "", "")] {
            assert!(!is_saved_session(&cfg, "ssh_connect", &bad), "{bad}");
        }
        // a jump host or the agent the admin did not save cannot be added by the caller
        let with = |o: Value| { let mut a = ssh("10.1.1.1", json!(22), "admin", "c1"); a["opts"] = o; a };
        assert!(!is_saved_session(&cfg, "ssh_connect", &with(json!({"jump": "edge"}))) && !is_saved_session(&cfg, "ssh_connect", &with(json!({"agent": true}))));
        assert!(!is_saved_session(&cfg, "ssh_connect", &with(json!({"forwards": "8080:10.9.9.9:22"}))), "a port forward the admin did not save");
        assert!(!is_saved_session(&cfg, "ssh_connect", &with(json!({"proxy": "socks5://10.9.9.9:1080"}))), "a proxy the admin did not save");
        assert!(is_saved_session(&cfg, "ssh_connect", &with(json!({"jump": "", "agent": false, "jumpPassword": "x"}))), "empty options are a plain connection");
        // options sent as an array: ssh_connect would read them by position (agent, jump, ..., forwards, proxy), so they are refused
        let arr = json!([true, "edge", "", "", "8080:10.9.9.9:22", "socks5://10.9.9.9:1080"]);
        let read = serde_json::from_value::<Option<ConnOpts>>(arr.clone()).unwrap().unwrap();
        assert!(read.agent && read.jump == "edge" && read.proxy.starts_with("socks5"), "what ssh_connect would use");
        assert!(!is_saved_session(&cfg, "ssh_connect", &with(arr)) && !is_saved_session(&cfg, "ssh_connect", &with(json!([]))));
        // the saved entry's type decides telnet or raw TCP
        let cfg2 = json!({"sessions": [{"name": "t", "type": "telnet", "host": "10.3.3.3", "port": "23"}]});
        assert!(is_saved_session(&cfg2, "tcp_connect", &json!({"host": "10.3.3.3", "port": 23, "telnet": true})));
        assert!(!is_saved_session(&cfg2, "tcp_connect", &json!({"host": "10.3.3.3", "port": 23, "telnet": false})), "not as raw TCP");
        assert!(!is_saved_session(&cfg2, "tcp_connect", &json!({"host": "10.3.3.3", "port": 2323, "telnet": true})));
        assert!(!is_saved_session(&cfg, "serial_connect", &json!({"port": "COM9"})) && !is_saved_session(&cfg, "serial_connect", &json!({})));
        assert!(!is_saved_session(&cfg, "ssh_connect", &json!({"host": "COM3", "port": 22})), "a serial entry is not an SSH session");
        assert!(!is_saved_session(&Value::Null, "ssh_connect", &ssh("10.1.1.1", json!(22), "admin", "c1")), "no saved sessions, nothing");
    }

    #[test]
    fn the_secret_paths_a_web_user_may_fill_in_come_from_the_saved_settings() {
        let cfg = serde_json::json!({"settings": {"hc": {"allowed": " team/service, /network/ 
", "kv": "kv2"}}});
        assert_eq!(hc_from_config(&cfg), (vec!["team/service".to_string(), "network".to_string()], "kv2".to_string()));
        assert_eq!(hc_from_config(&serde_json::Value::Null), (vec![], "secret".to_string()), "nothing saved: nothing may be filled in");
    }

    #[test]
    fn the_settings_of_the_web_interface_cannot_be_reached_from_the_web() {
        // nobody, not even an admin, can switch the server off, widen who may connect, or make users through these
        for c in ["web_status", "web_configure"] {
            assert_eq!(web::required_role(c), None, "{c}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_operator_cannot_name_the_log_file_but_an_admin_can() {
        let o = || Some(log::Opts { file: "C:/x/vault.json".into(), dir: "C:/x".into(), format: "raw".into(), append: false, stamp: true, rotate_mb: 5 });
        let op = operator_log(web::Role::Operator, o()).unwrap();
        assert_eq!((op.file.as_str(), op.dir.as_str(), op.append, op.stamp), ("", "", false, true), "no path of their own; the other choices stay");
        assert_eq!(operator_log(web::Role::Viewer, o()).unwrap().file, "");
        assert_eq!(operator_log(web::Role::Admin, o()).unwrap().file, "C:/x/vault.json");
        assert!(operator_log(web::Role::Operator, None).is_none());
    }
}
