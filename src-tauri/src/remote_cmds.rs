// The remote-server commands: look at a server's certificate, open its sessions in a window, and send it commands. (The connection
// itself is remote.rs.)
use crate::*;

// ---------- remote servers (see remote.rs): another computer's sessions, in a window of their own ----------

pub struct RemoteEntry {
    conn: Arc<remote::Conn>,
    stop: tokio::sync::watch::Sender<bool>,
}

/// A remote window shows another computer's data (session output, names, plugin text) in this app's page, so it may call only
/// `remote_invoke`: any slip in the page that let that data run script would otherwise reach every command of this computer.
/// (Plugin commands, such as resizing or closing the window and listening for events, do not come through here.)
pub fn local_command_allowed(label: &str, cmd: &str) -> bool {
    !label.starts_with("remote-") || cmd == "remote_invoke"
}

/// The app's command handler, with `local_command_allowed` in front of it.
pub fn gate(all: impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static) -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
    move |invoke| {
        if !local_command_allowed(invoke.message.webview_ref().label(), invoke.message.command()) {
            invoke.resolver.reject("A remote window can only reach its own server.");
            return true;
        }
        all(invoke)
    }
}

pub const REMOTE_SHIM: &str = include_str!("../web/remote-shim.js");

/// The certificate a server presents, for the first look before it is trusted. Sends nothing to the server.
#[tauri::command]
pub async fn remote_probe(host: String, port: u16) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || remote::probe(host.trim(), port)).await.map_err(|e| e.to_string())?
}

/// Sign in to a server (its password comes from this app's vault; only a server with the confirmed certificate is trusted) and open a
/// window with the normal UI whose calls and events go to that server.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn remote_open(app: tauri::AppHandle, st: State<'_, App>, name: String, host: String, port: u16, user: String, credential: String, fingerprint: String) -> Result<Value, String> {
    let (login_user, password) = with_vault(&st, |v| {
        let c = v.content.credentials.iter().find(|c| c.id == credential).ok_or("That saved login is gone. Edit the server and enter its password again.")?;
        Ok((c.username.clone(), Zeroizing::new(c.password.clone())))
    })?;
    let user = if user.trim().is_empty() { login_user } else { user.trim().to_string() };
    let host = host.trim().to_string();
    let conn = Arc::new(tauri::async_runtime::spawn_blocking(move || remote::connect(&host, port, &fingerprint, &user, &password)).await.map_err(|e| e.to_string())??);
    let id = st.next_remote.fetch_add(1, Ordering::SeqCst);
    let label = format!("remote-{id}");
    let shim = REMOTE_SHIM.replace("/*CONFIG*/null", &json!({"id": id, "user": conn.user, "role": conn.role(), "name": name}).to_string());
    let win = tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("index.html".into()))
        .title(format!("{name} (remote) - Smart SSH Console")).inner_size(1400.0, 900.0).initialization_script(&shim)
        .build().map_err(|e| e.to_string())?;
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let (a, l) = (app.clone(), label.clone());
    tauri::async_runtime::spawn(remote::follow(conn.clone(), move |event, payload| {
        let _ = a.emit_to(l.as_str(), "remote-event", json!({"id": id, "event": event, "payload": payload})); // the id: a page's listeners also hear events sent to other windows
    }, stop_rx));
    st.remotes.lock().unwrap().insert(id, RemoteEntry { conn, stop });
    let a = app.clone();
    win.on_window_event(move |ev| {
        if matches!(ev, tauri::WindowEvent::Destroyed) { // closing the window ends the connection; the server's sessions keep running
            if let Some(e) = a.state::<App>().remotes.lock().unwrap().remove(&id) {
                let _ = e.stop.send(true);
            }
        }
    });
    Ok(json!({"id": id, "label": label}))
}

/// One call from a remote window, sent to its server. Only that window's own connection: one server's page cannot use another's.
#[tauri::command]
pub async fn remote_invoke(webview: tauri::Webview, st: State<'_, App>, id: u32, cmd: String, args: Value) -> Result<Value, String> {
    if webview.label() != format!("remote-{id}") {
        return Err("This connection is closed.".into());
    }
    let conn = st.remotes.lock().unwrap().get(&id).map(|r| r.conn.clone()).ok_or("This connection is closed.")?;
    tauri::async_runtime::spawn_blocking(move || conn.invoke(&cmd, args)).await.map_err(|e| e.to_string())?
}


#[cfg(test)]
mod tests {
    #[test]
    fn a_remote_window_reaches_only_its_server() {
        use super::local_command_allowed as ok;
        assert!(ok("main", "pty_start") && ok("win-3", "ssh_write") && ok("main", "remote_invoke"));
        assert!(ok("remote-1", "remote_invoke"));
        for cmd in ["pty_start", "vault_reveal", "remote_open", "config_save", "Remote_invoke", ""] { assert!(!ok("remote-1", cmd), "{cmd}"); }
    }
}
