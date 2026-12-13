// The HTTP side: the router, sign-in and sign-out, the invoke endpoint, the event stream (WebSocket) and the page files.
use super::*;

pub(super) fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

// ---------- the HTTP side ----------

pub(super) fn router(sh: Arc<Shared>) -> Router {
    Router::new()
        .route("/api/login", post(login_h))
        .route("/api/logout", post(logout_h))
        .route("/api/me", get(me_h))
        .route("/api/invoke", post(invoke_h))
        .route("/ws", get(ws_h))
        .fallback(static_h)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(sh.clone(), gate))
        .with_state(sh)
}

pub(super) fn plain(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error": msg}))).into_response()
}

pub(super) fn harden(mut r: Response, hsts: bool) -> Response {
    let h = r.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if hsts {
        h.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    }
    r
}

/// HSTS for a host name, but not for `localhost`: a browser would then refuse plain http:// to every other program on localhost for a year.
/// (Browsers ignore it for an IP address anyway.)
pub(super) fn hsts_for(host: &str) -> bool {
    let name = if host.starts_with('[') { host.split(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    !name.eq_ignore_ascii_case("localhost") && !name.to_ascii_lowercase().ends_with(".localhost")
}

/// Refuse clients the user has not allowed, before anything else is looked at.
pub(super) async fn gate(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: axum::extract::Request, next: Next) -> Response {
    let ok = permits(&sh.cfg.lock().unwrap(), peer.ip());
    let ip = peer.ip().to_canonical().to_string();
    if !ok {
        sh.connlog.write(&ip, "refused", &format!("{} {}: this address is not allowed", req.method(), req.uri().path()));
        return (StatusCode::FORBIDDEN, "This address is not allowed to use this server.").into_response();
    }
    // The connection log (off by default) has one line per page load, sign-in, sign-out and event stream: not one per command or per file
    // the page loads, which would bury them. Only the path is kept, never the query, and who the person is only if they are signed in.
    let note = (sh.connlog.is_on() && loggable(req.uri().path())).then(|| (req.method().to_string(), req.uri().path().to_string(), sh.who(req.headers()).map(|w| w.0)));
    let hsts = hsts_for(req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).or(req.uri().authority().map(|a| a.as_str())).unwrap_or("")); // HTTP/2 has no Host header
    let resp = harden(next.run(req).await, hsts);
    if let Some((method, path, user)) = note {
        let who = user.map(|u| format!(" as {u}")).unwrap_or_default();
        sh.connlog.write(&ip, "request", &format!("{method} {path} -> {}{who}", resp.status().as_u16()));
    }
    resp
}

/// Not the commands the page sends all day (/api/invoke), and not the script, style and image files it loads.
pub(super) fn loggable(path: &str) -> bool {
    path != "/api/invoke" && !path.rsplit('/').next().unwrap_or("").contains('.')
}

/// Every state-changing request must carry this header, which a page on another site cannot add.
pub(super) fn csrf_ok(headers: &HeaderMap) -> bool {
    headers.get("x-requested-with").and_then(|v| v.to_str().ok()) == Some("sshclaude")
}

pub(super) async fn login_h(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    if !csrf_ok(&headers) {
        return plain(StatusCode::FORBIDDEN, "Bad request.");
    }
    let ip = peer.ip().to_canonical();
    let (user, password) = (req["user"].as_str().unwrap_or("").trim().to_string(), req["password"].as_str().unwrap_or("").to_string());
    if password.len() > 200 || user.len() > 100 {
        return plain(StatusCode::BAD_REQUEST, "Too long.");
    }
    let too_many = |wait: u64| {
        sh.audit(&ip.to_string(), &user, "sign-in refused: too many failures");
        plain(StatusCode::TOO_MANY_REQUESTS, &format!("Too many failed sign-ins. Try again in {wait} seconds."))
    };
    if let Some(wait) = sh.auth.lock().unwrap().locked(ip, &user) {
        return too_many(wait);
    }
    // Wait for a turn at the hashing, and look again once it comes: a flood that all passed the check above is refused here, as soon
    // as its own failures have locked it, instead of every request paying for a hash. The turn is kept until the result is recorded.
    let Ok(_turn) = sh.hashing.acquire().await else { return plain(StatusCode::SERVICE_UNAVAILABLE, "The server is stopping.") };
    if let Some(wait) = sh.auth.lock().unwrap().locked(ip, &user) {
        return too_many(wait);
    }
    // always do the hashing work, so a wrong user name takes as long as a wrong password
    let found = sh.cfg.lock().unwrap().users.iter().find(|u| u.name == user && !u.disabled).cloned();
    let checked = found.as_ref().map(|u| u.hash.clone()).unwrap_or_default();
    let ok = tokio::task::spawn_blocking(move || match found {
        Some(u) => check_password(&u, &password),
        None => { let _ = argon(&password, &[0u8; 16]); false }
    }).await.unwrap_or(false);
    if !ok {
        sh.auth.lock().unwrap().failed(ip, &user);
        sh.audit(&ip.to_string(), &user, "sign-in failed");
        return plain(StatusCode::UNAUTHORIZED, "Wrong user name or password.");
    }
    let sid = random_hex(32);
    let role = {
        let mut cfg = sh.cfg.lock().unwrap();
        // the same password as was checked: a password change or a disable made during the hashing wins. The session starts under
        // this lock, so a change made after this check still finds it and ends it.
        let u = cfg.users.iter_mut().find(|u| u.name == user && u.hash == checked && !u.disabled);
        let Some(u) = u else { return plain(StatusCode::UNAUTHORIZED, "Wrong user name or password.") };
        u.last_login = now();
        let mut a = sh.auth.lock().unwrap();
        a.succeeded(ip, &user);
        a.start(sid.clone(), user.clone());
        u.role
    };
    let _ = sh.save();
    sh.audit(&ip.to_string(), &user, "signed in");
    let mut r = Json(json!({"user": user, "role": role.name()})).into_response();
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&format!("{COOKIE}={sid}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200")).unwrap());
    r
}

pub(super) async fn logout_h(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !csrf_ok(&headers) {
        return plain(StatusCode::FORBIDDEN, "Bad request.");
    }
    if let Some((user, _, sid)) = sh.who(&headers) {
        sh.auth.lock().unwrap().sessions.remove(&sid);
        sh.audit(&peer.ip().to_canonical().to_string(), &user, "signed out");
    }
    let mut r = Json(json!({"ok": true})).into_response();
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&format!("{COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")).unwrap());
    r
}

pub(super) async fn me_h(State(sh): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    match sh.who(&headers) {
        Some((user, role, _)) => Json(json!({"user": user, "role": role.name()})).into_response(),
        None => plain(StatusCode::UNAUTHORIZED, "Not signed in."),
    }
}

/// Commands that act on the web interface's own users. Admins only, and only over this path or the desktop window.
pub(super) fn web_users_cmd(web: &WebUsers, cmd: &str, a: &Value) -> Option<Result<Value, String>> {
    let s = |k: &str| a[k].as_str().unwrap_or("");
    Some(match cmd {
        "web_users_list" => Ok(web.list()),
        "web_users_add" => match Role::parse(s("role")) {
            Some(r) => web.add(s("name"), s("password"), r).map(|_| json!(null)),
            None => Err("The role must be admin, operator or viewer.".into()),
        },
        "web_users_set" => {
            let role = match a["role"].as_str() { Some(r) => match Role::parse(r) { Some(r) => Some(r), None => return Some(Err("The role must be admin, operator or viewer.".into())) }, None => None };
            web.set(s("name"), role, a["disabled"].as_bool(), a["password"].as_str()).map(|_| json!(null))
        }
        "web_users_delete" => web.delete(s("name")).map(|_| json!(null)),
        "web_audit" => Ok(json!(web.audit(200))),
        _ => return None,
    })
}

pub(super) struct WebUsers<'a> { sh: &'a Arc<Shared> }

impl WebUsers<'_> {
    pub(super) fn web(&self) -> Web {
        // a view onto the same shared state, for user management only (it never starts or stops the server)
        Web { sh: self.sh.clone(), running: Mutex::new(None) }
    }
    pub(super) fn list(&self) -> Value { self.web().users_list() }
    pub(super) fn add(&self, n: &str, p: &str, r: Role) -> Result<(), String> { self.web().users_add(n, p, r) }
    pub(super) fn set(&self, n: &str, r: Option<Role>, d: Option<bool>, p: Option<&str>) -> Result<(), String> { self.web().users_set(n, r, d, p) }
    pub(super) fn delete(&self, n: &str) -> Result<(), String> { self.web().users_delete(n) }
    pub(super) fn audit(&self, n: usize) -> Vec<String> { self.web().audit_tail(n) }
}

/// Commands whose use is worth a line in the audit log.
pub(super) fn audited(cmd: &str) -> bool {
    !matches!(cmd, "ssh_write" | "ssh_resize" | "ssh_snapshot" | "ssh_list" | "config_load" | "mcp_status" | "vault_status" | "hc_status" | "plugin_list"
        | "set_active" | "vault_touch" | "pty_write" | "pty_resize" | "web_me" | "web_audit" | "web_users_list" | "serial_ports")
}

/// The audit line of one command, written when dropped: a page that goes away mid-command drops the request, and the line is still written.
pub(super) struct AuditLine {
    pub(super) sh: Arc<Shared>,
    pub(super) ip: String,
    pub(super) user: String,
    pub(super) what: String,
    pub(super) how: &'static str,
}

impl Drop for AuditLine {
    fn drop(&mut self) {
        self.sh.audit(&self.ip, &self.user, &format!("{} {}", self.what, self.how));
    }
}

pub(super) async fn invoke_h(State(sh): State<Arc<Shared>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    if !csrf_ok(&headers) {
        return plain(StatusCode::FORBIDDEN, "Bad request.");
    }
    let Some((user, role, _)) = sh.who(&headers) else {
        return plain(StatusCode::UNAUTHORIZED, "Signed out.");
    };
    let cmd = req["cmd"].as_str().unwrap_or("").to_string();
    let args = if req["args"].is_object() { req["args"].clone() } else { json!({}) };
    let Some(need) = required_role(&cmd) else {
        return plain(StatusCode::NOT_FOUND, "That is not available in the web interface. Use the desktop app for it.");
    };
    if role < need {
        sh.audit(&peer.ip().to_canonical().to_string(), &user, &format!("refused {cmd} (needs {})", need.name()));
        return plain(StatusCode::FORBIDDEN, &format!("Your role ({}) cannot do that; it needs {}.", role.name(), need.name()));
    }
    if cmd == "web_me" {
        return Json(json!({"ok": {"user": user, "role": role.name()}})).into_response();
    }
    let extra = if cmd.starts_with("web_users_") { format!(" {}", args["name"].as_str().unwrap_or("")) } else { String::new() };
    let mut line = audited(&cmd).then(|| AuditLine { sh: sh.clone(), ip: peer.ip().to_canonical().to_string(), user: user.clone(),
                                                     what: format!("{cmd}{extra}"), how: "cut off (the page went away)" });
    let out = match web_users_cmd(&WebUsers { sh: &sh }, &cmd, &args) {
        Some(r) => r,
        None => sh.backend.invoke(&cmd, args, role, &user).await,
    };
    if let Some(l) = &mut line {
        l.how = if out.is_ok() { "ok" } else { "failed" };
    }
    drop(line);
    match out {
        Ok(v) => Json(json!({"ok": v})).into_response(),
        Err(e) => plain(StatusCode::BAD_REQUEST, &e),
    }
}

pub(super) async fn ws_h(State(sh): State<Arc<Shared>>, headers: HeaderMap, ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>) -> Response {
    let Some((user, role, sid)) = sh.who(&headers) else { // signed in first: nothing is said to a client that is not
        return plain(StatusCode::UNAUTHORIZED, "Signed out.");
    };
    let Ok(ws) = ws else {
        return plain(StatusCode::BAD_REQUEST, "This address is for the page's live connection.");
    };
    // the page that opens the socket must be this server's own
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if origin.trim_start_matches("https://") != host {
            return plain(StatusCode::FORBIDDEN, "Bad origin.");
        }
    }
    let mut rx = bus().subscribe();
    let mut down = sh.shutdown.subscribe();
    // the page only listens on this socket (it sends nothing but control frames), so a big message is never needed
    ws.max_message_size(64 * 1024).max_frame_size(64 * 1024).on_upgrade(move |mut sock| async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = down.changed() => break, // the web interface was turned off
                ev = rx.recv() => match ev {
                    Ok((name, payload)) => {
                        // signed out, disabled, deleted, or given another role or password: stop now, not at the next tick
                        if !sh.auth.lock().unwrap().sessions.get(&sid).is_some_and(|s| s.alive()) { break; } // expired too
                        if event_visible(role, &name) && sh.backend.event_allowed(&user, role, &name, &payload) && sock.send(Message::Text(json!({"event": name, "payload": payload}).to_string().into())).await.is_err() { break; }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => { // too slow: tell the page to ask for the sessions' state again
                        if sock.send(Message::Text(json!({"event": "web-resync", "payload": null}).to_string().into())).await.is_err() { break; }
                    }
                    Err(_) => break,
                },
                msg = sock.recv() => match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                },
                _ = tick.tick() => {
                    let alive = sh.auth.lock().unwrap().sessions.get(&sid).is_some_and(|s| s.alive());
                    if !alive || sock.send(Message::Ping(Vec::new().into())).await.is_err() { break; } // signed out, expired, or gone
                }
            }
        }
    })
}

pub(super) async fn static_h(State(sh): State<Arc<Shared>>, uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "login" {
        return Html(LOGIN).into_response();
    }
    if sh.who(&headers).is_none() {
        return if path.is_empty() || path == "index.html" { Redirect::to("/login").into_response() } else { plain(StatusCode::UNAUTHORIZED, "Signed out.") };
    }
    if path == "__web/shim.js" {
        return ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SHIM).into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    if path.contains("..") || path.contains('\\') {
        return plain(StatusCode::BAD_REQUEST, "Bad path.");
    }
    match sh.backend.asset(path) {
        Some((bytes, mime)) if path == "index.html" => {
            let html = String::from_utf8_lossy(&bytes).replacen("<head>", "<head>\n<script src=\"/__web/shim.js\"></script>", 1);
            ([(header::CONTENT_TYPE, mime)], html).into_response()
        }
        Some((bytes, mime)) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        None => plain(StatusCode::NOT_FOUND, "Not found."),
    }
}
