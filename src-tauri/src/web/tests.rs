use super::*;

struct Stub;
impl Backend for Stub {
    fn event_allowed(&self, _: &str, _: Role, _: &str, _: &Value) -> bool { true }
    fn invoke(&self, cmd: &str, args: Value, _role: Role, _user: &str) -> Fut {
        let cmd = cmd.to_string();
        Box::pin(async move { if cmd == "vault_unlock" { Err("it failed".into()) } else { Ok(json!({"cmd": cmd, "args": args})) } })
    }
    fn asset(&self, path: &str) -> Option<(Vec<u8>, String)> {
        match path {
            "index.html" => Some((b"<html><head><title>x</title></head></html>".to_vec(), "text/html".into())),
            "app.js" => Some((b"1".to_vec(), "text/javascript".into())),
            _ => None,
        }
    }
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sshclaude-web-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn roles_are_ordered_and_unknown_commands_are_closed() {
    assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
    assert_eq!(required_role("ssh_write"), Some(Role::Operator));
    assert_eq!(required_role("vault_reveal"), Some(Role::Admin));
    assert_eq!(required_role("config_load"), Some(Role::Viewer));
    for never in ["quit", "export_sessions", "export_netbox", "import_sessions", "vault_backup", "prompt_choose", "prompt_open", "a_command_added_later", ""] {
        assert_eq!(required_role(never), None, "{never}");
    }
    // what a viewer may do is only looking
    for c in ["ssh_write", "ssh_connect", "plugin_run", "config_save", "pty_start", "vault_unlock", "secret_resolve"] {
        assert!(required_role(c).unwrap() > Role::Viewer, "{c}");
    }
    // what an operator may not do: change the app, the vault, the code that runs, the host's shell
    for c in ["config_save", "plugin_write", "vault_reveal", "pty_start", "pty_write", "policy_set", "app_reply", "app_claim", "hc_login", "secret_set", "web_users_add", "log_start", "shells"] {
        assert_eq!(required_role(c), Some(Role::Admin), "{c}");
    }
}

#[test]
fn events_are_shown_by_role() {
    assert!(event_visible(Role::Viewer, "ssh-data") && event_visible(Role::Viewer, "ssh-opened"));
    assert!(!event_visible(Role::Viewer, "vault-locked") && event_visible(Role::Operator, "vault-locked"));
    for e in ["pty-data", "pty-exit", "app-request"] {
        assert!(!event_visible(Role::Operator, e) && event_visible(Role::Admin, e), "{e}");
    }
    assert!(!event_visible(Role::Admin, "something-new"), "unknown events are not forwarded");
}

#[test]
fn passwords_are_hashed_and_checked() {
    let u = make_user("alice", "correct horse battery", Role::Operator);
    assert!(check_password(&u, "correct horse battery") && !check_password(&u, "correct horse batterY") && !check_password(&u, ""));
    assert!(!u.hash.contains("correct") && u.hash.len() == 64 && u.salt.len() == 32);
    let v = make_user("alice", "correct horse battery", Role::Operator);
    assert_ne!(u.hash, v.hash, "each user has their own salt");
    assert!(check_new_password("a", "short").is_err() && check_new_password("alice", "alice").is_err());
    assert!(check_new_password("a", "a long enough password").is_ok());
    assert!(valid_user_name("a.b-c_d@e") && !valid_user_name("") && !valid_user_name("a b") && !valid_user_name("a|b"));
    assert_eq!(unhex("0aff"), Some(vec![10, 255]));
    assert_eq!(unhex("0g"), None);
}

#[test]
fn who_may_connect_is_the_users_choice() {
    let mut c = Config::default();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert!(permits(&c, ip("127.0.0.1")) && permits(&c, ip("::1")), "this computer always");
    assert!(!permits(&c, ip("10.1.2.3")), "nobody else until allowed");
    c.allow = vec!["10.1.2.3".into(), "192.168.4.0/24".into(), "fd00::/8".into(), "not an address".into()];
    assert!(permits(&c, ip("10.1.2.3")) && !permits(&c, ip("10.1.2.4")));
    assert!(permits(&c, ip("192.168.4.200")) && !permits(&c, ip("192.168.5.1")));
    assert!(permits(&c, ip("fd12::1")) && !permits(&c, ip("fe80::1")));
    assert!(permits(&c, ip("::ffff:10.1.2.3")), "an IPv4 address that arrives mapped into IPv6 is still that address");
    c.open = true;
    assert!(permits(&c, ip("8.8.8.8")), "open to every address");
    assert!(parse_cidr("10.0.0.0/33").is_none() && parse_cidr("x").is_none() && parse_cidr("10.0.0.0/8").is_some());
    assert!(cidr_contains(parse_cidr("0.0.0.0/0").unwrap(), ip("1.2.3.4")));
    // an entry written as a mapped IPv4 address is that IPv4 address or range, not "everyone" (and no overflow)
    let mut c = Config { allow: vec!["::ffff:10.1.2.3".into(), "::ffff:192.168.0.0/112".into()], ..Config::default() };
    assert!(permits(&c, ip("10.1.2.3")) && permits(&c, ip("192.168.7.9")), "the address, and /112 = /16");
    assert!(!permits(&c, ip("10.1.2.4")) && !permits(&c, ip("8.8.8.8")) && !permits(&c, ip("192.169.0.1")));
    assert_eq!(parse_cidr("::ffff:10.0.0.0/104"), Some((ip("10.0.0.0"), 8)));
    assert!(parse_cidr("::ffff:0:0/95").is_none() && parse_cidr("::ffff:1.2.3.4/129").is_none(), "wider than the mapped block, or too long");
    c.allow = vec!["::ffff:0:0/95".into()];
    assert!(!permits(&c, ip("8.8.8.8")));
    assert!(!cidr_contains((ip("10.0.0.0"), 40), ip("10.0.0.1")), "a length longer than the address matches nothing");
}

#[test]
fn repeated_failures_lock_an_address_and_a_user_out_for_longer_each_time() {
    let mut a = AuthState::default();
    let ip: IpAddr = "10.0.0.9".parse().unwrap();
    for _ in 0..4 { a.failed(ip, "u1"); }
    assert!(a.locked(ip, "u1").is_none(), "four failures are allowed");
    a.failed(ip, "u1");
    let first = a.locked(ip, "u1").expect("locked at five");
    assert!((1..=31).contains(&first), "{first}");
    assert!(a.locked("10.0.0.10".parse().unwrap(), "u2").is_none(), "other addresses are not affected");
    a.failed(ip, "u1");
    assert!(a.locked(ip, "u1").unwrap() > first, "each failure waits longer");
    a.succeeded(ip, "u1");
    assert!(a.locked(ip, "u1").is_none());
    // many addresses guessing one user name are caught by the per-user limit
    for i in 0..20u8 { a.failed(format!("10.9.0.{i}").parse().unwrap(), "victim"); }
    assert!(a.locked("10.9.9.9".parse().unwrap(), "victim").is_some());
    // ...but they cannot keep out an address the user has already signed in from
    let home: IpAddr = "10.1.1.1".parse().unwrap();
    a.succeeded(home, "victim"); // a sign-in also clears the user's failure count, so the strangers try again afterwards
    for i in 0..20u8 { a.failed(format!("10.8.0.{i}").parse().unwrap(), "victim"); }
    assert!(a.locked(home, "victim").is_none(), "a known address is not shut out by strangers' failures");
    assert!(a.locked("10.9.9.9".parse().unwrap(), "victim").is_some(), "strangers stay locked");
    for _ in 0..5 { a.failed(home, "victim"); }
    assert!(a.locked(home, "victim").is_some(), "the per-address limit still applies to it");
}

#[test]
fn who_sees_what_is_saved_and_changes_without_a_restart() {
    let (w, d) = web("visibility");
    assert_eq!(w.visibility(), Mode::Shared, "shared is the default");
    w.set_visibility(Mode::OwnAdmins).unwrap();
    assert_eq!((w.visibility(), w.status()["visibility"].as_str()), (Mode::OwnAdmins, Some("own-admins")));
    assert_eq!(Web::new(d.clone(), Arc::new(Stub)).visibility(), Mode::OwnAdmins, "it survives a restart");
    std::fs::write(d.join("web.json"), r#"{"enabled": false}"#).unwrap();
    assert_eq!(Web::new(d.clone(), Arc::new(Stub)).visibility(), Mode::Shared, "a config from before this setting existed is shared");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn signing_in_drops_the_sessions_that_have_expired() {
    let mut a = AuthState::default();
    // the Instants say "just now", as they do after a night asleep on macOS/Linux; the wall clock knows better
    let ago = |secs: u64| SystemTime::now() - Duration::from_secs(secs);
    let sess = |created: SystemTime, last: SystemTime| Sess { wall: (created, last), ..Sess::new("u".into()) };
    a.sessions.insert("idle".into(), sess(ago(3600 * 3), ago(3600 * 3)));             // not used for longer than IDLE
    a.sessions.insert("old".into(), sess(ago(3600 * 13), ago(5)));                    // older than LIFETIME, even though in use
    a.sessions.insert("live".into(), sess(ago(60), ago(5)));
    a.start("new".into(), "u".into());
    let mut ids: Vec<_> = a.sessions.keys().cloned().collect();
    ids.sort();
    assert_eq!(ids, ["live", "new"]);
}

#[test]
fn cookies_are_read_by_name() {
    let mut h = HeaderMap::new();
    h.insert(header::COOKIE, HeaderValue::from_static("a=1; sshc_sid=abc123; b=2"));
    assert_eq!(cookie(&h, COOKIE).as_deref(), Some("abc123"));
    assert_eq!(cookie(&h, "zzz"), None);
}

#[test]
fn hsts_is_not_sent_for_localhost() {
    assert!(hsts_for("console.example.com:8443") && hsts_for("10.1.2.3") && hsts_for(""));
    assert!(!hsts_for("localhost:8443") && !hsts_for("LOCALHOST") && !hsts_for("app.localhost"), "it would pin every program on localhost to https");
    assert!(hsts_for("[::1]:8443"), "an address: browsers ignore it");
}

fn web(tag: &str) -> (Web, PathBuf) {
    let d = tmp(tag);
    (Web::new(d.clone(), Arc::new(Stub)), d)
}

#[test]
fn users_are_managed_with_a_last_admin_guard_and_survive_a_restart() {
    let (w, d) = web("users");
    w.users_add("root", "a long admin password", Role::Admin).unwrap();
    w.users_add("op", "operator password 1", Role::Operator).unwrap();
    assert!(w.users_add("OP", "operator password 2", Role::Viewer).unwrap_err().contains("already"), "names are not case sensitive");
    assert!(w.users_add("bad name", "operator password 2", Role::Viewer).is_err());
    assert!(w.users_add("x", "short", Role::Viewer).is_err());
    assert!(w.users_set("root", Some(Role::Viewer), None, None).unwrap_err().contains("one enabled admin"), "cannot demote the last admin");
    assert!(w.users_set("root", None, Some(true), None).is_err(), "cannot disable the last admin");
    assert!(w.users_delete("root").is_err(), "cannot delete the last admin");
    w.users_add("root2", "second admin password", Role::Admin).unwrap();
    w.users_set("root", Some(Role::Operator), None, None).unwrap();
    w.sh.cfg.lock().unwrap().users.iter_mut().find(|u| u.name == "op").unwrap().created = "2000-01-01 00:00".into();
    w.users_set("op", None, Some(true), Some("a brand new password")).unwrap();
    assert_eq!(w.sh.cfg.lock().unwrap().users.iter().find(|u| u.name == "op").unwrap().created, "2000-01-01 00:00", "a new password keeps the date the user was made");
    w.users_delete("root").unwrap();
    let list = w.users_list();
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert!(!list.to_string().contains("hash") && !list.to_string().contains("salt"), "the list never carries hashes");
    let again = Web::new(d.clone(), Arc::new(Stub));
    assert_eq!(again.users_list(), list, "web.json keeps the users");
    let file = std::fs::read_to_string(d.join("web.json")).unwrap();
    assert!(!file.contains("a brand new password") && !file.contains("second admin password"), "no password is stored");
    assert!(w.users_set("nobody", None, None, None).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_first_admin_is_required_to_turn_it_on_and_who_may_connect_must_be_said() {
    let (w, d) = web("cfg");
    let on = |bind: &str, open: bool, allow: Vec<&str>| Settings { enabled: true, bind: bind.into(), port: 18443, open, allow: allow.into_iter().map(String::from).collect() };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    assert!(rt.block_on(w.configure(on("127.0.0.1", false, vec![]), None)).unwrap_err().contains("admin user name and password"));
    assert!(!w.enabled(), "nothing is turned on by a refused request");
    let e = rt.block_on(w.configure(on("0.0.0.0", false, vec![]), Some(("root".into(), "a long admin password".into())))).unwrap_err();
    assert!(e.contains("Say who may connect"), "{e}");
    assert!(rt.block_on(w.configure(on("0.0.0.0", false, vec!["bad"]), None)).unwrap_err().contains("not an address"));
    assert!(rt.block_on(w.configure(on("nope", true, vec![]), None)).is_err());
    assert!(w.users_list().as_array().unwrap().is_empty(), "no admin was created by the refused requests");
    let _ = std::fs::remove_dir_all(&d);
}

// ----- the real server, over HTTPS, as a browser would use it -----

fn client() -> ureq::Agent {
    let tls = native_tls::TlsConnector::builder().danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true).build().unwrap();
    ureq::AgentBuilder::new().tls_connector(Arc::new(tls)).redirects(0).timeout(Duration::from_secs(20)).build()
}

/// (status, JSON or text body, Set-Cookie value, Location)
fn http(a: &ureq::Agent, base: &str, method: &str, path: &str, cookie: Option<&str>, csrf: bool, body: Option<Value>) -> (u16, Value, Option<String>, Option<String>) {
    let mut req = a.request(method, &format!("{base}{path}"));
    if let Some(c) = cookie { req = req.set("Cookie", &format!("{COOKIE}={c}")); }
    if csrf { req = req.set("X-Requested-With", "sshclaude"); }
    let res = match body { Some(b) => req.send_json(b), None => req.call() };
    let r = match res { Ok(r) => r, Err(ureq::Error::Status(_, r)) => r, Err(e) => panic!("{method} {path}: {e}") };
    let (code, set, loc) = (r.status(), r.header("set-cookie").map(String::from), r.header("location").map(String::from));
    let text = r.into_string().unwrap_or_default();
    (code, serde_json::from_str(&text).unwrap_or(Value::String(text)), set, loc)
}

fn sid(set: &Option<String>) -> String {
    set.as_ref().unwrap().split(';').next().unwrap().trim_start_matches(&format!("{COOKIE}=")).to_string()
}

#[test]
fn a_flood_of_wrong_passwords_is_cut_off_instead_of_every_request_paying_for_a_hash() {
    let (w, d) = web("flood");
    w.users_add("root", "a long admin password", Role::Admin).unwrap();
    let addr = tauri::async_runtime::block_on(w.start_on("127.0.0.1:0".parse().unwrap())).unwrap();
    let (base, a) = (format!("https://127.0.0.1:{}", addr.port()), client());
    // 16 at once from one address, all passing the first lockout check. At most HASHES_AT_ONCE run together, and the requests
    // that wait their turn find the address locked (5 failures) when it comes.
    let codes: Vec<u16> = std::thread::scope(|s| {
        let jobs: Vec<_> = (0..16).map(|_| s.spawn(|| http(&a, &base, "POST", "/api/login", None, true, Some(json!({"user": "root", "password": "wrong password"}))).0)).collect();
        jobs.into_iter().map(|j| j.join().unwrap()).collect()
    });
    assert!(codes.iter().all(|c| *c == 401 || *c == 429), "{codes:?}");
    let (hashed, refused) = (codes.iter().filter(|c| **c == 401).count(), codes.iter().filter(|c| **c == 429).count());
    assert!(hashed >= 5 && refused >= 16 - 8, "hashed {hashed}, refused {refused}: {codes:?}");
    w.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_server_signs_users_in_checks_roles_and_closes_everything_else() {
    let (w, d) = web("server");
    w.users_add("root", "a long admin password", Role::Admin).unwrap();
    w.users_add("op", "operator password 1", Role::Operator).unwrap();
    w.users_add("view", "viewer password 1", Role::Viewer).unwrap();
    let addr = tauri::async_runtime::block_on(w.start_on("127.0.0.1:0".parse().unwrap())).unwrap();
    let (base, a) = (format!("https://127.0.0.1:{}", addr.port()), client());
    let login = |user: &str, pw: &str| http(&a, &base, "POST", "/api/login", None, true, Some(json!({"user": user, "password": pw})));

    // not signed in: pages go to the sign-in page, calls are refused
    let (code, _, _, loc) = http(&a, &base, "GET", "/", None, false, None);
    assert_eq!((code, loc.as_deref()), (303, Some("/login")));
    let (code, body, ..) = http(&a, &base, "GET", "/login", None, false, None);
    assert!(code == 200 && body.as_str().unwrap().contains("Sign in"));
    assert_eq!(http(&a, &base, "POST", "/api/invoke", None, true, Some(json!({"cmd": "config_load"}))).0, 401);
    assert_eq!(http(&a, &base, "GET", "/app.js", None, false, None).0, 401, "the UI's files need a sign-in too");
    assert_eq!(http(&a, &base, "GET", "/ws", None, false, None).0, 401);

    // sign-in: the CSRF header is required, wrong passwords are refused, the cookie is locked down
    assert_eq!(http(&a, &base, "POST", "/api/login", None, false, Some(json!({"user": "root", "password": "a long admin password"}))).0, 403);
    assert_eq!(login("root", "wrong password").0, 401);
    assert_eq!(login("nobody", "a long admin password").0, 401);
    let (code, body, set, _) = login("root", "a long admin password");
    assert_eq!((code, body["role"].as_str()), (200, Some("admin")));
    let flags = set.clone().unwrap();
    assert!(flags.contains("HttpOnly") && flags.contains("Secure") && flags.contains("SameSite=Strict"), "{flags}");
    let admin = sid(&set);

    // the page carries the shim; the shim itself and the UI's files are served; nothing outside them is
    let (_, page, ..) = http(&a, &base, "GET", "/", Some(&admin), false, None);
    assert!(page.as_str().unwrap().contains("<script src=\"/__web/shim.js\"></script>"));
    assert!(http(&a, &base, "GET", "/__web/shim.js", Some(&admin), false, None).1.as_str().unwrap().contains("__TAURI__"));
    assert_eq!(http(&a, &base, "GET", "/app.js", Some(&admin), false, None).0, 200);
    assert_eq!(http(&a, &base, "GET", "/missing.js", Some(&admin), false, None).0, 404);
    assert_eq!(http(&a, &base, "GET", "/api/me", Some(&admin), false, None).1["user"], "root");

    // calls: needs the header, then the role
    let call = |cookie: &str, cmd: &str, args: Value| http(&a, &base, "POST", "/api/invoke", Some(cookie), true, Some(json!({"cmd": cmd, "args": args})));
    assert_eq!(http(&a, &base, "POST", "/api/invoke", Some(&admin), false, Some(json!({"cmd": "config_load"}))).0, 403, "no CSRF header");
    let (code, body, ..) = call(&admin, "config_save", json!({"config": {"x": 1}}));
    assert_eq!((code, &body["ok"]["cmd"]), (200, &json!("config_save")), "{body}");
    assert_eq!(call(&admin, "vault_unlock", json!({})).1["error"], "it failed", "an error from the app comes back as an error");
    for never in ["quit", "export_sessions", "vault_backup", "prompt_open", "not_a_command"] {
        assert_eq!(call(&admin, never, json!({})).0, 404, "{never} does not exist for the web, even for an admin");
    }
    let (_, _, set, _) = login("op", "operator password 1");
    let op = sid(&set);
    assert_eq!(call(&op, "ssh_write", json!({"id": 1, "data": "x"})).0, 200);
    assert_eq!(call(&op, "config_load", json!({})).0, 200);
    for admin_only in ["config_save", "vault_reveal", "plugin_write", "pty_start", "web_users_list", "web_users_add", "web_audit"] {
        let (code, body, ..) = call(&op, admin_only, json!({}));
        assert!(code == 403 && body["error"].as_str().unwrap().contains("operator"), "{admin_only}: {code} {body}");
    }
    let (_, _, set, _) = login("view", "viewer password 1");
    let view = sid(&set);
    assert_eq!(call(&view, "config_load", json!({})).0, 200);
    for c in ["ssh_write", "ssh_connect", "plugin_run", "secret_resolve"] {
        assert_eq!(call(&view, c, json!({})).0, 403, "a viewer cannot {c}");
    }
    assert_eq!(call(&view, "web_me", json!({})).1["ok"]["role"], "viewer");

    // user management over the web, for admins; the guard against locking everyone out holds
    assert_eq!(call(&admin, "web_users_add", json!({"name": "new1", "password": "another long password", "role": "viewer"})).0, 200);
    assert_eq!(call(&admin, "web_users_add", json!({"name": "new1", "password": "another long password", "role": "viewer"})).0, 400);
    assert_eq!(call(&admin, "web_users_add", json!({"name": "new2", "password": "another long password", "role": "boss"})).0, 400);
    assert!(call(&admin, "web_users_list", json!({})).1["ok"].as_array().unwrap().iter().any(|u| u["name"] == "new1"));
    assert_eq!(call(&admin, "web_users_set", json!({"name": "root", "disabled": true})).0, 400, "cannot disable the only admin");
    // a disabled user is out at once, with the cookie they already had
    assert_eq!(call(&admin, "web_users_set", json!({"name": "op", "disabled": true})).0, 200);
    assert_eq!(call(&op, "config_load", json!({})).0, 401);
    assert_eq!(login("op", "operator password 1").0, 401);
    // a changed role ends that user's sessions (so a live stream cannot keep the old role); signing in again gives the new one
    assert_eq!(call(&admin, "web_users_set", json!({"name": "view", "role": "operator"})).0, 200);
    assert_eq!(call(&view, "ssh_write", json!({"id": 1, "data": "x"})).0, 401);
    let (code, _, set, _) = login("view", "viewer password 1");
    assert_eq!(code, 200);
    let view = sid(&set);
    assert_eq!(call(&view, "ssh_write", json!({"id": 1, "data": "x"})).0, 200);
    // a new password ends that user's sessions
    assert_eq!(call(&admin, "web_users_set", json!({"name": "view", "password": "a different password"})).0, 200);
    assert_eq!(call(&view, "config_load", json!({})).0, 401);
    assert_eq!(login("view", "a different password").0, 200);

    // the audit log says who did what, and holds no passwords
    let log = w.audit_tail(100).join("\n");
    assert!(log.contains("| root | signed in") && log.contains("sign-in failed") && log.contains("refused config_save (needs admin)") && log.contains("web_users_add new1"), "{log}");
    assert!(!log.contains("password 1") && !log.contains("admin password"), "{log}");

    // signing out ends the session
    assert_eq!(http(&a, &base, "POST", "/api/logout", Some(&admin), true, None).0, 200);
    assert_eq!(call(&admin, "config_load", json!({})).0, 401);

    // five wrong passwords lock the address out, even for the right password
    for _ in 0..5 { assert_eq!(login("ghost", "nope nope nope").0, 401); }
    let (code, body, ..) = login("root", "a long admin password");
    assert!(code == 429 && body["error"].as_str().unwrap().contains("Try again in"), "{code} {body}");

    // stopping closes the door
    w.stop();
    std::thread::sleep(Duration::from_millis(300));
    assert!(std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err(), "still listening after stop");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_event_stream_checks_where_it_was_opened_from_and_ends_at_once_when_the_user_is_disabled() {
    use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, Message as M};
    let (w, d) = web("ws");
    w.users_add("root", "a long admin password", Role::Admin).unwrap();
    w.users_add("op", "operator password 1", Role::Operator).unwrap();
    let addr = tauri::async_runtime::block_on(w.start_on("127.0.0.1:0".parse().unwrap())).unwrap();
    let (base, a) = (format!("https://127.0.0.1:{}", addr.port()), client());
    let op = sid(&http(&a, &base, "POST", "/api/login", None, true, Some(json!({"user": "op", "password": "operator password 1"}))).2);
    let open = |origin: &str| {
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let tls = native_tls::TlsConnector::builder().danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true).build().unwrap().connect("127.0.0.1", tcp).unwrap();
        let mut req = format!("wss://127.0.0.1:{}/ws", addr.port()).into_client_request().unwrap();
        req.headers_mut().insert("Cookie", format!("{COOKIE}={op}").parse().unwrap());
        req.headers_mut().insert("Origin", origin.parse().unwrap());
        tungstenite::client(req, tls)
    };
    assert!(open("https://evil.example").is_err() && open(&format!("https://127.0.0.1:{}", addr.port() as u32 + 1)).is_err(), "another site, or another port of this host");
    let (mut ws, _) = open(&format!("https://127.0.0.1:{}", addr.port())).unwrap();
    // events arrive (other tests publish on the same bus, so look for this one)
    let mut got = false;
    for _ in 0..50 {
        publish("ssh-renamed", &json!({"id": 4242, "mark": "before"}));
        if let Ok(M::Text(t)) = ws.read() { if t.contains("\"before\"") { got = true; break; } }
    }
    assert!(got, "the stream works");
    std::thread::sleep(Duration::from_millis(300)); // let the stream's first (immediate) 30 s tick pass, so it is not what ends the stream below
    w.users_set("op", None, Some(true), None).unwrap();
    publish("ssh-renamed", &json!({"id": 4242, "mark": "after"}));
    let start = Instant::now();
    loop {
        match ws.read() {
            Ok(M::Text(t)) => assert!(!t.contains("\"after\""), "a disabled user still got an event"),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => panic!("the stream is still open"),
            Err(_) => break, // closed: what we want
        }
        assert!(start.elapsed() < Duration::from_secs(4), "the stream did not end at once");
    }
    w.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_audit_log_keeps_one_line_per_entry_whatever_a_stranger_types() {
    let (w, d) = web("audit");
    w.sh.audit("10.0.0.1", "a\u{1b}[2Jb\u{202e}c|d\ne\u{2028}f\u{200b}", "sign-in failed");
    let lines = w.audit_tail(10);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].ends_with("| 10.0.0.1 | a [2Jb c d e f  | sign-in failed"), "{lines:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_command_whose_page_goes_away_still_leaves_an_audit_line() {
    let (w, d) = web("cutoff");
    let mut done = AuditLine { sh: w.sh.clone(), ip: "10.0.0.1".into(), user: "op".into(), what: "ssh_connect".into(), how: "cut off (the page went away)" };
    done.how = "ok";
    drop(done);
    drop(AuditLine { sh: w.sh.clone(), ip: "10.0.0.1".into(), user: "op".into(), what: "ssh_close".into(), how: "cut off (the page went away)" }); // the request was dropped
    let lines = w.audit_tail(10);
    assert!(lines[0].ends_with("| op | ssh_connect ok") && lines[1].ends_with("| op | ssh_close cut off (the page went away)"), "{lines:?}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_connection_log_is_off_by_default_and_the_choice_is_saved() {
    assert!(!Config::default().log_connections, "off by default");
    let (w, d) = web("connlog");
    assert_eq!(w.status()["logConnections"], false);
    w.set_log(true).unwrap();
    assert_eq!(w.status()["logConnections"], true);
    assert!(w.status()["logFile"].as_str().unwrap().ends_with("web-connections.log"));
    let again = Web::new(d.clone(), Arc::new(Stub));
    assert_eq!(again.status()["logConnections"], true, "it is kept in web.json");
    assert!(loggable("/") && loggable("/login") && loggable("/api/login") && loggable("/ws"));
    assert!(!loggable("/api/invoke") && !loggable("/core.js") && !loggable("/vendor/xterm.js"), "commands and files are not logged");
    let _ = std::fs::remove_dir_all(d);
}

struct Watch(Arc<Mutex<Vec<String>>>);
impl Backend for Watch {
    fn event_allowed(&self, _: &str, _: Role, _: &str, _: &Value) -> bool { true }
    fn invoke(&self, _: &str, _: Value, _: Role, _: &str) -> Fut { Box::pin(async { Ok(json!(null)) }) }
    fn asset(&self, _: &str) -> Option<(Vec<u8>, String)> { None }
    fn user_gone(&self, user: &str) { self.0.lock().unwrap().push(user.to_string()); }
}

#[test]
fn a_role_change_signs_the_user_out_and_losing_admin_ends_their_terminals() {
    let d = tmp("rolechange");
    let gone = Arc::new(Mutex::new(vec![]));
    let w = Web::new(d.clone(), Arc::new(Watch(gone.clone())));
    for (n, r) in [("root", Role::Admin), ("bob", Role::Admin), ("op", Role::Operator), ("del", Role::Operator)] { w.users_add(n, "a long password 1", r).unwrap(); }
    let sign_in = |n: &str| w.sh.auth.lock().unwrap().start(format!("sid-{n}"), n.to_string());
    let signed_in = |n: &str| w.sh.auth.lock().unwrap().sessions.contains_key(&format!("sid-{n}"));
    for n in ["bob", "op", "del"] { sign_in(n); }
    w.users_set("op", Some(Role::Admin), None, None).unwrap(); // promoted: signs in again, keeps the terminals it has (none)
    assert!(!signed_in("op") && gone.lock().unwrap().is_empty());
    w.users_set("bob", Some(Role::Operator), None, None).unwrap(); // demoted: the live stream must not keep admin events
    assert!(!signed_in("bob"));
    assert_eq!(*gone.lock().unwrap(), vec!["bob".to_string()], "and the terminals bob started are ended");
    w.users_delete("del").unwrap();
    assert!(!signed_in("del"));
    assert_eq!(gone.lock().unwrap().last().map(String::as_str), Some("del"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_damaged_web_json_is_refused_and_left_alone_instead_of_dropping_every_user() {
    let d = tmp("damaged");
    std::fs::write(d.join("web.json"), "{ not json").unwrap();
    let w = Web::new(d.clone(), Arc::new(Stub));
    assert!(w.damaged().is_some_and(|why| why.contains("damaged")), "a headless start says why, not \"the web interface is off\"");
    assert!(w.users_add("root", "a long admin password", Role::Admin).unwrap_err().contains("damaged"));
    assert!(tauri::async_runtime::block_on(w.start_if_enabled()).unwrap_err().contains("damaged"), "the server does not start as if there were no users");
    assert_eq!(std::fs::read_to_string(d.join("web.json")).unwrap(), "{ not json", "the file is untouched");
    std::fs::remove_file(d.join("web.json")).unwrap(); // fixed by deleting it: a fresh start
    let w = Web::new(d.clone(), Arc::new(Stub));
    assert!(w.damaged().is_none());
    w.users_add("root", "a long admin password", Role::Admin).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}
