// What the AI sees: a shared Hub holding every open SSH session (one per UI tab), exposed on one local port:
//   /mcp                MCP (streamable HTTP, JSON only) for MCP-capable CLIs
//   /send /screen /sessions   plain HTTP used by the `sshctl` helper so ANY CLI that can run a shell command works
// A session is picked by name (or id) via the `session` tool argument / `X-Session` header; default = the active tab.
// Every request must carry `Authorization: Bearer <token>`. The token is random per launch and only handed to the
// app's own terminals (env SSH_CLAUDE_TOKEN) and the generated MCP config, so other local programs can't drive the app.
use crate::bridge::Bridge;
use crate::ssh::Session;
use axum::{extract::State, http::{HeaderMap, Request, StatusCode}, middleware::{self, Next}, response::{IntoResponse, Response}, routing::{get, post}, Json, Router};
use serde_json::{json, Value};
use crate::policy::{self, Action, Source};
use std::sync::{atomic::{AtomicBool, AtomicU32, Ordering}, Arc, Mutex, RwLock};
use std::time::Duration;
use std::collections::HashMap;
use crate::scope::{self, Kind, Mode, Viewer};

/// What the user decided in the review box: the command to send (and whether they changed it), or why nothing is sent.
/// Blank a SHORT secret only where it stands alone (not inside a longer word or number), so "ab" hides a secret "ab" but not "table".
fn replace_word(text: &str, secret: &str) -> String {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let (mut out, mut from) = (String::new(), 0);
    while let Some(i) = text[from..].find(secret).map(|i| i + from) {
        let end = i + secret.len();
        out.push_str(&text[from..i]);
        out.push_str(if word(text[..i].chars().next_back()) || word(text[end..].chars().next()) { secret } else { "[secret]" });
        from = end;
    }
    out.push_str(&text[from..]);
    out
}

fn review_outcome(reply: Result<Value, String>, original: &str) -> Result<(String, bool), String> {
    let v = reply?;
    if v["send"] != true {
        return Err("The user did not send this command. Do not retry it or look for another way; ask the user what they want.".into());
    }
    let text = v["text"].as_str().unwrap_or(original).trim_end().to_string();
    if text.trim().is_empty() {
        return Err("The user cleared the command, so nothing was sent.".into());
    }
    let edited = text != original.trim_end();
    Ok((text, edited))
}

struct Entry {
    id: u32,
    name: String,
    info: String, // user@host:port
    session: Arc<Session>,
    pager: (String, String), // (turn pager off, restore pager); empty = skip
}

pub struct Hub {
    sessions: Mutex<Vec<Entry>>,
    active: Mutex<HashMap<String, u32>>, // the default tab: one per viewer, or one for everyone when shared; lock order: sessions, then active
    next: AtomicU32,
    pub tftp: crate::tftp::Tftp, // the built-in TFTP server; the user turns it on and off, the AI only reads its state
    policy: RwLock<Arc<policy::Engine>>, // what the AI and plugins may send: see policy.rs
    secrets: Mutex<Vec<String>>, // values the app filled in from a vault; never shown to the AI
    pub bridge: Bridge,
    pub scope: scope::Scope, // who owns each session and terminal, and who may see what
    tokens: Mutex<Vec<(String, Viewer, Option<u32>)>>, // AI tokens: the app's own (the desktop window), and one per terminal a web user started
}

/// The longest an AI may make one command wait: a command that never stops printing holds the session's run lock until then.
const MAX_WAIT_MS: u64 = 600_000;

/// Actions that only look. Everything else changes the app and waits for the user to approve it in the window.
fn is_read(action: &str) -> bool {
    ["status", "sessions", "netbox_preview", "settings_get", "prompt_get", "plugin_list", "plugin_run", "plugin_read", "policy_get", "tftp_status"].contains(&action)
}

/// `name`, made unique among `others` ("core (2)").
fn unique_name(others: &[&str], name: &str) -> String {
    let (mut unique, mut n) = (name.to_string(), 2);
    while others.iter().any(|o| o.eq_ignore_ascii_case(&unique)) {
        unique = format!("{name} ({n})");
        n += 1;
    }
    unique
}

/// A tab name as a connect command gives it, held to what a rename allows (no control characters, at most 100 bytes). Cleaned rather than
/// refused: the connection is already up when the name is registered.
fn tab_name(name: &str) -> String {
    let mut n: String = name.chars().map(|c| if c.is_control() { '_' } else { c }).collect(); // `_`, not a space, so a name of only controls is not left empty
    while n.len() > 100 { n.pop(); }
    n.trim().to_string()
}

fn names(v: &[&Entry]) -> String {
    if v.is_empty() { "(none)".into() } else { v.iter().map(|e| e.name.clone()).collect::<Vec<_>>().join(", ") }
}

impl Hub {
    pub fn new(token: String) -> Self {
        Self { sessions: Mutex::new(vec![]), tftp: Default::default(), active: Mutex::new(HashMap::new()), next: AtomicU32::new(1), policy: RwLock::new(Arc::new(policy::Policy::review().compile().expect("the built-in policy compiles"))), secrets: Mutex::new(vec![]), bridge: Bridge::new(), scope: Default::default(), tokens: Mutex::new(vec![(token, Viewer::desktop(), None)]) } // starts in Review
    }

    pub fn policy(&self) -> Arc<policy::Engine> {
        self.policy.read().unwrap().clone()
    }
    pub fn set_policy(&self, engine: policy::Engine) {
        *self.policy.write().unwrap() = Arc::new(engine);
    }

    /// The text for the AI when its commands are refused: which line, which rule. The window is told too, so the user sees it.
    fn blocked(&self, engine: &policy::Engine, v: &policy::SetVerdict, session: &str) -> String {
        let hits: Vec<&policy::Item> = v.items.iter().filter(|i| i.verdict.action == Action::Block).collect();
        self.bridge.notify("policy_blocked", json!({"source": "ai", "session": session, "lines": hits.iter().map(|i| json!({"line": i.line, "rule": i.verdict.rule, "why": engine.describe(&i.verdict)})).collect::<Vec<_>>()}));
        let first = hits[0];
        format!("Blocked by the user's policy, so NOTHING was sent: `{}` matched {}. Do not look for another way to run it. Say what you were trying to do and let the user decide; the policy is theirs to change (app_control policy_get shows it).",
                first.line, engine.describe(&first.verdict))
    }

    /// Ask the app window to do something. A change waits (up to 2 minutes) for the user to approve it.
    pub async fn app(&self, action: &str, args: Value) -> Result<String, String> {
        if action == "tftp_status" && self.bridge.enabled.load(Ordering::SeqCst) {
            // read-only and answered here, not by the window; with AI app control off, bridge.call refuses it.
            // Off the async threads: it reads the folder and looks up each session's host.
            let (st, sessions) = (self.tftp.status(), self.sessions_info());
            return tokio::task::spawn_blocking(move || tftp_text(st, sessions)).await.map_err(|e| e.to_string());
        }
        // A NetBox preview fetches the whole inventory; a change also waits up to 2 minutes for the user (the window gives up at 195 s).
        let wait = Duration::from_secs(match action { "netbox_preview" => 120, "plugin_run" => 200, a if is_read(a) => 30, _ => 200 });
        let v = self.bridge.call(action, args, wait).await?;
        Ok(self.scrub(v.as_str().map(String::from).unwrap_or_else(|| serde_json::to_string_pretty(&v).unwrap_or_default())))
    }
}

/// What the AI is told about the TFTP server (`st`, its status): on or off, and where a device should send files.
fn tftp_text(st: Value, sessions: Vec<Value>) -> String {
    if st["on"] != true {
        return "TFTP server: OFF. Only the user can turn it on (View, TFTP server); you cannot. If you need it, ask them.".into();
    }
    let port = st["port"].as_u64().unwrap_or(69);
    let mut out = format!("TFTP server: ON, UDP port {port}, folder {}.
Files are plain names in that one folder (no sub-folders). A file the device writes replaces one of the same name.
", st["dir"].as_str().unwrap_or(""));
    let files: Vec<String> = std::fs::read_dir(st["dir"].as_str().unwrap_or("")).into_iter().flatten().flatten()
        .filter(|e| e.path().is_file()).map(|e| format!("{} ({} bytes)", e.file_name().to_string_lossy(), e.metadata().map(|m| m.len()).unwrap_or(0))).collect();
    out.push_str(&format!("Files now: {}
", if files.is_empty() { "(none)".into() } else { files.join(", ") }));
    out.push_str("Only this computer, the addresses of the open sessions and the addresses the user listed may use it. A device that sends TFTP from a different address than the one you use for SSH (a loopback or source interface) is refused with an Access violation: tell the user to add that address under View, TFTP server.\n");
    out.push_str("Address each session should use to reach this computer:
");
    for s in sessions.iter().filter(|s| s["closed"] != true && !s["host"].as_str().unwrap_or("").is_empty()) {
        let host = s["host"].as_str().unwrap_or("");
        let ip = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|u| { u.connect((host, 9))?; u.local_addr() }).map(|a| a.ip().to_string());
        out.push_str(&format!("- {}: {}
", s["name"].as_str().unwrap_or(""), ip.unwrap_or_else(|_| "unknown (ask the user)".into())));
    }
    out.push_str(&format!("Use the device's own copy command through ssh_send, for example `copy running-config tftp://<address>/<name>` or `copy tftp://<address>/<name> flash:`.{}", if port == 69 { "" } else { " The port is not 69, and many devices can only use 69: tell the user if the copy fails." }));
    out
}

impl Hub {
    /// Remember secret values the app has just typed for the user, so they are blanked out of what the AI can read.
    pub fn add_secrets(&self, values: Vec<String>) {
        let mut g = self.secrets.lock().unwrap();
        for v in values.into_iter().filter(|v| !v.is_empty()) {
            if !g.contains(&v) {
                g.push(v);
            }
        }
        let extra = g.len().saturating_sub(2000); // a bound on memory, far beyond one session's worth
        g.drain(..extra);
    }

    fn scrub(&self, s: String) -> String {
        let mut secrets = self.secrets.lock().unwrap().clone();
        secrets.sort_by_key(|v| std::cmp::Reverse(v.len())); // longest first, so a secret that starts another does not leave the other's tail
        secrets.iter().fold(s,|t, v| if v.chars().count() < 4 { replace_word(&t, v) } else { t.replace(v.as_str(), "[secret]") })
    }

    /// A new session id. Its owner is the current viewer from this moment on, so what the session prints while it is still connecting
    /// (the login banner) already goes only to the people who may see it.
    pub fn alloc_id(&self) -> u32 {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        self.scope.register(Kind::Ssh, id, &scope::viewer().name);
        id
    }

    /// Register a session; returns its final name (made unique, so the AI can address it unambiguously).
    pub fn add(&self, id: u32, name: &str, info: String, session: Arc<Session>, pager: (String, String)) -> String {
        let mut v = self.sessions.lock().unwrap();
        let unique = unique_name(&v.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), &tab_name(name));
        v.push(Entry { id, name: unique.clone(), info, session, pager });
        let owner = scope::viewer().name; // whoever opens a session owns it
        self.scope.register(Kind::Ssh, id, &owner);
        self.active.lock().unwrap().entry(self.akey_of(&owner)).or_insert(id);
        unique
    }

    /// Rename an open session; returns the final (unique) name.
    pub fn rename(&self, id: u32, name: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 100 || name.chars().any(|c| c.is_control()) {
            return Err("The name must be 1 to 100 characters with no control characters.".into());
        }
        let mut v = self.sessions.lock().unwrap();
        let others: Vec<&str> = v.iter().filter(|e| e.id != id).map(|e| e.name.as_str()).collect();
        let unique = unique_name(&others, name);
        let e = v.iter_mut().find(|e| e.id == id && self.scope.visible_now(Kind::Ssh, id)).ok_or("That session is not open.")?;
        e.name = unique.clone();
        Ok(unique)
    }

    pub fn remove(&self, id: u32) {
        let mut v = self.sessions.lock().unwrap();
        v.retain(|e| e.id != id);
        self.active.lock().unwrap().retain(|_, cur| *cur != id); // whoever had it as the default tab falls back to their latest
    }

    pub fn get(&self, id: u32) -> Option<Arc<Session>> {
        self.sessions.lock().unwrap().iter().find(|e| e.id == id && self.scope.visible_now(Kind::Ssh, id)).map(|e| e.session.clone())
    }

    pub fn set_active(&self, id: u32) {
        if self.scope.visible_now(Kind::Ssh, id) {
            self.active.lock().unwrap().insert(self.akey(), id);
        }
    }

    /// Whose default tab: the current viewer's, or everyone's when sessions are shared.
    fn akey_of(&self, name: &str) -> String {
        if self.scope.mode() == Mode::Shared { String::new() } else { name.to_string() }
    }
    fn akey(&self) -> String {
        self.akey_of(&scope::viewer().name)
    }

    /// An AI token for a terminal a web user started: whoever holds it is that user, so their Claude reaches only what they may see.
    pub fn add_token(&self, token: String, v: Viewer, pty: u32) {
        self.tokens.lock().unwrap().push((token, v, Some(pty)));
    }
    pub fn remove_tokens_of(&self, pty: u32) {
        self.tokens.lock().unwrap().retain(|t| t.2 != Some(pty));
    }
    /// Who a token belongs to. Every token is compared, in constant time each, so none can be guessed from response timing.
    fn viewer_for(&self, token: &str) -> Option<Viewer> {
        self.tokens.lock().unwrap().iter().fold(None, |found, (t, v, _)| if crate::vault::same(t.as_bytes(), token.as_bytes()) { Some(v.clone()) } else { found })
    }

    /// The hosts (addresses or names) of the open SSH sessions, whoever owns them, for the TFTP server's list of who may use it.
    pub fn session_hosts(&self) -> Vec<String> {
        self.info(true).iter().filter(|s| s["closed"] != true).filter_map(|s| s["host"].as_str().filter(|h| !h.is_empty()).map(String::from)).collect()
    }

    pub fn set_pager(&self, id: u32, off: String, on: String) {
        if let Some(e) = self.sessions.lock().unwrap().iter_mut().find(|e| e.id == id && self.scope.visible_now(Kind::Ssh, id)) {
            e.pager = (off, on);
        }
    }

    fn resolve(&self, which: Option<&str>) -> Result<(Arc<Session>, (String, String), String), String> {
        let v = self.sessions.lock().unwrap();
        let mine: Vec<&Entry> = v.iter().filter(|e| self.scope.visible_now(Kind::Ssh, e.id)).collect(); // only what the asker may see
        let e = match which.map(str::trim).filter(|w| !w.is_empty()) {
            Some(w) => *mine
                .iter()
                .find(|e| e.name.eq_ignore_ascii_case(w) || e.id.to_string() == w)
                .ok_or_else(|| format!("no session named {w:?}. Open sessions: {}", names(&mine)))?,
            None => {
                let a = self.active.lock().unwrap().get(&self.akey()).copied();
                *a.and_then(|a| mine.iter().find(|e| e.id == a))
                    .or_else(|| mine.last())
                    .ok_or("no SSH session is open: ask the user to connect first")?
            }
        };
        if e.session.is_closed() {
            return Err(format!("session {:?} is disconnected", e.name));
        }
        Ok((e.session.clone(), self.pager_of(e), e.name.clone()))
    }

    /// The session's pager commands, typed around the AI's: the AI can set them (app_control edit), so one the policy blocks is left out.
    fn pager_of(&self, e: &Entry) -> (String, String) {
        let engine = self.policy();
        let ok = |c: &String| if c.is_empty() || engine.evaluate(c, Source::Ai).action == Action::Block { String::new() } else { c.clone() };
        (ok(&e.pager.0), ok(&e.pager.1))
    }

    pub fn list(&self) -> String {
        let v = self.sessions.lock().unwrap();
        let a = self.active.lock().unwrap().get(&self.akey()).copied();
        let mine: Vec<&Entry> = v.iter().filter(|e| self.scope.visible_now(Kind::Ssh, e.id)).collect();
        if mine.is_empty() {
            return "no SSH sessions are open".into();
        }
        mine.iter()
            .map(|e| {
                let state = if e.session.is_closed() { "disconnected" } else { "connected" };
                let act = if Some(e.id) == a { " [active]" } else { "" };
                format!("- {} ({}) {state}{act}", e.name, e.info)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The open sessions as data, for a window that has to show them (the desktop window and every web page share them).
    pub fn sessions_info(&self) -> Vec<Value> {
        self.info(false)
    }

    /// `all` = every session, whoever owns it (for the app's own use); otherwise only what the current viewer may see.
    fn info(&self, all: bool) -> Vec<Value> {
        let v = self.sessions.lock().unwrap();
        let active = self.active.lock().unwrap().get(&self.akey()).copied();
        v.iter().filter(|e| all || self.scope.visible_now(Kind::Ssh, e.id)).map(|e| {
            let (user, host) = match e.info.split_once('@') {
                Some((u, rest)) => (u.to_string(), rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest).to_string()),
                None => (String::new(), String::new()), // a serial console
            };
            let (_, rows, cols) = e.session.snapshot();
            let health = e.session.health().map(|r| json!({"warn": r.warn, "text": r.text}));
            json!({"id": e.id, "name": e.name, "info": e.info, "user": user, "host": host, "closed": e.session.is_closed(),
                   "active": Some(e.id) == active, "rows": rows, "cols": cols, "health": health})
        }).collect()
    }

    pub fn snapshot(&self, id: u32) -> Option<(Vec<u8>, u16, u16)> {
        self.sessions.lock().unwrap().iter().find(|e| e.id == id && self.scope.visible_now(Kind::Ssh, id)).map(|e| e.session.snapshot())
    }

    pub fn screen(&self, which: Option<&str>) -> Result<String, String> {
        Ok(self.scrub(self.resolve(which)?.0.screen()))
    }

    /// One command, or several lines typed as separate commands (text containing line breaks).
    pub async fn run(&self, which: Option<&str>, cmd: &str, max_wait_ms: u64) -> Result<String, String> {
        self.run_batch(which, vec![cmd.to_string()], max_wait_ms).await
    }

    /// A set of commands, sent in order. If any of them is not read-only, the WHOLE set is shown to the user at once in the
    /// review box (Review mode), who can edit it and send it or cancel. Nothing reaches the device before that.
    pub async fn run_batch(&self, which: Option<&str>, commands: Vec<String>, max_wait_ms: u64) -> Result<String, String> {
        if commands.iter().any(|c| c.contains("{{secret:")) {
            return Err("These commands contain {{secret:...}} placeholders. The app fills those in only when the USER pastes: call app_control propose_commands with the commands so the user reviews them and pastes. Do not try to send them yourself.".into());
        }
        match self.run_batch_inner(which, commands, max_wait_ms.min(MAX_WAIT_MS)).await {
            Ok(o) => Ok(self.scrub(o)),
            Err(e) => Err(self.scrub(e)),
        }
    }

    async fn run_batch_inner(&self, which: Option<&str>, commands: Vec<String>, max_wait_ms: u64) -> Result<String, String> {
        let (session, (off, on), name) = self.resolve(which)?;
        let (mut cmds, skipped) = clean_batch(&commands.join("\n"));
        if cmds.is_empty() {
            return Err("There is nothing to send. The app turns the pager off and on by itself, so terminal length, width and pager commands are left out.".into());
        }
        let mut note = String::new();
        if skipped > 0 {
            note.push_str(&format!("[Left out {skipped} terminal length/width/pager line{}: the app manages paging itself.]\n", if skipped == 1 { "" } else { "s" }));
        }
        // The user's policy decides, line by line from the top down: allow, confirm (the whole set goes to the edit box) or block.
        let engine = self.policy();
        let verdict = engine.evaluate_set(&cmds, Source::Ai);
        if verdict.action == Action::Block {
            return Err(self.blocked(&engine, &verdict, &name));
        }
        if verdict.action == Action::Confirm {
            let joined = cmds.join("\n");
            let reasons: Vec<Value> = verdict.items.iter().filter(|i| i.verdict.action == Action::Confirm)
                .map(|i| json!({"line": i.line, "why": engine.describe(&i.verdict), "rule": i.verdict.rule})).collect();
            let reply = self.bridge.ask("review_command", json!({"session": name, "command": joined, "count": cmds.len(), "skipped": skipped, "reasons": reasons}), self.bridge.review_wait()).await;
            let (text, edited) = review_outcome(reply, &joined)?;
            let (after, _) = clean_batch(&text);
            if after.is_empty() {
                return Err("The user cleared the commands, so nothing was sent.".into());
            }
            // what the user typed in the box is checked again: a block is a block, whoever edits. Against the policy as it is now: the box
            // can stay open for minutes, and the user may have tightened it meanwhile.
            let engine = self.policy();
            let again = engine.evaluate_set(&after, Source::Ai);
            if again.action == Action::Block {
                return Err(self.blocked(&engine, &again, &name));
            }
            if edited {
                note.push_str(&format!("[The user edited the commands before sending. What actually ran:\n{}]\n", after.join("\n")));
            }
            cmds = after;
        }
        exec_cmds(&session, off, on, &cmds, max_wait_ms, note).await
    }

    /// The same commands to several sessions at once. ONE box for all of them: the user sees which sessions, can untick some, and edit the
    /// commands. Nothing is sent before that, whatever the policy says about the lines (a block still refuses the whole thing).
    pub async fn run_many(&self, names: Vec<String>, commands: Vec<String>, max_wait_ms: u64) -> Result<String, String> {
        if commands.iter().any(|c| c.contains("{{secret:")) {
            return Err("These commands contain {{secret:...}} placeholders. Call app_control propose_commands instead.".into());
        }
        let max_wait_ms = max_wait_ms.min(MAX_WAIT_MS);
        let targets = self.targets(&names)?;
        let (cmds, skipped) = clean_batch(&commands.join("
"));
        if cmds.is_empty() {
            return Err("There is nothing to send. The app turns the pager off and on by itself, so terminal length, width and pager commands are left out.".into());
        }
        let all_names = targets.iter().map(|t| t.2.clone()).collect::<Vec<_>>();
        let engine = self.policy();
        let verdict = engine.evaluate_set(&cmds, Source::Ai);
        if verdict.action == Action::Block {
            return Err(self.scrub(self.blocked(&engine, &verdict, &all_names.join(", "))));
        }
        let joined = cmds.join("
");
        let reasons: Vec<Value> = verdict.items.iter().filter(|i| i.verdict.action == Action::Confirm)
            .map(|i| json!({"line": i.line, "why": engine.describe(&i.verdict), "rule": i.verdict.rule})).collect();
        let reply = self.bridge.ask("review_command", json!({"session": all_names.join(", "), "sessions": all_names, "command": joined, "count": cmds.len(), "skipped": skipped, "reasons": reasons}), self.bridge.review_wait()).await;
        // the box has ticks only for more than one session; for one it sends no list, and the user's Send is for that one
        let chosen: Vec<String> = reply.as_ref().ok().and_then(|v| v["sessions"].as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_else(|| if all_names.len() == 1 { all_names.clone() } else { vec![] });
        let (text, edited) = review_outcome(reply, &joined)?;
        let (after, _) = clean_batch(&text);
        if after.is_empty() {
            return Err("The user cleared the commands, so nothing was sent.".into());
        }
        let engine = self.policy(); // as it is now, after the box (see run_batch_inner)
        let again = engine.evaluate_set(&after, Source::Ai);
        if again.action == Action::Block {
            return Err(self.scrub(self.blocked(&engine, &again, &all_names.join(", "))));
        }
        let targets: Vec<_> = targets.into_iter().filter(|t| chosen.iter().any(|c| c.eq_ignore_ascii_case(&t.2))).collect();
        if targets.is_empty() {
            return Err("The user unticked every session, so nothing was sent.".into());
        }
        let mut out = format!("[Sent to {} of {} session{} the user approved: {}.]
", targets.len(), all_names.len(), if all_names.len() == 1 { "" } else { "s" }, targets.iter().map(|t| t.2.as_str()).collect::<Vec<_>>().join(", "));
        if edited {
            out.push_str(&format!("[The user edited the commands before sending. What actually ran:
{}]
", after.join("
")));
        }
        for (session, (off, on), name) in targets { // one after another, so the output of each is clearly its own
            out.push_str(&format!("=== {name} ===
"));
            match exec_cmds(&session, off, on, &after, max_wait_ms, String::new()).await {
                Ok(o) => out.push_str(&o),
                Err(e) => out.push_str(&format!("{e}
")),
            }
        }
        Ok(self.scrub(out))
    }

    /// "all", or a list of session names, as the sessions to use (connected ones only for "all").
    fn targets(&self, names: &[String]) -> Result<Vec<(Arc<Session>, (String, String), String)>, String> {
        let mut out: Vec<(Arc<Session>, (String, String), String)> = vec![];
        if names.iter().any(|n| n.trim().eq_ignore_ascii_case("all")) {
            let v = self.sessions.lock().unwrap();
            out = v.iter().filter(|e| self.scope.visible_now(Kind::Ssh, e.id) && !e.session.is_closed()).map(|e| (e.session.clone(), self.pager_of(e), e.name.clone())).collect();
        } else {
            for n in names {
                let t = self.resolve(Some(n))?;
                if !out.iter().any(|o| o.2 == t.2) {
                    out.push(t);
                }
            }
        }
        if out.is_empty() {
            return Err("no connected SSH session to send to: ask the user to connect first".into());
        }
        Ok(out)
    }
}

/// Run the commands in one session, in order, and return what they printed (after `note`).
async fn exec_cmds(session: &Session, off: String, on: String, cmds: &[String], max_wait_ms: u64, note: String) -> Result<String, String> {
    // The pager is only managed around read-only commands. Changes (and configuration mode, where "terminal length" is invalid) get none.
    let all_read = cmds.iter().all(|c| policy::is_read_only(c));
    let (poff, pon) = if all_read { (off, on) } else { (String::new(), String::new()) };
    let mut out = note;
    for (i, c) in cmds.iter().enumerate() {
        // A change can sit silent while the device works (copy run start, write memory): wait for the prompt, for up to a minute at least.
        let sent = if all_read { session.run(c, &poff, &pon, Duration::from_millis(max_wait_ms)).await }
                   else { session.run_patient(c, &poff, &pon, Duration::from_millis(max_wait_ms.max(60_000))).await };
        let r = sent.map_err(|e| format!("{out}Stopped at line {} of {} ({c}): {e}", i + 1, cmds.len()))?;
        out.push_str(&r);
        if !r.ends_with('\n') {
            out.push('\n');
        }
        if !all_read && looks_failed(&r) && i + 1 < cmds.len() {
            out.push_str(&format!("[Stopped after line {} of {}: the device rejected it, so the other {} line{} not sent.]\n", i + 1, cmds.len(), cmds.len() - i - 1, if cmds.len() - i - 1 == 1 { " was" } else { "s were" }));
            break;
        }
    }
    Ok(out)

}

/// The app turns the pager off and on itself, and "terminal length 0" is invalid inside configuration mode, so these are never sent.
fn is_pager_line(l: &str) -> bool {
    let w: Vec<String> = l.split_whitespace().map(|x| x.to_lowercase()).collect();
    let is = |k: &str| ["length", "width", "pager"].contains(&k);
    match w.as_slice() {
        [t, k, ..] if t == "terminal" && is(k) => true,
        [t, n, k, ..] if t == "terminal" && n == "no" && is(k) => true,
        [s, ..] if s == "screen-length" => true,
        _ => false,
    }
}

/// A block of text as commands: one per line, no blank lines, no pager lines. Returns them and how many pager lines were dropped.
pub fn clean_batch(text: &str) -> (Vec<String>, usize) {
    let (mut out, mut skipped) = (vec![], 0);
    for l in text.replace('\r', "\n").split('\n') {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        if is_pager_line(l) {
            skipped += 1;
        } else {
            out.push(l.to_string());
        }
    }
    (out, skipped)
}

/// Did the device reject what it was sent? Cisco-style errors start with a %.
fn looks_failed(output: &str) -> bool {
    output.lines().any(|l| l.trim_start().starts_with('%'))
}

/// `ready` flips to true once the port is bound, so the UI can show whether AI tools can connect.
pub async fn serve(hub: Arc<Hub>, listener: std::net::TcpListener, ready: Arc<AtomicBool>) -> std::io::Result<()> {
    let app = Router::new()
        .route("/mcp", post(rpc))
        .route("/send", post(send_h))
        .route("/screen", get(screen_h))
        .route("/sessions", get(sessions_h))
        .route("/app", post(app_h))
        .layer(middleware::from_fn_with_state(hub.clone(), auth))
        .with_state(hub);
    let listener = tokio::net::TcpListener::from_std(listener)?; // already bound and non-blocking
    ready.store(true, Ordering::SeqCst);
    axum::serve(listener, app).await
}

/// Only this computer's own names: a web page reaching the port (DNS rebinding, a form posted to localhost) has a foreign Host or Origin.
/// The token already stops such a page; this is the check the MCP spec asks for on top.
fn local_request(h: &HeaderMap) -> bool {
    let loopback = |v: &str| {
        let v = v.to_ascii_lowercase();
        let host = v.rsplit_once(':').filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).map_or(v.as_str(), |(h, _)| h);
        ["127.0.0.1", "localhost", "[::1]"].contains(&host)
    };
    let origin = |v: &str| v.strip_prefix("http://").or_else(|| v.strip_prefix("https://")).is_some_and(|o| loopback(o.trim_end_matches('/')));
    h.get("host").map_or(true, |v| v.to_str().is_ok_and(loopback)) && h.get("origin").map_or(true, |v| v.to_str().is_ok_and(origin))
}

async fn auth(State(h): State<Arc<Hub>>, req: Request<axum::body::Body>, next: Next) -> Response {
    if !local_request(req.headers()) {
        return (StatusCode::FORBIDDEN, "only programs on this computer may use this server (the Host or Origin header is not local)").into_response();
    }
    let who = req.headers().get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).and_then(|t| h.viewer_for(t));
    match who {
        Some(v) => scope::VIEWER.scope(v, next.run(req)).await, // the request runs as the owner of the token
        None => (StatusCode::UNAUTHORIZED, "missing or wrong token (the app's terminals set SSH_CLAUDE_TOKEN)").into_response(),
    }
}

/// Body: {"action": "...", "args": {...}}
async fn app_h(State(h): State<Arc<Hub>>, body: String) -> (StatusCode, String) {
    let Ok(b) = serde_json::from_str::<Value>(&body) else { return (StatusCode::BAD_REQUEST, "the body must be JSON: {\"action\": ..., \"args\": {...}}".into()) };
    reply(h.app(b["action"].as_str().unwrap_or(""), b["args"].clone()).await)
}

fn reply(r: Result<String, String>) -> (StatusCode, String) {
    match r {
        Ok(t) => (StatusCode::OK, t),
        Err(e) => (StatusCode::FORBIDDEN, e),
    }
}
/// The session named in X-Session. sshctl sends a name like "zürich" as raw UTF-8, which `to_str` refuses: that must still pick
/// that session (or none), never fall back to the active tab.
fn session_header(h: &HeaderMap) -> Option<String> {
    h.get("x-session").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
}
async fn send_h(State(h): State<Arc<Hub>>, headers: HeaderMap, body: String) -> (StatusCode, String) {
    reply(h.run(session_header(&headers).as_deref(), &body, 10_000).await)
}
async fn screen_h(State(h): State<Arc<Hub>>, headers: HeaderMap) -> (StatusCode, String) {
    reply(h.screen(session_header(&headers).as_deref()))
}
async fn sessions_h(State(h): State<Arc<Hub>>) -> (StatusCode, String) {
    (StatusCode::OK, h.list())
}

fn tools() -> Value {
    let session = json!({"type": "string",
        "description": "Name of the session (the user's tab, SSH or serial console); see ssh_list_sessions. Defaults to the user's active tab, so always pass it when more than one session is open."});
    json!([
        {"name": "ssh_list_sessions",
         "description": "List the user's open sessions (tabs, SSH or serial console): name, where it connects (user@host:port, or serial port and line settings), connected/disconnected, and which is active.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "ssh_send",
         "description": "Type ONE command plus Enter into one of the user's live sessions (SSH or serial console), wait for it to finish, and return everything it printed. If you have more than one command for a task, do not call this repeatedly: send them all together with ssh_send_commands. Every command is checked against the user's policy (app_control policy_get shows it): an allowed command runs at once; some are shown to the user in a review box first, where they may edit it before it is sent, or cancel (you get an error: accept it, do not retry); some are blocked (you get an error naming the rule: do not look for a way around it). The result says if the user edited the command.",
         "inputSchema": {"type": "object", "properties": {
             "text": {"type": "string", "description": "Command to run"},
             "session": session,
             "max_wait_ms": {"type": "integer", "description": "Max time to wait for output (default 10000)"}},
           "required": ["text"]}},
        {"name": "ssh_send_commands",
         "description": "Send a SET of commands to one of the user's live sessions, in order, and return what they printed. Use this whenever a task needs more than one command, read-only or configuration. The policy judges the set as a whole: if ANY command matches a rule, the entire set is subject to that rule's action (one confirm means the whole set is confirmed, one block means the whole set is refused), so always send the complete set together, never split it up to get parts through. Send the whole set in ONE call (for example conf t, interface gi1/0/1, description test, end) so the user reviews all of it at once in a single box, where they can edit it before it is sent. Do not send configuration lines one at a time. Do not include terminal length, width or pager commands: the app handles paging and they are invalid in configuration mode, so they are left out. If a line is rejected (a line starting with %), the rest are not sent. Each line is checked against the user's policy (app_control policy_get shows it): if every line is allowed the set runs at once with no box; if any line needs confirmation the whole set goes to the user's box; if any line is blocked nothing is sent and the error names the rule.",
         "inputSchema": {"type": "object", "properties": {
             "commands": {"type": "array", "items": {"type": "string"}, "description": "The commands, one per element, in order"},
             "session": session,
             "sessions": {"type": "array", "items": {"type": "string"}, "description": "To send the SAME commands to several sessions, list their names, or [\"all\"] for every connected session, instead of 'session'. The user gets ONE box listing those sessions (they can untick some) and the commands, so never loop over sessions yourself. The result is grouped per session."},
             "max_wait_ms": {"type": "integer", "description": "Max time to wait for each command (default 10000)"}},
           "required": ["commands"]}},
        {"name": "ssh_read_screen",
         "description": "Return the current visible screen of one of the user's live sessions (SSH or serial console) without typing anything.",
         "inputSchema": {"type": "object", "properties": {"session": session}}},
        {"name": "app_control",
         "description": "Look at and change the ssh-claude app itself. Looking (status, sessions, settings_get, netbox_preview, plugin_list, plugin_run, plugin_read, policy_get, tftp_status) answers at once. Every change \
(open, close, add, edit, delete, apply_login, netbox_sync, settings_set) shows the user an Approve/Deny prompt in the app and waits up to 2 minutes; \
a denial or timeout comes back as an error, which you must accept and not retry. Actions: \
status {} | tftp_status {} says whether the user's built-in TFTP server is on, its port and folder, and the address each session should copy to (you cannot turn it on or off) | sessions {folder?, text?} lists saved sessions | open {name} connects a saved session | close {name} closes an open tab | \
add {name, host, port?, user?, folder?, credential?} (or type:'serial', port:'COM3', baud?) | edit {name, set:{field:value}} | delete {name} | \
apply_login {credential: login name, scope: all|netbox|folder:<path>|text:<match>, replace?, clear_key?} | \
netbox_preview {} shows what a sync would add/update/remove | netbox_sync {} applies it | \
plugin_list {} lists the user's plugins (the user's own scripts that build command sets) | plugin_run {plugin, session?, args?} runs one for a session and returns the commands it builds to YOU, not to the user; read them, then call propose_commands with them so the user reviews and edits them in the app's box (or ssh_send_commands to run them with review) | \
plugin_read {plugin} returns a plugin's files | plugin_save {plugin, files: {\"plugin.json\": {...manifest}, \"main.py\": \"...python...\"}} creates or replaces a plugin: the user sees the full code and approves it | plugin_delete {plugin} | \
vault_layout {path?} asks the USER to let you see the layout (field names and types, never values) of the vault secrets they allow for plugins; use it to write plugin.json vault requests | \
settings_get {} | settings_set {shell?, idleLock?, highlights?} (highlights is the keyword colors: a list of {color, re} rules, color one of red green yellow blue magenta cyan white bold, re a case-insensitive regular expression; null restores the defaults; settings_get shows the current rules) | prompt_get {} returns the path and text of your own instructions file | prompt_set {text} replaces that whole file (a backup is kept; it takes effect the next time Claude starts) | propose_commands {commands: text or list of lines, session?} shows commands to the USER in a box where they can edit, copy, or paste them into the session themselves; nothing runs unless they paste it, and you get back only what they did. Use it when the user asks you FOR commands rather than to run them. You can never unlock the vault, read a password, change AI read-only, change the NetBox address or token, or quit.",
         "inputSchema": {"type": "object", "properties": {
             "action": {"type": "string", "enum": crate::bridge::ACTIONS},
             "args": {"type": "object", "description": "Arguments for the action"}},
           "required": ["action"]}}
    ])
}

async fn call(h: &Hub, p: &Value) -> Value {
    let a = &p["arguments"];
    // a session given as a number (an id) or anything else names that, never "the active tab"
    let named = match &a["session"] { Value::Null => None, Value::String(s) => Some(s.clone()), v => Some(v.to_string()) };
    let which = named.as_deref();
    let out = match p["name"].as_str() {
        Some("ssh_list_sessions") => Ok(h.list()),
        Some("ssh_send") => match a["text"].as_str() {
            Some(t) => h.run(which, t, a["max_wait_ms"].as_u64().unwrap_or(10_000)).await,
            None => Err("missing 'text'".into()),
        },
        Some("ssh_send_commands") => match a["commands"].as_array() {
            Some(list) if !list.is_empty() && list.iter().all(|c| c.is_string()) && a["sessions"].as_array().is_some_and(|s| !s.is_empty()) =>
                h.run_many(a["sessions"].as_array().unwrap().iter().filter_map(|c| c.as_str().map(String::from)).collect(), list.iter().filter_map(|c| c.as_str().map(String::from)).collect(), a["max_wait_ms"].as_u64().unwrap_or(10_000)).await,
            Some(list) if !list.is_empty() && list.iter().all(|c| c.is_string()) =>
                h.run_batch(which, list.iter().filter_map(|c| c.as_str().map(String::from)).collect(), a["max_wait_ms"].as_u64().unwrap_or(10_000)).await,
            _ => Err("'commands' must be a non-empty list of strings".into()),
        },
        Some("ssh_read_screen") => h.screen(which),
        Some("app_control") => h.app(a["action"].as_str().unwrap_or(""), a["args"].clone()).await,
        other => Err(format!("unknown tool {other:?}")),
    };
    match out {
        Ok(t) => json!({"content": [{"type": "text", "text": t}]}),
        Err(e) => json!({"content": [{"type": "text", "text": e}], "isError": true}),
    }
}

async fn rpc(State(h): State<Arc<Hub>>, body: String) -> Response {
    let error = |id: Value, code: i32, message: String| Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})).into_response();
    let req = match serde_json::from_str::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        Ok(_) => return error(Value::Null, -32600, "one JSON-RPC request object per POST (batches are not supported)".into()),
        Err(e) => return error(Value::Null, -32700, format!("parse error: {e}")),
    };
    let Some(id) = req.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response(); // notification, no reply
    };
    if req.get("method").is_none() {
        return StatusCode::ACCEPTED.into_response(); // a response from the client: this server never asks, so nothing to match
    }
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": req["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "ssh-claude", "version": env!("CARGO_PKG_VERSION")}}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => call(&h, &req["params"]).await,
        "ping" => json!({}),
        m => return error(id, -32601, format!("unknown method {m}")),
    };
    Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw HTTP so the test needs no client crate. Returns (status, body).
    async fn http(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
        http_with(port, method, path, token, "Host: 127.0.0.1\r\n".as_bytes(), body).await
    }
    /// `head`: raw header lines (bytes, so a test can send what sshctl sends: UTF-8 in a header).
    async fn http_with(port: u16, method: &str, path: &str, token: Option<&str>, head: &[u8], body: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        let mut req = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
        req.extend_from_slice(head);
        req.extend_from_slice(format!("{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        s.write_all(&req).await.unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        (head.split_whitespace().nth(1).unwrap().parse().unwrap(), body.to_string())
    }

    // ----- who sees which sessions (scope.rs): fake sessions that print nothing and accept anything
    struct Quiet;
    impl std::io::Read for Quiet {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(20));
            Err(std::io::ErrorKind::TimedOut.into())
        }
    }
    struct Sink;
    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { Ok(b.len()) }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    impl crate::ssh::Console for Sink {
        fn set_break(&mut self, _: bool) -> Result<(), crate::ssh::Err> { Ok(()) }
    }
    /// A session opened by `who`, as the window or a web page would open it.
    fn open_as(h: &Hub, who: Viewer, name: &str) -> u32 {
        scope::VIEWER.sync_scope(who, || {
            let id = h.alloc_id();
            let s = Session::from_console(Quiet, Box::new(Sink), 24, 80, |_| {}, || {}).unwrap();
            h.add(id, name, "u@host:22".into(), Arc::new(s), (String::new(), String::new()));
            id
        })
    }
    fn seen_by(h: &Hub, who: Viewer) -> Vec<String> {
        scope::VIEWER.sync_scope(who, || h.sessions_info().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect())
    }

    #[test]
    fn each_viewer_sees_only_the_sessions_the_setting_allows() {
        let h = Hub::new("t".into());
        let (bob, alice) = (Viewer::web("bob", false), Viewer::web("alice", true));
        let _core = open_as(&h, Viewer::desktop(), "core");
        let b = open_as(&h, bob.clone(), "edge-b");
        let a = open_as(&h, alice.clone(), "edge-a");
        assert_eq!(seen_by(&h, bob.clone()).len(), 3, "shared: everyone sees every session");

        h.scope.set_mode(Mode::OwnDesktop);
        assert_eq!(seen_by(&h, bob.clone()), ["edge-b"]);
        assert_eq!(seen_by(&h, alice.clone()), ["edge-a"], "an admin too");
        assert_eq!(seen_by(&h, Viewer::desktop()).len(), 3, "the desktop window sees all");
        // what Bob's AI (or Bob's page) can reach: only his own, by every route
        scope::VIEWER.sync_scope(bob.clone(), || {
            assert!(h.list().contains("edge-b") && !h.list().contains("edge-a") && !h.list().contains("core"));
            assert!(h.resolve(Some("edge-a")).err().unwrap().contains("no session named"), "a session he may not see does not exist for him");
            assert_eq!(h.resolve(None).unwrap().2, "edge-b", "his default tab is one of his own");
            assert!(h.get(a).is_none() && h.snapshot(a).is_none() && h.rename(a, "mine").is_err());
            assert!(h.get(b).is_some() && h.snapshot(b).is_some() && h.rename(b, "edge-b2").is_ok());
            h.set_active(a); // not his: ignored
            assert_eq!(h.resolve(None).unwrap().2, "edge-b2");
        });

        h.scope.set_mode(Mode::OwnAdmins);
        assert_eq!(seen_by(&h, alice).len(), 3, "an admin sees all in own-admins");
        assert_eq!(seen_by(&h, bob.clone()), ["edge-b2"]);
        h.scope.set_mode(Mode::OwnStrict);
        assert_eq!(seen_by(&h, Viewer::desktop()), ["core"], "strict: even the desktop window sees only its own");
        h.scope.set_mode(Mode::Shared);
        assert_eq!(seen_by(&h, bob).len(), 3, "back to shared at any time");
        assert_eq!(h.session_hosts().len(), 3, "the app's own list (the TFTP allow-list) is not narrowed by who asks");
    }

    #[test]
    fn a_terminals_ai_token_belongs_to_whoever_started_it() {
        let h = Hub::new("app-token".into());
        let bob = Viewer::web("bob", false);
        h.add_token("bobs-token".into(), bob.clone(), 5);
        assert_eq!(h.viewer_for("app-token"), Some(Viewer::desktop()), "the app's own token is the desktop window's");
        assert_eq!(h.viewer_for("bobs-token"), Some(bob));
        assert!(h.viewer_for("bobs-toke").is_none() && h.viewer_for("").is_none());
        h.remove_tokens_of(5);
        assert!(h.viewer_for("bobs-token").is_none(), "the token stops working with the terminal");
        assert!(h.viewer_for("app-token").is_some());
    }

    #[tokio::test]
    async fn the_ai_server_answers_as_the_owner_of_the_token() {
        let (hub, port) = start().await;
        open_as(&hub, Viewer::desktop(), "core");
        open_as(&hub, Viewer::web("bob", false), "edge-b");
        hub.add_token("bobs-token".into(), Viewer::web("bob", false), 1);
        hub.scope.set_mode(Mode::OwnDesktop);
        let (_, desk) = http(port, "GET", "/sessions", Some("secret-token"), "").await;
        let (_, bobs) = http(port, "GET", "/sessions", Some("bobs-token"), "").await;
        assert!(desk.contains("core") && desk.contains("edge-b"), "{desk}");
        assert!(bobs.contains("edge-b") && !bobs.contains("core"), "{bobs}");
        let (code, msg) = http(port, "GET", "/screen", Some("bobs-token"), "").await;
        assert_eq!(code, 200, "{msg}"); // his default tab
        let (code, _) = http(port, "GET", "/sessions", Some("not-a-token"), "").await;
        assert_eq!(code, 401);
    }

    async fn start() -> (Arc<Hub>, u16) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let hub = Arc::new(Hub::new("secret-token".into()));
        let (h, ready) = (hub.clone(), Arc::new(AtomicBool::new(false)));
        tokio::spawn(async move { serve(h, l, ready).await.unwrap() });
        tokio::time::sleep(Duration::from_millis(150)).await;
        (hub, port)
    }

    #[tokio::test]
    async fn every_route_needs_the_token() {
        let (_hub, port) = start().await;
        for (m, p) in [("GET", "/sessions"), ("GET", "/screen"), ("POST", "/send"), ("POST", "/mcp"), ("POST", "/app")] {
            for tok in [None, Some("wrong"), Some("secret-toke"), Some("secret-token-x"), Some("")] {
                assert_eq!(http(port, m, p, tok, "{}").await.0, 401, "{m} {p} with {tok:?}");
            }
        }
        assert_eq!(http(port, "GET", "/sessions", Some("secret-token"), "").await, (200, "no SSH sessions are open".into()));
    }

    #[tokio::test]
    async fn app_requests_reach_the_window_and_come_back_over_http_and_mcp() {
        let (hub, port) = start().await;
        let b = hub.clone();
        hub.bridge.set_emitter(move |id, action, args| {
            let (b, action, args) = (b.clone(), action.to_string(), args.clone());
            tokio::spawn(async move { b.bridge.reply(id, action != "delete", json!(format!("{action}:{}", args["name"]))) });
        });
        let body = json!({"action": "open", "args": {"name": "core-1"}}).to_string();
        assert_eq!(http(port, "POST", "/app", Some("secret-token"), &body).await, (200, r#"open:"core-1""#.into()));
        let denied = json!({"action": "delete", "args": {"name": "x"}}).to_string();
        assert_eq!(http(port, "POST", "/app", Some("secret-token"), &denied).await.0, 403);
        let bad = json!({"action": "quit", "args": {}}).to_string();
        let (code, msg) = http(port, "POST", "/app", Some("secret-token"), &bad).await;
        assert!((code, msg.contains("Unknown app action")) == (403, true), "{code} {msg}");
        // the same through MCP
        let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "app_control", "arguments": {"action": "open", "args": {"name": "a"}}}}).to_string();
        let (code, out) = http(port, "POST", "/mcp", Some("secret-token"), &rpc).await;
        assert_eq!(code, 200);
        assert!(out.contains(r#"open:\"a\""#) && !out.contains("isError"), "{out}");
    }

    #[test]
    fn names_stay_unique_and_a_session_can_keep_its_own_name() {
        assert_eq!(unique_name(&[], "core"), "core");
        assert_eq!(unique_name(&["Core", "core (2)"], "core"), "core (3)", "case-insensitive, and skips taken numbers");
        assert_eq!(unique_name(&["edge"], "core"), "core");
        assert_eq!(tab_name(" core\x1b[31m\r\nfake "), "core_[31m__fake", "no control characters from a connect command");
        assert_eq!(tab_name("\x1b"), "_", "never empty");
        assert_eq!(tab_name(&"é".repeat(80)).len(), 100, "cut to 100 bytes, on a character boundary");
    }

    #[test]
    fn the_review_decision() {
        use serde_json::json;
        assert_eq!(review_outcome(Ok(json!({"send": true, "text": "conf t"})), "conf t"), Ok(("conf t".into(), false)));
        assert_eq!(review_outcome(Ok(json!({"send": true, "text": "shut\n"})), "no shut"), Ok(("shut".into(), true)), "edited; trailing newline dropped");
        assert_eq!(review_outcome(Ok(json!({"send": true})), "reload"), Ok(("reload".into(), false)), "no text means the original");
        for no in [json!({"send": false}), json!({}), json!({"send": "true"})] {
            assert!(review_outcome(Ok(no), "reload").unwrap_err().contains("did not send"));
        }
        assert!(review_outcome(Ok(json!({"send": true, "text": "  \n"})), "x").unwrap_err().contains("cleared"));
        assert_eq!(review_outcome(Err("No answer".into()), "x").unwrap_err(), "No answer");
    }

    #[test]
    fn a_block_of_text_becomes_commands_without_pager_lines() {
        let (c, skipped) = clean_batch("terminal length 0\r\n  conf t \n\ninterface gi1/0/1\n description test\nTerminal Width 200\nterminal no length\nscreen-length disable\nend\n");
        assert_eq!(c, ["conf t", "interface gi1/0/1", "description test", "end"]);
        assert_eq!(skipped, 4);
        assert_eq!(clean_batch("terminal length 0").0.len(), 0);
        let (c, s) = clean_batch("show terminal\nshow running-config interface gi1/0/1\nterminal-server x");
        assert_eq!((c.len(), s), (3, 0), "show terminal and look-alikes are not pager lines");
    }

    #[test]
    fn a_rejected_line_is_noticed() {
        assert!(looks_failed("Switch(config)#interfce gi1\n          ^\n% Invalid input detected at '^' marker.\n"));
        assert!(!looks_failed("Switch(config)#interface gi1/0/1\nSwitch(config-if)#"));
    }

    #[test]
    fn the_tool_list_offers_a_whole_set() {
        let t = tools();
        let c = t.as_array().unwrap().iter().find(|x| x["name"] == "ssh_send_commands").unwrap();
        assert_eq!(c["inputSchema"]["required"][0], "commands");
        assert_eq!(c["inputSchema"]["properties"]["sessions"]["type"], "array", "one call can name several sessions, so there is one box");
    }

    #[test]
    fn a_blocked_command_tells_the_ai_which_rule_and_pops_up_for_the_user_without_waiting_for_an_answer() {
        let h = Hub::new("t".into());
        let seen = Arc::new(Mutex::new(Vec::<(u64, String, Value)>::new()));
        let s2 = seen.clone();
        h.bridge.set_emitter(move |id, action, args| s2.lock().unwrap().push((id, action.to_string(), args.clone())));
        let rule = policy::Rule { id: "no-reload".into(), enabled: true, action: Action::Block, kind: policy::Kind::Regex, pattern: "^reload".into(), source: policy::Applies::Any, note: "Never reload from here.".into() };
        h.set_policy(policy::Policy { rules: vec![rule], default: Action::Allow, default_note: String::new(), rev: 1 }.compile().unwrap());
        let engine = h.policy();
        let set = engine.evaluate_set(&["show version".to_string(), "reload in 5".to_string()], Source::Ai);
        assert_eq!(set.action, Action::Block);
        let msg = h.blocked(&engine, &set, "core-1");
        for part in ["NOTHING was sent", "`reload in 5`", "rule 1 (block, regex `^reload`)", "Never reload from here.", "policy_get"] {
            assert!(msg.contains(part), "{part}: {msg}");
        }
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "one notice for the whole set");
        assert_eq!((got[0].0, got[0].1.as_str()), (0, "policy_blocked"), "id 0: nobody is waiting for a reply");
        assert_eq!((got[0].2["source"].as_str(), got[0].2["session"].as_str(), got[0].2["lines"].as_array().unwrap().len()), (Some("ai"), Some("core-1"), 1), "only the blocked line");
        assert_eq!(got[0].2["lines"][0]["rule"]["id"], "no-reload");
        assert_eq!(got[0].2["lines"][0]["rule"]["note"], "Never reload from here.");
    }

    #[test]
    fn the_policy_starts_as_the_review_preset_and_can_be_replaced() {
        let h = Hub::new("t".into());
        assert_eq!(h.policy().default_action(), Action::Confirm, "it starts with the built-in review policy");
        h.set_policy(policy::Policy::preset("readwrite").unwrap().compile().unwrap());
        assert_eq!(h.policy().default_action(), Action::Allow);
    }

    #[tokio::test]
    async fn secrets_the_app_typed_are_blanked_for_the_ai_and_placeholders_are_not_sendable_by_it() {
        let h = Hub::new("t".into());
        h.add_secrets(vec!["Sup3rS3cret".into(), "ab".into(), "Sup3rS3cret".into()]);
        assert_eq!(h.scrub("set user x key Sup3rS3cret ab table".into()), "set user x key [secret] [secret] table", "a short value is hidden where it stands alone, not inside another word");
        assert_eq!(h.secrets.lock().unwrap().len(), 2, "no duplicates");
        let e = h.run_batch(None, vec!["set token {{secret:team/service#a.b}} RO".into()], 1000).await.unwrap_err();
        assert!(e.contains("propose_commands"), "{e}");
    }

    #[test]
    fn reads_are_only_the_looking_actions() {
        for a in ["status", "sessions", "settings_get", "netbox_preview", "prompt_get", "plugin_list", "plugin_run", "plugin_read", "policy_get", "tftp_status"] { assert!(is_read(a), "{a}"); }
        for a in ["open", "close", "add", "edit", "delete", "apply_login", "netbox_sync", "settings_set", "prompt_set", "propose_commands", "plugin_save", "plugin_delete", "vault_layout"] { assert!(!is_read(a), "{a}"); }
        // every action the bridge accepts is either a read or a change that waits for the user
        assert_eq!(crate::bridge::ACTIONS.len(), 23);
        // the AI may look at the TFTP server but has no action that turns it on or off
        assert!(crate::bridge::ACTIONS.iter().all(|a| !a.contains("tftp") || *a == "tftp_status"));
    }

    #[tokio::test]
    async fn the_ai_is_told_whether_tftp_is_on_and_cannot_change_it() {
        let h = Hub::new("t".into());
        assert!(h.app("tftp_status", json!({})).await.unwrap().starts_with("TFTP server: OFF"));
        assert!(h.app("tftp_on", json!({})).await.is_err());
        h.tftp.start(std::env::temp_dir().join(format!("ssh-claude-tftp-hub-{}", std::process::id())), 0, crate::tftp::anyone()).await.unwrap();
        assert!(h.app("tftp_status", json!({})).await.unwrap().starts_with("TFTP server: ON"));
        h.bridge.enabled.store(false, Ordering::SeqCst);
        assert!(h.app("tftp_status", json!({})).await.unwrap_err().contains("turned off"), "AI app control off refuses every app request");
        h.tftp.stop();
    }

    #[tokio::test]
    async fn a_page_on_another_site_is_refused_even_with_the_token() {
        let (_hub, port) = start().await;
        let get = |head: &'static str| http_with(port, "GET", "/sessions", Some("secret-token"), head.as_bytes(), "");
        for bad in ["Host: evil.example\r\n", "Host: 127.0.0.1.evil.example:80\r\n", "Host: 127.0.0.1\r\nOrigin: http://evil.example\r\n",
                    "Host: localhost\r\nOrigin: null\r\n", "Host: localhost\r\nOrigin: http://localhost.evil.example\r\n"] {
            assert_eq!(get(bad).await.0, 403, "{bad:?}");
        }
        for ok in ["Host: 127.0.0.1:8765\r\n", "Host: localhost\r\n", "Host: [::1]:9\r\n", "Host: LOCALHOST:1\r\nOrigin: http://localhost:3000\r\n"] {
            assert_eq!(get(ok).await.0, 200, "{ok:?}");
        }
        assert_eq!(http(port, "POST", "/mcp", Some("wrong"), "{}").await.0, 401, "a local caller still needs the token");
    }

    #[tokio::test]
    async fn a_named_session_is_used_or_refused_never_swapped_for_the_active_tab() {
        let (hub, port) = start().await;
        open_as(&hub, Viewer::desktop(), "core"); // the active tab
        let z = open_as(&hub, Viewer::desktop(), "zürich");
        let screen = |name: &str| http_with(port, "GET", "/screen", Some("secret-token"), format!("Host: 127.0.0.1\r\nX-Session: {name}\r\n").into_bytes().leak(), "");
        assert_eq!(screen("zürich").await.0, 200, "UTF-8 in the header, as sshctl sends it");
        assert_eq!(screen("zürich-x").await.0, 403, "an unknown name is an error, not the active tab");
        let read = |session: Value| json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ssh_read_screen", "arguments": {"session": session}}}).to_string();
        let (_, out) = http(port, "POST", "/mcp", Some("secret-token"), &read(json!(z))).await;
        assert!(!out.contains("isError"), "an id given as a number: {out}");
        let (_, out) = http(port, "POST", "/mcp", Some("secret-token"), &read(json!(999))).await;
        assert!(out.contains("isError") && out.contains("no session named"), "{out}");
    }

    #[tokio::test]
    async fn bad_json_rpc_gets_an_error_not_silence() {
        let (_hub, port) = start().await;
        let post = |body: &'static str| http(port, "POST", "/mcp", Some("secret-token"), body);
        let (code, out) = post("{not json").await;
        assert!(code == 200 && out.contains("-32700"), "{code} {out}");
        let (code, out) = post(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#).await;
        assert!(code == 200 && out.contains("-32600"), "{code} {out}");
        assert_eq!(post(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await.0, 202);
        assert_eq!(post(r#"{"jsonrpc":"2.0","id":7,"result":{}}"#).await.0, 202, "a response from the client is not an unknown method");
        let (code, out) = post(r#"{"jsonrpc":"2.0","id":2,"method":"nope"}"#).await;
        assert!(code == 200 && out.contains("-32601") && out.contains(r#""id":2"#), "{out}");
    }

    #[test]
    fn a_secret_that_starts_a_longer_one_does_not_leave_its_tail() {
        let h = Hub::new("t".into());
        h.add_secrets(vec!["abcd1".into(), "abcd1234".into()]);
        assert_eq!(h.scrub("pw abcd1234 and abcd1".into()), "pw [secret] and [secret]");
    }

    #[test]
    fn a_pager_command_the_policy_blocks_is_not_typed() {
        let h = Hub::new("t".into());
        let rule = policy::Rule { id: "no-reload".into(), enabled: true, action: Action::Block, kind: policy::Kind::Regex, pattern: "^reload".into(), source: policy::Applies::Any, note: String::new() };
        h.set_policy(policy::Policy { rules: vec![rule], default: Action::Confirm, default_note: String::new(), rev: 1 }.compile().unwrap());
        let id = open_as(&h, Viewer::desktop(), "core");
        scope::VIEWER.sync_scope(Viewer::desktop(), || {
            h.set_pager(id, "reload".into(), "terminal no length".into()); // as an approved app_control edit could set it
            assert_eq!(h.resolve(None).unwrap().1, (String::new(), "terminal no length".to_string()));
            assert_eq!(h.targets(&["all".into()]).unwrap()[0].1, (String::new(), "terminal no length".to_string()));
        });
    }

    #[tokio::test]
    async fn the_box_decides_for_one_named_session_and_an_edit_meets_the_policy_as_it_is_now() {
        let h = Arc::new(Hub::new("t".into()));
        open_as(&h, Viewer::desktop(), "core");
        let b = h.clone();
        h.bridge.set_emitter(move |id, _, args| {
            let (b, cmd) = (b.clone(), args["command"].as_str().unwrap_or("").to_string());
            tokio::spawn(async move {
                if cmd == "conf t" { // while the box is open the user blocks reload, then types it into the box
                    let rule = policy::Rule { id: "no-reload".into(), enabled: true, action: Action::Block, kind: policy::Kind::Regex, pattern: "^reload".into(), source: policy::Applies::Any, note: String::new() };
                    b.set_policy(policy::Policy { rules: vec![rule], default: Action::Confirm, default_note: String::new(), rev: 1 }.compile().unwrap());
                    b.bridge.reply(id, true, json!({"send": true, "text": "reload"}));
                } else {
                    b.bridge.reply(id, true, json!({"send": true, "text": cmd})); // one session: the box sends no list of ticks
                }
            });
        });
        let out = scope::VIEWER.scope(Viewer::desktop(), h.run_many(vec!["core".into()], vec!["show version".into()], 200)).await.unwrap();
        assert!(out.contains("[Sent to 1 of 1"), "{out}");
        let e = scope::VIEWER.scope(Viewer::desktop(), h.run_batch(Some("core"), vec!["conf t".into()], 200)).await.unwrap_err();
        assert!(e.contains("Blocked") && e.contains("reload"), "{e}");
    }

    #[test]
    fn tool_list_offers_app_control_with_only_bridge_actions() {
        let t = tools();
        let c = t.as_array().unwrap().iter().find(|x| x["name"] == "app_control").unwrap();
        assert_eq!(c["inputSchema"]["properties"]["action"]["enum"].as_array().unwrap().len(), crate::bridge::ACTIONS.len());
    }

    #[test]
    fn gate() {
        for ok in ["show version", "SHOW ip int brief", "show run | include vlan", "ping 10.0.0.1", "display cur"] {
            assert!(policy::is_read_only(ok), "{ok}");
        }
        for bad in ["", "conf t", "showtech", "show x; conf t", "show x && reload", "show x\rconf t",
                    "show x > flash:f", "show `id`", "show $(id)", "\u{3}"] {
            assert!(!policy::is_read_only(bad), "{bad:?}");
        }
    }
}
