// Request/response bridge from the AI-facing server to the app window.
//
// The saved sessions and the settings are owned by the window, and so is the approval prompt. So an app-control request
// from Claude or `sshctl` is sent to the window as an event, and the answer comes back through `app_reply`. Nothing
// here can change the app by itself: it only carries a request to the window and an answer back.
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::oneshot;

/// Everything an AI may ask the window to do. Anything else is refused here, before it reaches the window.
/// There is deliberately no action that unlocks the vault, reads a secret, changes the AI access switch,
/// changes the NetBox address or token, or quits the app.
pub const ACTIONS: &[&str] = &[
    "status", "sessions", "open", "close", "add", "edit", "delete", "apply_login",
    "netbox_preview", "netbox_sync", "settings_get", "settings_set", "prompt_get", "prompt_set", "propose_commands",
    "plugin_list", "plugin_run", "plugin_read", "plugin_save", "plugin_delete", "vault_layout", "policy_get", "tftp_status",
];

type Reply = Result<Value, String>;

pub struct Bridge {
    next: AtomicU64,
    /// Each request waiting for its answer, whether a window has claimed it (see `claim`), and whose AI asked (see `owner`).
    pending: Mutex<HashMap<u64, (oneshot::Sender<Reply>, bool, String)>>,
    emit: Mutex<Option<Box<dyn Fn(u64, &str, &Value) + Send + Sync>>>,
    /// The "AI app control" switch in the View menu. Off means every request is refused.
    pub enabled: AtomicBool,
    /// How long the command review box waits for you, in seconds. 0 (the default) = no timeout.
    pub review_secs: AtomicU64,
}

impl Bridge {
    pub fn new() -> Self {
        Self { next: AtomicU64::new(1), pending: Mutex::new(HashMap::new()), emit: Mutex::new(None), enabled: AtomicBool::new(true), review_secs: AtomicU64::new(0) }
    }

    /// How long to wait for the command review box: the user's timeout plus a margin, or a week when there is none.
    pub fn review_wait(&self) -> Duration {
        match self.review_secs.load(Ordering::SeqCst) { 0 => Duration::from_secs(7 * 86400), s => Duration::from_secs(s + 5) }
    }

    /// How a request reaches the window (the app wires this to a Tauri event).
    pub fn set_emitter(&self, f: impl Fn(u64, &str, &Value) + Send + Sync + 'static) {
        *self.emit.lock().unwrap() = Some(Box::new(f));
    }

    /// Send a request to the window and wait for its answer. A change waits for the user to approve it, so `wait` is long.
    pub async fn call(&self, action: &str, args: Value, wait: Duration) -> Result<Value, String> {
        if !self.enabled.load(Ordering::SeqCst) {
            return Err("AI app control is turned off. The user can turn it on under View → AI app control.".into());
        }
        if !ACTIONS.contains(&action) {
            return Err(format!("Unknown app action {action:?}. The actions are: {}.", ACTIONS.join(", ")));
        }
        self.ask(action, args, wait).await
    }

    /// Tell the window something without waiting for an answer (for example "this command was blocked, by this rule").
    pub fn notify(&self, action: &str, args: Value) {
        if let Some(emit) = self.emit.lock().unwrap().as_ref() {
            emit(0, action, &args);
        }
    }

    /// A request from inside the app (for example "review this command"). Not offered to the AI, so it skips the AI app-control
    /// switch and the action list.
    pub async fn ask(&self, action: &str, args: Value, wait: Duration) -> Result<Value, String> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, (tx, false, crate::scope::viewer().name));
        let _forget = Forget(self, id); // however this ends (timeout, or the AI's request dropped mid-wait), the entry goes
        {
            let guard = self.emit.lock().unwrap();
            let Some(emit) = guard.as_ref() else {
                return Err("The app window is not ready yet.".into());
            };
            emit(id, action, &args);
        }
        match tokio::time::timeout(wait, rx).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => Err("The app dropped the request.".into()),
            Err(_) => Err("No answer from the app in time. A change waits for the user to approve it in the app.".into()),
        }
    }

    /// Several windows can show the same approval prompt (the desktop and an admin's browser). The window whose user answers first
    /// claims the request before it changes anything; the others get false and change nothing, so a Deny in one window and a late
    /// Approve in another cannot both happen. False too once the request was answered or timed out.
    pub fn claim(&self, id: u64) -> bool {
        match self.pending.lock().unwrap().get_mut(&id) {
            Some(p) if !p.1 => { p.1 = true; true }
            _ => false,
        }
    }

    /// Whose AI made request `id` ("" = the desktop's), while it waits: only someone who may see that owner's sessions answers it.
    pub fn owner(&self, id: u64) -> Option<String> {
        self.pending.lock().unwrap().get(&id).map(|p| p.2.clone())
    }

    /// The window's answer to request `id`. `ok == false` carries the reason as text (denied, invalid, and so on).
    pub fn reply(&self, id: u64, ok: bool, value: Value) {
        if let Some((tx, ..)) = self.pending.lock().unwrap().remove(&id) {
            let _ = tx.send(if ok { Ok(value) } else { Err(value.as_str().map(String::from).unwrap_or_else(|| value.to_string())) });
        }
    }
}

/// Removes a request's pending entry when `ask` ends, including when its future is dropped.
struct Forget<'a>(&'a Bridge, u64);

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    /// A bridge whose "window" answers every request by running `answer` on another task.
    fn bridge_with_window(answer: impl Fn(u64, &str, &Value) -> (bool, Value) + Send + Sync + 'static) -> Arc<Bridge> {
        let b = Arc::new(Bridge::new());
        let b2 = b.clone();
        let answer = Arc::new(answer);
        b.set_emitter(move |id, action, args| {
            let (b3, answer, action, args) = (b2.clone(), answer.clone(), action.to_string(), args.clone());
            tokio::spawn(async move {
                let (ok, v) = answer(id, &action, &args);
                b3.reply(id, ok, v);
            });
        });
        b
    }

    #[tokio::test]
    async fn a_request_reaches_the_window_and_the_answer_comes_back() {
        let b = bridge_with_window(|_, action, args| (true, json!({"saw": action, "name": args["name"]})));
        let r = b.call("open", json!({"name": "core-1"}), Duration::from_secs(2)).await.unwrap();
        assert_eq!(r, json!({"saw": "open", "name": "core-1"}));
    }

    #[tokio::test]
    async fn a_denial_arrives_as_an_error_with_its_reason() {
        let b = bridge_with_window(|_, _, _| (false, json!("The user denied this change.")));
        let e = b.call("delete", json!({"name": "x"}), Duration::from_secs(2)).await.unwrap_err();
        assert_eq!(e, "The user denied this change.");
    }

    #[tokio::test]
    async fn only_known_actions_get_through_and_the_window_never_hears_about_the_rest() {
        let heard = Arc::new(AtomicBool::new(false));
        let h2 = heard.clone();
        let b = bridge_with_window(move |_, _, _| { h2.store(true, Ordering::SeqCst); (true, json!(null)) });
        for forbidden in ["unlock_vault", "reveal_secret", "set_ai_access", "quit", "vault_list", "", "STATUS"] {
            let e = b.call(forbidden, json!({}), Duration::from_secs(1)).await.unwrap_err();
            assert!(e.contains("Unknown app action"), "{forbidden}: {e}");
        }
        assert!(!heard.load(Ordering::SeqCst), "a refused action must not reach the window at all");
    }

    #[tokio::test]
    async fn the_switch_turns_everything_off_and_on() {
        let b = bridge_with_window(|_, _, _| (true, json!("ok")));
        b.enabled.store(false, Ordering::SeqCst);
        assert!(b.call("status", json!({}), Duration::from_secs(1)).await.unwrap_err().contains("turned off"));
        b.enabled.store(true, Ordering::SeqCst);
        assert_eq!(b.call("status", json!({}), Duration::from_secs(1)).await.unwrap(), json!("ok"));
    }

    #[tokio::test]
    async fn internal_requests_ignore_the_ai_switch_and_the_action_list() {
        let b = bridge_with_window(|_, action, _| (true, json!(format!("heard {action}"))));
        b.enabled.store(false, Ordering::SeqCst);
        assert_eq!(b.ask("review_command", json!({}), Duration::from_secs(1)).await.unwrap(), json!("heard review_command"));
        assert!(b.call("review_command", json!({}), Duration::from_secs(1)).await.is_err(), "the AI cannot call it");
        b.enabled.store(true, Ordering::SeqCst);
        assert!(b.call("review_command", json!({}), Duration::from_secs(1)).await.unwrap_err().contains("Unknown app action"));
    }

    #[tokio::test]
    async fn a_window_that_never_answers_times_out_and_leaves_nothing_behind() {
        let b = Arc::new(Bridge::new());
        b.set_emitter(|_, _, _| {}); // the window hears it and never replies
        let e = b.call("status", json!({}), Duration::from_millis(100)).await.unwrap_err();
        assert!(e.contains("No answer"), "{e}");
        assert!(b.pending.lock().unwrap().is_empty(), "the pending request is cleaned up");
    }

    #[tokio::test]
    async fn a_request_dropped_mid_wait_leaves_nothing_behind() {
        let b = Arc::new(Bridge::new());
        b.set_emitter(|_, _, _| {});
        let b2 = b.clone();
        let call = tokio::spawn(async move { b2.call("status", json!({}), Duration::from_secs(30)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(b.pending.lock().unwrap().len(), 1);
        call.abort(); // the AI's HTTP request went away
        let _ = call.await;
        assert!(b.pending.lock().unwrap().is_empty(), "no stale prompt entry is left to claim or answer");
    }

    #[tokio::test]
    async fn no_window_means_a_clear_error() {
        let b = Bridge::new();
        assert!(b.call("status", json!({}), Duration::from_secs(1)).await.unwrap_err().contains("not ready"));
        assert!(b.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn requests_do_not_get_each_others_answers() {
        let b = bridge_with_window(|id, _, args| {
            std::thread::sleep(Duration::from_millis(if args["slow"] == true { 150 } else { 0 }));
            (true, json!({"id": id, "tag": args["tag"]}))
        });
        let (slow, fast) = tokio::join!(
            b.call("status", json!({"tag": "slow", "slow": true}), Duration::from_secs(3)),
            b.call("status", json!({"tag": "fast"}), Duration::from_secs(3)),
        );
        assert_eq!(slow.unwrap()["tag"], "slow");
        assert_eq!(fast.unwrap()["tag"], "fast");
    }

    #[tokio::test]
    async fn only_one_window_may_claim_a_request_and_not_after_it_is_answered() {
        let b = Arc::new(Bridge::new());
        let ids = Arc::new(Mutex::new(vec![]));
        let seen = ids.clone();
        b.set_emitter(move |id, _, _| seen.lock().unwrap().push(id));
        let b2 = b.clone();
        let call = tokio::spawn(async move { b2.call("delete", json!({}), Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let id = ids.lock().unwrap()[0];
        assert!(b.claim(id), "the first window to answer");
        assert!(!b.claim(id), "a second window changes nothing");
        b.reply(id, true, json!("Deleted x."));
        assert_eq!(call.await.unwrap().unwrap(), json!("Deleted x."));
        assert!(!b.claim(id) && !b.claim(9999), "answered, or never asked");
    }

    #[tokio::test]
    async fn a_request_remembers_whose_ai_asked_while_it_waits() {
        use crate::scope::{Viewer, VIEWER};
        let b = Arc::new(Bridge::new());
        let ids = Arc::new(Mutex::new(vec![]));
        let seen = ids.clone();
        b.set_emitter(move |id, _, _| seen.lock().unwrap().push(id));
        let b2 = b.clone();
        let call = tokio::spawn(VIEWER.scope(Viewer::web("bob", true), async move { b2.ask("review_command", json!({}), Duration::from_secs(2)).await }));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let id = ids.lock().unwrap()[0];
        assert_eq!(b.owner(id).as_deref(), Some("bob"), "app_reply and app_claim hold the answer to who may see bob's sessions");
        b.reply(id, true, json!("ok"));
        call.await.unwrap().unwrap();
        assert_eq!(b.owner(id), None, "answered: nothing to check any more");
    }

    #[test]
    fn a_late_reply_for_an_unknown_request_is_ignored() {
        Bridge::new().reply(9999, true, json!("late")); // must not panic
    }
}
