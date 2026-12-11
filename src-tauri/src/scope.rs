// Who sees which SSH sessions and local terminals.
//
// Every session and terminal has an owner: the web user who opened it, or "" for the desktop window. A setting in the web interface
// (changeable at any time) decides who may see what:
//
//   shared       everyone sees every session and terminal (the default)
//   own-desktop  a web user sees only their own; the desktop window sees all
//   own-admins   a web user sees only their own, except admins, who see all; the desktop window sees all
//   own-strict   everyone, the desktop window included, sees only their own
//
// "Who is asking" travels with the request in a task-local (VIEWER), set where the request comes in: the web server's command path and
// the AI server's token check. Code that has no viewer (the desktop window's own commands) is the desktop window. Terminals started by
// a web user get an AI token of their own tied to that user, so their Claude reaches only what they may see (see mcp.rs).
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Mutex, RwLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    #[serde(rename = "shared")]
    Shared,
    #[serde(rename = "own-desktop")]
    OwnDesktop,
    #[serde(rename = "own-admins")]
    OwnAdmins,
    #[serde(rename = "own-strict")]
    OwnStrict,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self { Mode::Shared => "shared", Mode::OwnDesktop => "own-desktop", Mode::OwnAdmins => "own-admins", Mode::OwnStrict => "own-strict" }
    }
    pub fn parse(s: &str) -> Result<Mode, String> {
        match s.trim() {
            "shared" => Ok(Mode::Shared),
            "own-desktop" => Ok(Mode::OwnDesktop),
            "own-admins" => Ok(Mode::OwnAdmins),
            "own-strict" => Ok(Mode::OwnStrict),
            other => Err(format!("{other:?} is not one of: shared, own-desktop, own-admins, own-strict.")),
        }
    }
}

/// Who is asking. The name is "" for the desktop window; a web user's name is never empty.
#[derive(Clone, Debug, PartialEq)]
pub struct Viewer {
    pub name: String,
    pub admin: bool,
}

impl Viewer {
    pub fn desktop() -> Viewer {
        Viewer { name: String::new(), admin: true }
    }
    pub fn web(name: &str, admin: bool) -> Viewer {
        Viewer { name: name.to_string(), admin }
    }
    pub fn is_desktop(&self) -> bool {
        self.name.is_empty()
    }
}

tokio::task_local! {
    pub static VIEWER: Viewer;
}

/// The viewer of the current request; the desktop window when there is none.
pub fn viewer() -> Viewer {
    VIEWER.try_with(|v| v.clone()).unwrap_or_else(|_| Viewer::desktop())
}

/// Whether `v` may see something owned by `owner` ("" = the desktop window).
pub fn may_see(mode: Mode, v: &Viewer, owner: &str) -> bool {
    match mode {
        Mode::Shared => true,
        Mode::OwnDesktop => v.is_desktop() || v.name == owner,
        Mode::OwnAdmins => v.is_desktop() || v.admin || v.name == owner,
        Mode::OwnStrict => v.name == owner,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Ssh = 0,
    Pty = 1,
}

/// How many owners are remembered per kind. Ids only grow, so the oldest are dropped; a dropped one reads as the desktop's.
const KEEP: usize = 2000;

pub struct Scope {
    mode: RwLock<Mode>,
    owners: Mutex<[BTreeMap<u32, String>; 2]>,
}

impl Default for Scope {
    fn default() -> Self {
        Scope { mode: RwLock::new(Mode::Shared), owners: Mutex::new([BTreeMap::new(), BTreeMap::new()]) }
    }
}

impl Scope {
    pub fn mode(&self) -> Mode {
        *self.mode.read().unwrap()
    }
    pub fn set_mode(&self, m: Mode) {
        *self.mode.write().unwrap() = m;
    }

    /// Record who owns session or terminal `id`. Kept after it closes, so the "closed" event can still be sent to the right people.
    pub fn register(&self, kind: Kind, id: u32, owner: &str) {
        let mut g = self.owners.lock().unwrap();
        let m = &mut g[kind as usize];
        m.insert(id, owner.to_string());
        while m.len() > KEEP {
            m.pop_first();
        }
    }

    pub fn owner(&self, kind: Kind, id: u32) -> String {
        self.owners.lock().unwrap()[kind as usize].get(&id).cloned().unwrap_or_default()
    }

    pub fn visible(&self, v: &Viewer, kind: Kind, id: u32) -> bool {
        let mode = self.mode();
        mode == Mode::Shared || may_see(mode, v, &self.owner(kind, id))
    }

    /// For the viewer of the current request.
    pub fn visible_now(&self, kind: Kind, id: u32) -> bool {
        self.visible(&viewer(), kind, id)
    }

    pub fn owner_visible(&self, v: &Viewer, owner: &str) -> bool {
        may_see(self.mode(), v, owner)
    }

    /// Whether an event the app emits is for `v`: the ones about a session or terminal follow its owner, a request to approve something
    /// follows the owner of the AI that made it, the rest are for everyone (who is allowed them by role, see web::event_visible).
    pub fn event_visible(&self, v: &Viewer, name: &str, payload: &Value) -> bool {
        let kind = match name {
            "ssh-data" | "ssh-closed" | "ssh-opened" | "ssh-renamed" | "ssh-health" | "log-error" => Some(Kind::Ssh),
            "pty-data" | "pty-exit" | "pty-opened" => Some(Kind::Pty),
            _ => None,
        };
        match (kind, payload["id"].as_u64()) {
            (Some(k), Some(id)) => return self.visible(v, k, id as u32),
            _ => {}
        }
        if name == "app-request" {
            if let Some(owner) = payload["owner"].as_str() {
                return self.owner_visible(v, owner);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn who_may_see_what_in_each_mode() {
        let (desk, admin, bob, alice) = (Viewer::desktop(), Viewer::web("root", true), Viewer::web("bob", false), Viewer::web("alice", true));
        // (mode, viewer, owner) -> may see
        for (mode, v, owner, want) in [
            (Mode::Shared, &bob, "alice", true), (Mode::Shared, &desk, "bob", true),
            (Mode::OwnDesktop, &desk, "bob", true), (Mode::OwnDesktop, &admin, "bob", false), (Mode::OwnDesktop, &bob, "bob", true), (Mode::OwnDesktop, &bob, "", false),
            (Mode::OwnAdmins, &desk, "bob", true), (Mode::OwnAdmins, &alice, "bob", true), (Mode::OwnAdmins, &bob, "alice", false), (Mode::OwnAdmins, &bob, "bob", true),
            (Mode::OwnStrict, &desk, "bob", false), (Mode::OwnStrict, &desk, "", true), (Mode::OwnStrict, &alice, "bob", false), (Mode::OwnStrict, &alice, "alice", true),
        ] {
            assert_eq!(may_see(mode, v, owner), want, "{mode:?} viewer {:?} owner {owner:?}", v.name);
        }
    }

    #[test]
    fn modes_have_names_that_round_trip() {
        for m in [Mode::Shared, Mode::OwnDesktop, Mode::OwnAdmins, Mode::OwnStrict] {
            assert_eq!(Mode::parse(m.name()).unwrap(), m);
            assert_eq!(serde_json::from_value::<Mode>(json!(m.name())).unwrap(), m);
        }
        assert!(Mode::parse("everyone").is_err());
        assert_eq!(Mode::default(), Mode::Shared, "shared is the default");
    }

    #[test]
    fn what_a_user_opened_is_theirs_and_the_setting_can_change_at_any_time() {
        let s = Scope::default();
        s.register(Kind::Ssh, 1, "bob");
        s.register(Kind::Ssh, 2, "");
        s.register(Kind::Pty, 1, "alice");
        let (bob, alice, desk) = (Viewer::web("bob", false), Viewer::web("alice", true), Viewer::desktop());
        assert!(s.visible(&bob, Kind::Ssh, 2) && s.visible(&alice, Kind::Pty, 1), "shared: everything");
        s.set_mode(Mode::OwnDesktop);
        assert!(s.visible(&bob, Kind::Ssh, 1) && !s.visible(&bob, Kind::Ssh, 2) && !s.visible(&bob, Kind::Pty, 1), "own: ssh 1 is bob's, the kinds are separate");
        assert!(s.visible(&desk, Kind::Ssh, 1) && s.visible(&desk, Kind::Pty, 1), "the desktop sees all in own-desktop");
        s.set_mode(Mode::OwnStrict);
        assert!(!s.visible(&desk, Kind::Ssh, 1) && s.visible(&desk, Kind::Ssh, 2), "strict: even the desktop sees only its own");
        s.set_mode(Mode::Shared);
        assert!(s.visible(&bob, Kind::Ssh, 2), "back to shared: nothing was lost");
        assert_eq!(s.owner(Kind::Ssh, 99), "", "an unknown id reads as the desktop's");
    }

    #[test]
    fn only_the_newest_owners_are_remembered() {
        let s = Scope::default();
        for id in 1..=(KEEP as u32 + 10) {
            s.register(Kind::Ssh, id, "bob");
        }
        assert_eq!(s.owner(Kind::Ssh, 1), "", "the oldest is forgotten");
        assert_eq!(s.owner(Kind::Ssh, KEEP as u32 + 10), "bob");
    }

    #[test]
    fn events_follow_the_owner_of_what_they_are_about() {
        let s = Scope::default();
        s.register(Kind::Ssh, 7, "bob");
        s.register(Kind::Pty, 3, "alice");
        s.set_mode(Mode::OwnDesktop);
        let (bob, alice) = (Viewer::web("bob", false), Viewer::web("alice", true));
        assert!(s.event_visible(&bob, "ssh-data", &json!({"id": 7})) && !s.event_visible(&alice, "ssh-data", &json!({"id": 7})));
        assert!(s.event_visible(&alice, "pty-data", &json!({"id": 3})) && !s.event_visible(&bob, "pty-exit", &json!({"id": 3})));
        assert!(!s.event_visible(&alice, "app-request", &json!({"id": 1, "owner": "bob"})) && s.event_visible(&bob, "app-request", &json!({"owner": "bob"})));
        assert!(s.event_visible(&bob, "config-changed", &json!({"rev": 1})) && s.event_visible(&bob, "scope-changed", &Value::Null), "the rest is for everyone");
    }

    #[tokio::test]
    async fn the_viewer_travels_with_the_request_and_is_the_desktop_without_one() {
        assert_eq!(viewer(), Viewer::desktop());
        let v = VIEWER.scope(Viewer::web("bob", false), async { viewer() }).await;
        assert_eq!(v, Viewer::web("bob", false));
        assert!(VIEWER.scope(Viewer::web("bob", false), async { tokio::task::yield_now().await; viewer().name == "bob" }).await, "across an await");
    }
}
