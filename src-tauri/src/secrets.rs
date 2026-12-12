// Secrets for plugins, kept away from the plugins (and from the AI).
//
// A plugin never receives a secret. Its "vault" data request returns the structure of a secret with every secret value
// replaced by a placeholder, {{secret:team/service#service.users.0.auth_pass}}; the plugin copies the placeholder into the
// commands it builds. The app swaps the real value in only when the user pastes (resolve), from HashiCorp Vault if the user is
// signed in, else from a copy in the local vault. So the review box, the plugin and the AI only ever see placeholders.
//
// The HashiCorp Vault client (sign-in with the `vault` CLI, reading secrets) is hashicorp.rs.
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const OPEN: &str = "{{secret:";

/// A Vault secret path: plain segments joined by /. Not starting with - (a provider helper gets it as an argument, where it would
/// read as an option), and no . or .. segment (the URL would be rewritten to another path).
pub fn valid_path(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && !p.starts_with('-')
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)))
}

// ---------- the placeholders ----------

pub fn reference(path: &str, field: &str) -> String {
    format!("{OPEN}{path}#{field}}}}}")
}

/// `*` matches exactly one segment of a dotted field path: "*.users.*.auth_pass".
fn seg_match(pat: &str, path: &str) -> bool {
    let (p, q): (Vec<&str>, Vec<&str>) = (pat.split('.').collect(), path.split('.').collect());
    p.len() == q.len() && p.iter().zip(&q).all(|(a, b)| *a == "*" || a == b)
}

fn matches_any(pats: &[String], path: &str) -> bool {
    pats.iter().any(|p| seg_match(p, path))
}

fn walk(v: &Value, path: &str, at: &str, plain: &[String], secret: &[String], force: &[String]) -> Option<Value> {
    let child = |k: &str| if path.is_empty() { k.to_string() } else { format!("{path}.{k}") };
    match v {
        Value::Object(o) => {
            let out: Map<String, Value> = o.iter().filter_map(|(k, x)| walk(x, &child(k), at, plain, secret, force).map(|r| (k.clone(), r))).collect();
            (!out.is_empty()).then(|| Value::Object(out))
        }
        Value::Array(a) => {
            let items: Vec<Option<Value>> = a.iter().enumerate().map(|(i, x)| walk(x, &child(&i.to_string()), at, plain, secret, force)).collect();
            // a dropped item stays as null, so the indexes in the placeholders still point at the right entries
            items.iter().any(|x| x.is_some()).then(|| Value::Array(items.into_iter().map(|x| x.unwrap_or(Value::Null)).collect()))
        }
        leaf if matches_any(secret, path) || (matches_any(force, path) && matches_any(plain, path)) => { let _ = leaf; Some(Value::String(reference(at, path))) } // secret wins if a field is listed twice
        leaf if matches_any(plain, path) => Some(leaf.clone()),
        _ => None,
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

/// What a plugin gets for a "vault" data request: the secret at `path`, trimmed to the fields the manifest lists. "plain" fields
/// come as real values (names, protocols); "secret" fields come as placeholders. Everything not listed is left out entirely.
/// `vault_secret`: fields the local vault marks secret; they become placeholders even if the manifest lists them plain.
pub fn shape(doc: &Value, path: &str, entry: &Value, vault_secret: &[String]) -> Value {
    walk(doc, "", path, &strings(&entry["plain"]), &strings(&entry["secret"]), vault_secret).unwrap_or_else(|| json!({}))
}

pub struct Ref {
    pub whole: String,
    pub path: String,
    pub field: String,
}

pub fn find_refs(text: &str) -> Result<Vec<Ref>, String> {
    let (mut out, mut rest) = (vec![], text);
    while let Some(i) = rest.find(OPEN) {
        let after = &rest[i + OPEN.len()..];
        let j = after.find("}}").ok_or("A {{secret:...}} placeholder has no closing }}.")?;
        let (path, field) = after[..j].split_once('#').ok_or_else(|| format!("{{{{secret:{}}}}} needs a # between the path and the field.", &after[..j]))?;
        if !valid_path(path) || field.is_empty() || !field.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
            return Err(format!("{{{{secret:{path}#{field}}}}} is not a valid placeholder."));
        }
        out.push(Ref { whole: format!("{OPEN}{path}#{field}}}}}"), path: path.into(), field: field.into() });
        rest = &after[j + 2..];
    }
    Ok(out)
}

#[cfg(test)]
pub fn has_refs(text: &str) -> bool {
    text.contains(OPEN)
}

/// A plugin may only emit placeholders for fields its own manifest lists as "secret" in a "vault" data request.
#[cfg(test)]
pub fn check_declared(text: &str, spec: &[Value]) -> Result<(), String> {
    check_declared_with(text, spec, &|_| false)
}

/// The same, and also placeholders for values the user typed into a form (ask/<id>), when `typed` says that id exists.
pub fn check_declared_with(text: &str, spec: &[Value], typed: &dyn Fn(&str) -> bool) -> Result<(), String> {
    for r in find_refs(text)? {
        if let Some(id) = r.path.strip_prefix("ask/") {
            if typed(id) {
                continue;
            }
            return Err(format!("The plugin used {{{{secret:{}#{}}}}}, which is not something you typed in. Nothing was returned.", r.path, r.field));
        }
        let ok = spec.iter().any(|e| e["source"] == "vault" && e["path"].as_str() == Some(r.path.as_str()) && matches_any(&strings(&e["secret"]), &r.field));
        if !ok {
            return Err(format!("The plugin used {{{{secret:{}#{}}}}}, which its plugin.json does not list under \"secret\" in a vault request. Nothing was returned.", r.path, r.field));
        }
    }
    Ok(())
}

/// The shape of a secret with every value replaced by its type: what an AI is shown when the user lets it see the layout.
pub fn layout(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), layout(x))).collect()),
        Value::Array(a) => {
            let mut items: Vec<Value> = a.iter().take(5).map(layout).collect();
            if a.len() > 5 {
                items.push(Value::String(format!("... {} more like these", a.len() - 5)));
            }
            Value::Array(items)
        }
        Value::String(_) => json!("<string>"),
        Value::Number(_) => json!("<number>"),
        Value::Bool(_) => json!("<true/false>"),
        Value::Null => json!("<null>"),
    }
}

/// What the user typed into a plugin's password fields, kept in memory only. The plugin gets {{secret:ask/<id>#<field>}} instead of the
/// text, so a plugin (or the AI that ran it) never holds what was typed; the app fills it in when the review box opens.
#[derive(Default)]
pub struct Typed(Vec<(String, Instant, Map<String, Value>)>);

const TYPED_KEEP: Duration = Duration::from_secs(2 * 3600);

impl Typed {
    /// Remember one form's secret values; returns the id to use in the placeholders.
    pub fn put(&mut self, values: &Map<String, Value>) -> Result<String, String> {
        for (k, v) in values {
            if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("{k:?} is not a field name."));
            }
            match v.as_str() {
                Some(s) if !s.is_empty() && s.chars().count() <= 5000 && !s.chars().any(|c| c.is_control()) => {}
                _ => return Err(format!("{k}: type a value (one line, up to 5000 characters).")),
            }
        }
        self.0.retain(|(_, t, _)| t.elapsed() < TYPED_KEEP);
        while self.0.len() >= 100 {
            self.0.remove(0);
        }
        let mut b = [0u8; 8];
        chacha20poly1305::aead::rand_core::RngCore::fill_bytes(&mut chacha20poly1305::aead::OsRng, &mut b);
        let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
        self.0.push((id.clone(), Instant::now(), values.clone()));
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<Value> {
        self.0.iter().find(|(i, t, _)| i == id && t.elapsed() < TYPED_KEEP).map(|(_, _, m)| Value::Object(m.clone()))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub path: String,
    pub from: String, // "hashicorp" or "local"
    pub synced: String,
}

#[derive(Debug)]
pub struct Resolved {
    pub text: String,
    pub sources: Vec<Source>,
    pub values: Vec<String>, // what was filled in, so the app can keep it out of what the AI reads
}

pub fn under(allowed: &[String], path: &str) -> bool {
    allowed.iter().map(|a| a.trim().trim_matches('/')).any(|a| !a.is_empty() && (path == a || path.starts_with(&format!("{a}/"))))
}

/// Fill every placeholder in `text`. `allowed` are the path prefixes the user permits; `fetch` gets a secret by path (HashiCorp
/// Vault first, then the local copy). All or nothing: a placeholder that cannot be filled stops everything, so a half-filled
/// command is never pasted. A value with a line break or other control character is refused: it would run extra commands.
pub fn resolve(text: &str, allowed: &[String], fetch: &mut dyn FnMut(&str) -> Result<(Value, Source), String>) -> Result<Resolved, String> {
    let (mut filled, mut docs, mut sources, mut values) = (HashMap::<String, String>::new(), HashMap::<String, Value>::new(), Vec::<Source>::new(), Vec::<String>::new());
    for r in find_refs(text)? {
        if !r.path.starts_with("ask/") && !under(allowed, &r.path) { // what the user typed in a form is theirs: no path to allow
            return Err(format!("{} is not in the allowed paths (HashiCorp Vault settings), so it was not filled in.", r.path));
        }
        if !docs.contains_key(&r.path) {
            let (doc, src) = fetch(&r.path)?;
            docs.insert(r.path.clone(), doc);
            sources.push(src);
        }
        let v = crate::plugins::lookup(&docs[&r.path], &r.field).ok_or_else(|| format!("{}#{} does not exist in the secret.", r.path, r.field))?;
        let value = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => return Err(format!("{}#{} is not a single value.", r.path, r.field)),
        };
        if value.is_empty() || value.chars().any(|c| c.is_control()) {
            return Err(format!("{}#{} is empty or has a control character (such as a line break), so it was not used.", r.path, r.field));
        }
        if !values.contains(&value) {
            values.push(value.clone());
        }
        filled.insert(r.whole, value);
    }
    // one pass over the text, so a filled-in value that itself looks like a placeholder is not filled in again
    let (mut out, mut rest) = (String::new(), text);
    while let Some(i) = rest.find(OPEN) {
        let Some(k) = rest[i..].find("}}") else { break }; // find_refs above saw every closing }}
        let j = i + k + 2;
        out.push_str(&rest[..i]);
        out.push_str(&filled[&rest[i..j]]);
        rest = &rest[j..];
    }
    out.push_str(rest);
    Ok(Resolved { text: out, sources, values })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({"service": {"acl": {"name": "ALLOWED"}, "views": {"ro": "ROV"}, "extra": "hide",
            "users": [{"username": "u0", "access": "ro", "auth_pass": "A0", "priv_pass": "P0"},
                      {"username": "u1", "access": "rw", "auth_pass": "A1", "priv_pass": "P1"}]}})
    }
    fn entry() -> Value {
        json!({"plain": ["*.acl.*", "*.users.*.username", "*.users.*.access"], "secret": ["*.users.*.auth_pass", "*.users.*.priv_pass"]})
    }
    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

    #[test]
    fn a_plugin_gets_placeholders_for_secrets_values_for_plain_fields_and_nothing_else() {
        let got = shape(&doc(), "team/service", &entry(), &[]);
        assert_eq!(got["service"]["acl"]["name"], "ALLOWED");
        assert_eq!(got["service"]["users"][1]["username"], "u1");
        assert_eq!(got["service"]["users"][1]["auth_pass"], "{{secret:team/service#service.users.1.auth_pass}}");
        assert!(got["service"].get("views").is_none() && got["service"].get("extra").is_none(), "unlisted fields are not even shown");
        assert!(!got.to_string().contains("A0") && !got.to_string().contains("P1"), "no secret value anywhere");
        assert_eq!(shape(&doc(), "p", &json!({}), &[]), json!({}), "no listed fields, nothing");
        // a field listed both ways is a secret
        let both = shape(&json!({"k": "v"}), "p", &json!({"plain": ["k"], "secret": ["k"]}), &[]);
        assert_eq!(both["k"], "{{secret:p#k}}");
        // an unlisted array item stays null so the indexes in the placeholders stay right
        let arr = shape(&json!({"l": [{"a": 1}, {"b": 2, "a": 3}]}), "p", &json!({"plain": ["l.1.a"]}), &[]);
        assert_eq!(arr, json!({"l": [null, {"a": 3}]}));
    }

    #[test]
    fn the_vault_secret_flag_beats_a_manifest_that_says_plain_but_adds_nothing_unrequested() {
        let d = json!({"user": "u", "pass": "P", "other": "O"});
        let got = shape(&d, "p", &json!({"plain": ["user", "pass"]}), &s(&["pass", "other"]));
        assert_eq!(got["user"], "u");
        assert_eq!(got["pass"], "{{secret:p#pass}}", "flagged in the vault: never plain");
        assert!(got.get("other").is_none(), "not requested by the manifest: still left out");
    }

    #[test]
    fn placeholders_are_found_and_bad_ones_are_refused() {
        let r = find_refs("x {{secret:team/service#a.b.0.c}} y {{secret:p#k}}").unwrap();
        assert_eq!((r[0].path.as_str(), r[0].field.as_str(), r[1].whole.as_str()), ("team/service", "a.b.0.c", "{{secret:p#k}}"));
        assert!(find_refs("no placeholders").unwrap().is_empty());
        for bad in ["{{secret:p#k", "{{secret:nohash}}", "{{secret:../x#k}}", "{{secret:p#}}", "{{secret:p#a b}}", "{{secret:#k}}", "{{secret:a//b#k}}"] {
            assert!(find_refs(bad).is_err(), "{bad}");
        }
        assert!(has_refs("a {{secret:p#k}}") && !has_refs("a {{x}}"));
    }

    #[test]
    fn a_plugin_may_only_use_placeholders_its_manifest_lists() {
        let spec = vec![json!({"name": "creds", "source": "vault", "path": "team/service", "secret": ["*.users.*.auth_pass"]})];
        assert!(check_declared("a {{secret:team/service#service.users.0.auth_pass}}", &spec).is_ok());
        assert!(check_declared("plain text", &spec).is_ok());
        for bad in ["{{secret:team/service#service.users.0.priv_pass}}", "{{secret:network/device#netbox_token}}", "{{secret:team/service#service.users.0.auth_pass.x}}"] {
            assert!(check_declared(bad, &spec).unwrap_err().contains("does not list"), "{bad}");
        }
        assert!(check_declared("{{secret:team/service#x}}", &[]).is_err(), "no vault request at all");
    }

    fn fetcher(doc: Value, calls: &mut Vec<String>) -> impl FnMut(&str) -> Result<(Value, Source), String> + '_ {
        move |p| { calls.push(p.to_string()); Ok((doc.clone(), Source { path: p.into(), from: "hashicorp".into(), synced: String::new() })) }
    }

    #[test]
    fn placeholders_are_filled_only_inside_allowed_paths_and_a_secret_is_fetched_once() {
        let mut calls = vec![];
        let t = "u {{secret:team/service#service.users.0.auth_pass}} {{secret:team/service#service.users.1.priv_pass}} {{secret:team/service#service.users.0.auth_pass}}";
        let r = resolve(t, &s(&["team/service"]), &mut fetcher(doc(), &mut calls)).unwrap();
        assert_eq!(r.text, "u A0 P1 A0");
        assert_eq!((calls.len(), r.sources.len(), r.values), (1, 1, s(&["A0", "P1"])));
        let mut c2 = vec![];
        let e = resolve(t, &s(&["network/other", "net"]), &mut fetcher(doc(), &mut c2)).unwrap_err();
        assert!(e.contains("not in the allowed paths") && c2.is_empty(), "nothing is fetched for a path that is not allowed: {e}");
        assert!(resolve(t, &[], &mut fetcher(doc(), &mut vec![])).is_err(), "no allowed paths, nothing is filled");
        assert!(resolve(t, &s(&["team/service/"]), &mut fetcher(doc(), &mut vec![])).is_ok(), "a trailing slash is fine");
        assert_eq!(resolve("no refs", &[], &mut fetcher(doc(), &mut vec![])).unwrap().text, "no refs");
    }

    #[test]
    fn a_value_that_could_inject_commands_or_does_not_exist_stops_everything() {
        let ok = s(&["p"]);
        let one = |doc: Value, t: &str| resolve(t, &ok, &mut fetcher(doc, &mut vec![])).map(|r| r.text);
        assert!(one(json!({"k": "a\nreload"}), "{{secret:p#k}}").unwrap_err().contains("control character"), "a line break would run a second command");
        assert!(one(json!({"k": "a\u{1b}b"}), "{{secret:p#k}}").is_err());
        assert!(one(json!({"k": ""}), "{{secret:p#k}}").is_err());
        assert!(one(json!({"k": {"x": 1}}), "{{secret:p#k}}").unwrap_err().contains("single value"));
        assert!(one(json!({"k": 1}), "{{secret:p#nope}}").unwrap_err().contains("does not exist"));
        assert_eq!(one(json!({"k": 7}), "n={{secret:p#k}}").unwrap(), "n=7");
        // all or nothing: the second placeholder fails, so no partly filled text comes back
        assert!(one(json!({"a": "x"}), "{{secret:p#a}} {{secret:p#b}}").is_err());
        // a value that looks like a placeholder is pasted as it is, not filled in again
        assert_eq!(one(json!({"a": "{{secret:p#b}}", "b": "B"}), "{{secret:p#a}} {{secret:p#b}}").unwrap(), "{{secret:p#b}} B");
    }

    #[test]
    fn what_the_user_types_is_kept_in_memory_and_reached_only_through_its_placeholder() {
        let mut t = Typed::default();
        let vals = |v: Value| v.as_object().unwrap().clone();
        let id = t.put(&vals(json!({"community": "s3cr3t-string", "other": "x y"}))).unwrap();
        assert_eq!(id.len(), 16);
        assert_eq!(t.get(&id).unwrap()["community"], "s3cr3t-string");
        assert!(t.get("nope").is_none());
        for bad in [json!({"a b": "x"}), json!({"a": ""}), json!({"a": "line\nbreak"}), json!({"a": 5}), json!({"": "x"})] {
            assert!(t.put(&vals(bad.clone())).is_err(), "{bad}");
        }
        for i in 0..150 { t.put(&vals(json!({"k": format!("v{i}")}))).unwrap(); }
        assert!(t.0.len() <= 100, "the store is capped");
        assert!(t.get(&id).is_none(), "the oldest is dropped first");
        // the typed value is filled in through its placeholder, without any allowed path
        let ph = reference("ask/abc123", "community");
        assert_eq!(ph, "{{secret:ask/abc123#community}}");
        let mut f = |p: &str| -> Result<(Value, Source), String> { assert_eq!(p, "ask/abc123"); Ok((json!({"community": "s3cr3t-string"}), Source { path: p.into(), from: "typed".into(), synced: String::new() })) };
        let r = resolve(&format!("set token {ph} RO"), &[], &mut f).unwrap();
        assert_eq!((r.text.as_str(), r.values), ("set token s3cr3t-string RO", vec!["s3cr3t-string".to_string()]));
        // and a plugin may use a placeholder for something typed, but not invent one
        assert!(check_declared_with(&ph, &[], &|id| id == "abc123").is_ok());
        assert!(check_declared_with(&ph, &[], &|_| false).unwrap_err().contains("not something you typed"));
        assert!(check_declared(&ph, &[]).is_err());
    }

    #[test]
    fn the_layout_shows_names_and_types_never_values() {
        let l = layout(&json!({"a": {"name": "MGMT", "n": 128, "on": true, "none": null}, "users": [1, 2, 3, 4, 5, 6, 7]}));
        assert_eq!(l["a"], json!({"name": "<string>", "n": "<number>", "on": "<true/false>", "none": "<null>"}));
        assert_eq!(l["users"].as_array().unwrap().len(), 6);
        assert_eq!(l["users"][5], "... 2 more like these");
        assert!(!l.to_string().contains("MGMT") && !l.to_string().contains("128"));
    }

    #[test]
    fn paths_and_addresses_are_checked() {
        for ok in ["team/service", "a", "a-b/c_d.e"] { assert!(valid_path(ok), "{ok}"); }
        for bad in ["", "/a", "a/", "a//b", "../a", "a/../b", "a b", "a?x=1", "a#b", "-x", "--help", "a/./b", "."] { assert!(!valid_path(bad), "{bad}"); }
    }
}
