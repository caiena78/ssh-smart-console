// The policy against a REAL session: allow, confirm (with an edit), block, and "a block cannot be typed around".
// cargo run --example policy_live -- <host> <port> <user> <keyfile>      (a throwaway local sshd is fine)
// The "user" at the confirm box is simulated: the emitter answers each review_command by sending what it is told to.
#[path = "../src/ssh.rs"]
mod ssh;
#[path = "../src/hostkeys.rs"]
#[allow(dead_code)]
mod hostkeys;
#[path = "../src/vault.rs"]
#[allow(dead_code)]
mod vault;
#[path = "../src/bridge.rs"]
mod bridge;
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/mcp.rs"]
mod mcp;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 5 {
        eprintln!("usage: policy_live <host> <port> <user> <keyfile>");
        std::process::exit(2);
    }
    let s = ssh::Session::connect(&a[1], a[2].parse().unwrap(), &a[3], ssh::Auth::Key { path: a[4].clone(), passphrase: None }, 40, 120, None, Default::default(), |_| {}, || {}).await.expect("connect");
    s.wait_for("$", Duration::from_secs(20)).await;
    let hub = Arc::new(mcp::Hub::new("t".into()));
    let id = hub.alloc_id();
    hub.add(id, "local", format!("{}@{}:{}", a[3], a[1], a[2]), Arc::new(s), (String::new(), String::new()));

    let (notices, asks, typed) = (Arc::new(Mutex::new(Vec::<Value>::new())), Arc::new(Mutex::new(Vec::<Value>::new())), Arc::new(Mutex::new(None::<String>)));
    let (n2, a2, t2, h2) = (notices.clone(), asks.clone(), typed.clone(), hub.clone());
    hub.bridge.set_emitter(move |id, action, args| match action {
        "policy_blocked" => n2.lock().unwrap().push(args.clone()),
        "review_command" => {
            a2.lock().unwrap().push(args.clone());
            let text = t2.lock().unwrap().take().unwrap_or_else(|| args["command"].as_str().unwrap_or("").to_string());
            h2.bridge.reply(id, true, json!({"send": true, "text": text}));
        }
        _ => {}
    });

    let set = |v: Value| hub.set_policy(serde_json::from_value::<policy::Policy>(v).unwrap().compile().unwrap());
    set(json!({"default": "confirm", "defaultNote": "Ask first.", "rules": [
        {"action": "allow", "match": "regex", "pattern": "^echo\\b[^;&|<>]*$", "note": "echo is harmless"},
        {"action": "confirm", "match": "glob", "pattern": "printf *", "note": "printf writes text"},
        {"action": "block", "match": "regex", "pattern": "\\brm\\b", "note": "Never delete from here."}]}));

    let mut failed = 0;
    let mut check = |ok: bool, what: &str, extra: String| {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        if !ok { println!("     {extra}"); failed += 1; }
    };
    let run = |cmds: &[&str]| { let v: Vec<String> = cmds.iter().map(|c| c.to_string()).collect(); let h = hub.clone(); async move { h.run_batch(Some("local"), v, 8000).await } };
    let counts = || (asks.lock().unwrap().len(), notices.lock().unwrap().len());

    // allowed: runs at once, nobody is asked, nobody is told
    let r = run(&["echo alpha-ok"]).await;
    check(r.as_ref().is_ok_and(|o| o.contains("alpha-ok")) && counts() == (0, 0), "an allowed command runs at once with no box and no popup", format!("{r:?} {:?}", counts()));

    // confirm: the whole set goes to the box, with the reason; sent as it is when the user does not change it
    let r = run(&["echo beta-ok", "printf gamma-ok\\n"]).await;
    let ask = asks.lock().unwrap().last().cloned();
    check(r.as_ref().is_ok_and(|o| o.contains("gamma-ok")) && counts() == (1, 0), "a line that needs confirmation puts the set in the box and then sends it", format!("{r:?} {:?}", counts()));
    check(ask.as_ref().is_some_and(|a| a["reasons"].as_array().is_some_and(|r| r.len() == 1 && r[0]["line"] == "printf gamma-ok\\n" && r[0]["why"].as_str().unwrap().contains("rule 2"))), "the box says which rule asked", format!("{ask:?}"));

    // confirm + the user edits: what they typed is what runs
    *typed.lock().unwrap() = Some("echo edited-ok".into());
    let r = run(&["printf original\\n"]).await;
    check(r.as_ref().is_ok_and(|o| o.contains("edited-ok") && !o.contains("original") && o.contains("edited the commands")), "an edit in the box is what is sent, and the AI is told", format!("{r:?}"));

    // block: nothing is sent, the AI gets the rule, the window gets a popup, nobody is asked
    let before = counts();
    let r = run(&["echo must-not-run", "rm -rf /tmp/nothing"]).await;
    let e = r.clone().err().unwrap_or_default();
    check(e.contains("Blocked by the user's policy") && e.contains("rule 3") && e.contains("Never delete from here.") && e.contains("NOTHING was sent"), "a blocked line refuses the whole set and names the rule to the AI", format!("{r:?}"));
    let n = notices.lock().unwrap().last().cloned();
    check(counts() == (before.0, before.1 + 1) && n.as_ref().is_some_and(|n| n["lines"][0]["rule"]["index"] == 3 && n["lines"][0]["line"] == "rm -rf /tmp/nothing" && n["source"] == "ai"), "the window gets one popup with the rule", format!("{n:?}"));
    let after = run(&["echo marker-after"]).await.unwrap_or_default();
    check(!after.contains("must-not-run"), "the line before the blocked one was not sent either", after);

    // a block cannot be typed around: the user's edit is checked again
    *typed.lock().unwrap() = Some("echo fine\nrm -rf /tmp/q".into());
    let r = run(&["printf z\\n"]).await;
    check(r.clone().err().is_some_and(|e| e.contains("Blocked by the user's policy") && e.contains("rm -rf /tmp/q")), "a blocked line typed into the box is refused too", format!("{r:?}"));

    // the default, with its note
    let before = asks.lock().unwrap().len();
    let r = run(&["whoami"]).await;
    let ask = asks.lock().unwrap().last().cloned();
    check(r.is_ok() && asks.lock().unwrap().len() == before + 1 && ask.is_some_and(|a| a["reasons"][0]["why"].as_str().unwrap().contains("no rule matched") && a["reasons"][0]["why"].as_str().unwrap().contains("Ask first.")), "a line no rule matches gets the default, and the box says so", String::new());

    // presets: read-only blocks what review confirms; read/write sends it
    hub.set_policy(policy::Policy::preset("readonly").unwrap().compile().unwrap());
    let r = run(&["echo hi"]).await;
    check(r.clone().err().is_some_and(|e| e.contains("Read-only")), "the read-only preset blocks everything but show, display and ping", format!("{r:?}"));
    hub.set_policy(policy::Policy::preset("readwrite").unwrap().compile().unwrap());
    let before = counts();
    let r = run(&["echo rw-ok"]).await;
    check(r.as_ref().is_ok_and(|o| o.contains("rw-ok")) && counts() == before, "the read/write preset sends it without a box", format!("{r:?}"));

    // paging lines are dropped whatever the rules say
    let r = run(&["terminal length 0"]).await;
    check(r.clone().err().is_some_and(|e| e.contains("nothing to send")), "paging commands are dropped, not judged", format!("{r:?}"));

    println!("{}", if failed == 0 { "\nALL PASSED" } else { "\nSOME FAILED" });
    std::process::exit(if failed == 0 { 0 } else { 1 });
}
