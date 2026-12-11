// Phase 1 check: cargo run --example ssh_cli -- <host> <port> <user> <keyfile>
#[path = "../src/ssh.rs"]
#[allow(dead_code)]
mod ssh;
#[path = "../src/hostkeys.rs"]
#[allow(dead_code)]
mod hostkeys;
#[path = "../src/vault.rs"]
#[allow(dead_code)]
mod vault;
#[path = "../src/proxy.rs"]
#[allow(dead_code)]
mod proxy;
#[path = "../src/netstat.rs"]
#[allow(dead_code)]
mod netstat;
use std::time::Duration;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let s = ssh::Session::connect(&a[1], a[2].parse().unwrap(), &a[3], ssh::Auth::Key { path: a[4].clone(), passphrase: None }, 40, 120, None, Default::default(), |_| {}, || {})
        .await
        .expect("connect");
    assert!(s.wait_for("$", Duration::from_secs(20)).await, "no shell prompt:\n{}", s.screen());
    // The quotes split the marker so only the command's *output*, not the echoed input, contains it.
    s.send("echo PHASE1_O''K && whoami\r").await.unwrap();
    let ok = s.wait_for("PHASE1_OK", Duration::from_secs(10)).await;
    println!("{}", s.screen());
    assert!(ok, "marker not found in screen");
    println!("PHASE 1 PASS");

    // Pager + full-output check: 200 lines is far more than the 40-row screen. echo stands in for pager commands.
    // Deliberately no settle-wait here: the slow `whoami` above may still be running, run() must wait for the prompt.
    let out = s.run("seq 1 200", "echo PAGER_O''FF", "echo PAGER_O''N", Duration::from_secs(10)).await.unwrap();
    assert!(out.contains("\n1\n") && out.contains("\n200\n"), "lost lines of long output");
    assert!(!out.contains("PAGER_OFF"), "pager-off output leaked into the command result");
    // Order check on a short command (the long one scrolled the pager lines off the visible screen).
    let short = s.run("echo SHO''RT", "echo PAGER_O''FF", "echo PAGER_O''N", Duration::from_secs(10)).await.unwrap();
    assert!(short.contains("SHORT"), "short command output missing: {short:?}");
    let screen = s.screen();
    let (off, mid, on) = (screen.rfind("PAGER_OFF"), screen.rfind("SHORT"), screen.rfind("PAGER_ON"));
    assert!(matches!((off, mid, on), (Some(a), Some(b), Some(c)) if a < b && b < c), "wrong order:\n{screen}");
    println!("PAGER+CAPTURE PASS ({} lines returned)", out.lines().count());

    // Fallback: no pager commands configured, output stops at --More-- three pages deep. run() must press space.
    let sim = "bash ~/sshtest/pagersim.sh";
    let out = s.run(sim, "", "", Duration::from_secs(20)).await.unwrap();
    assert!(out.contains("p1-line1\n") && out.contains("p2-line15\n") && out.contains("p3-line15\n") && out.contains("PAGER_DONE"),
        "pager fallback lost output:\n{out}");
    assert!(!out.contains("--More--"), "pager prompt left in the result:\n{out}");
    println!("PAGER FALLBACK PASS");

    // Stale pager: leave the session sitting at --More--, then run an ordinary command.
    s.send(&format!("{sim}\r")).await.unwrap();
    assert!(s.wait_for("--More--", Duration::from_secs(10)).await, "pager sim did not start");
    let out = s.run("echo STALE_O''K", "", "", Duration::from_secs(20)).await.unwrap();
    assert!(out.contains("STALE_OK"), "command after a stuck --More-- was swallowed:\n{out}");
    println!("STALE PAGER PASS");
}
