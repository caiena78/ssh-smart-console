// Multi-session check: two sessions in one Hub, served on 127.0.0.1:8771. Drive it with curl / sshctl.
// cargo run --example hub_test -- <host> <port> <user> <keyfile>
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
use std::{sync::Arc, time::Duration};

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let hub = Arc::new(mcp::Hub::new("test".into())); // sshctl needs SSH_CLAUDE_TOKEN=test
    for name in ["alpha", "beta"] {
        let s = ssh::Session::connect(&a[1], a[2].parse().unwrap(), &a[3], ssh::Auth::Key { path: a[4].clone(), passphrase: None }, 40, 120, None, Default::default(), |_| {}, || {})
            .await
            .expect("connect");
        s.wait_for("$", Duration::from_secs(20)).await;
        let id = hub.alloc_id();
        hub.add(id, name, format!("{}@{}:{}", a[3], a[1], a[2]), Arc::new(s), (String::new(), String::new()));
    }
    hub.set_policy(policy::Policy::preset("readwrite").unwrap().compile().unwrap());
    println!("READY");
    mcp::serve(hub, 8771, Arc::new(std::sync::atomic::AtomicBool::new(false))).await.unwrap();
}
