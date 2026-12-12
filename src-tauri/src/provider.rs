// External secret providers: a helper program that reads a secret for us, so a new backend (AWS, Azure, 1Password...) needs no rebuild.
//
// A provider is a folder in the settings folder: providers/<name>/provider.json
//   { "name": "aws", "command": ["python", "read.py"], "paths": ["team/*"] }
// `command` runs inside that folder with `read <path>` added; it must print one JSON object on stdout and exit 0.
// `paths` (optional) limits which secret paths it is asked about; a trailing * matches any rest.
// The secret path goes on the command line (it is not secret); credentials belong in the helper's own login or environment, never here.
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const MAX_OUT: u64 = 200_000;
const TIMEOUT: Duration = Duration::from_secs(20);

/// What reads the secret: a helper program, or HashiCorp Vault through the app's own sign-in (the one built-in provider).
enum Kind {
    Exec { dir: PathBuf, command: Vec<String> },
    HashiCorp { session: Option<crate::hashicorp::HcSession>, kv: String },
}

pub struct Provider {
    pub name: String,
    kind: Kind,
    paths: Vec<String>,
}

/// The built-in HashiCorp provider. Not signed in: it is still in the chain, and says so when asked.
pub fn hashicorp(session: Option<crate::hashicorp::HcSession>, kv: &str) -> Provider {
    Provider { name: "hashicorp".into(), kind: Kind::HashiCorp { session, kv: kv.into() }, paths: vec![] }
}

fn load_one(dir: &Path) -> Result<Provider, String> {
    let m: Value = serde_json::from_slice(&std::fs::read(dir.join("provider.json")).map_err(|e| e.to_string())?).map_err(|e| format!("provider.json: {e}"))?;
    let list = |k: &str| m[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
    let command = list("command");
    let name = m["name"].as_str().map(str::to_string).unwrap_or_else(|| dir.file_name().unwrap_or_default().to_string_lossy().into_owned());
    if command.is_empty() {
        return Err("provider.json needs a \"command\" list".into());
    }
    // the name is shown as where a secret came from: it may not pass for the built-in sources
    if !crate::plugins::valid_name(&name) || ["hashicorp", "local", "typed"].contains(&name.to_ascii_lowercase().as_str()) {
        return Err(format!("provider.json: {name:?} is not a usable name"));
    }
    Ok(Provider { name, kind: Kind::Exec { dir: dir.to_path_buf(), command }, paths: list("paths") })
}

/// The providers in `<config>/providers`, in name order. A broken one is skipped.
pub fn load(config: &Path) -> Vec<Provider> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(config.join("providers")).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    dirs.iter().filter_map(|d| load_one(d).ok()).collect()
}

impl Provider {
    fn wants(&self, path: &str) -> bool {
        self.paths.is_empty() || self.paths.iter().any(|p| match p.strip_suffix('*') { Some(pre) => path.starts_with(pre), None => p == path })
    }

    /// Read `path`. The caller has already checked the path with `secrets::valid_path`.
    pub fn read(&self, path: &str) -> Result<Value, String> {
        match &self.kind {
            Kind::HashiCorp { session: Some(s), kv } => crate::hashicorp::kv_read(s, kv, path),
            Kind::HashiCorp { session: None, .. } => Err("You are not signed in to HashiCorp Vault in this app (Vault → HashiCorp Vault...; a login made in a terminal counts once you press \"Use my vault CLI login\").".into()),
            Kind::Exec { dir, command } => self.run(dir, command, path),
        }
    }

    fn run(&self, dir: &Path, command: &[String], path: &str) -> Result<Value, String> {
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]).args(["read", path]).current_dir(dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
        let name = &self.name;
        let mut child = cmd.spawn().map_err(|e| format!("Provider {name}: could not run {:?} ({e})", command[0]))?;
        let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        // each pipe has its own reader: one reader taking them in turn leaves the helper stuck on a full stderr pipe while we wait on stdout
        let (tx, rx) = mpsc::channel();
        let tx2 = tx.clone();
        std::thread::spawn(move || { let mut o = String::new(); let _ = (&mut out).take(MAX_OUT + 1).read_to_string(&mut o); let _ = tx.send((true, o)); });
        std::thread::spawn(move || { // keep draining after the first 500 bytes so the helper never blocks writing to it
            let mut e = String::new();
            let _ = (&mut err).take(500).read_to_string(&mut e);
            let _ = std::io::copy(&mut err, &mut std::io::sink());
            let _ = tx2.send((false, e));
        });
        let (mut o, mut e, deadline) = (None, None, std::time::Instant::now() + TIMEOUT);
        while o.is_none() || e.is_none() {
            match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok((true, s)) => o = Some(s),
                Ok((false, s)) => e = Some(s),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait(); // reap it, so no zombie is left behind
                    return Err(format!("Provider {name} did not answer in {} seconds.", TIMEOUT.as_secs()));
                }
            }
        }
        let (o, e) = (o.unwrap_or_default(), e.unwrap_or_default());
        let ok = child.wait().map(|s| s.success()).unwrap_or(false);
        if !ok {
            let first: String = e.lines().next().unwrap_or("no message").chars().filter(|c| !c.is_control()).collect();
            return Err(format!("Provider {name} failed: {}", first.trim()));
        }
        if o.len() as u64 > MAX_OUT {
            return Err(format!("Provider {name} returned more than {MAX_OUT} bytes."));
        }
        serde_json::from_str::<Value>(&o).ok().filter(Value::is_object).ok_or_else(|| format!("Provider {name} must print one JSON object."))
    }
}

/// Ask each provider that wants `path`, in order. None: no provider wanted it; Some(Err): they were asked and all failed (their messages joined).
pub fn read_any(providers: &[Provider], path: &str) -> Option<Result<(Value, String), String>> {
    let mut why = vec![];
    for p in providers.iter().filter(|p| p.wants(path)) {
        match p.read(path) {
            Ok(d) => return Some(Ok((d, p.name.clone()))),
            Err(e) => why.push(e),
        }
    }
    (!why.is_empty()).then(|| Err(why.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_filter() {
        let p = Provider { name: "t".into(), kind: Kind::Exec { dir: ".".into(), command: vec!["x".into()] }, paths: vec!["team/*".into(), "one".into()] };
        assert!(p.wants("team/a") && p.wants("one") && !p.wants("other") && !p.wants("one/two"));
    }

    #[test]
    fn runs_a_helper_and_checks_its_output() {
        let dir = std::env::temp_dir().join(format!("sshc-prov-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("providers/echo")).unwrap();
        let prov = dir.join("providers/echo");
        // cargo test runs everywhere cargo does, so the helper is a tiny sh/cmd script chosen by platform
        let (file, body, cmd) = if cfg!(windows) { ("r.cmd", "@echo {\"user\":\"u\"}\r\n", r#"["cmd","/c",".\\r.cmd"]"#) } else { ("r.sh", "#!/bin/sh\necho '{\"user\":\"u\"}'\n", r#"["sh","r.sh"]"#) };
        std::fs::write(prov.join(file), body).unwrap();
        std::fs::write(prov.join("provider.json"), format!(r#"{{"name":"echo","command":{cmd},"paths":["team/*"]}}"#)).unwrap();
        let ps = load(&dir);
        assert_eq!(ps.len(), 1);
        let (d, from) = read_any(&ps, "team/x").unwrap().unwrap();
        assert_eq!((d["user"].as_str(), from.as_str()), (Some("u"), "echo"));
        assert!(read_any(&ps, "other/x").is_none());
        let chain = [hashicorp(None, "secret"), load(&dir).remove(0)];
        assert_eq!(read_any(&chain, "team/x").unwrap().unwrap().1, "echo"); // signed out: falls through to the helper
        assert!(read_any(&chain[..1], "team/x").unwrap().unwrap_err().contains("not signed in"));
        // a helper may not call itself one of the built-in sources (the review box would say "the local copy")
        std::fs::write(prov.join("provider.json"), format!(r#"{{"name":"Local","command":{cmd}}}"#)).unwrap();
        assert!(load(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
