// Encrypted local vault: logins and the NetBox connection, in one file, locked by a master password.
//
//   master key = Argon2id(password, salt)         never stored
//   data key   = 32 random bytes                  stored only encrypted ("wrapped") under the master key
//   content    = XChaCha20-Poly1305(data key)     the credentials and the NetBox entry, fresh nonce on every save
//
// Changing the password makes a new data key and re-encrypts the content under it. Every header field is bound into the
// authentication tag, so editing the file in any way makes it fail to open instead of opening wrongly.
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const BAD: &str = "Wrong password, or the vault file is damaged.";
const VERSION: u32 = 1;

/// Argon2id cost. The defaults take roughly half a second on a laptop, which is what slows a guessing attack.
#[derive(Clone, Copy)]
pub struct Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}
pub const DEFAULT_COST: Cost = Cost { m_kib: 64 * 1024, t: 3, p: 1 };

#[derive(Serialize, Deserialize, Clone)]
struct Kdf {
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct Blob {
    nonce: String,
    ct: String,
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    v: u32,
    kdf: Kdf,
    wrap: Blob,
    data: Blob,
    // the data key again, sealed under a key only Windows Hello / Touch ID will give back (see biometric.rs); absent until turned on
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bio: Option<Blob>,
}

#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Credential {
    pub id: String,
    pub name: String,
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub passphrase: String, // for a passphrase-protected SSH key
    #[serde(default)]
    pub notes: String,
}

#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct NetBox {
    pub url: String,
    pub token: String,
}

/// A secret kept for plugins when HashiCorp Vault cannot be reached: a JSON object at a Vault-style path.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Variable {
    pub path: String,
    pub data: String, // the JSON object, as text
    #[serde(default)]
    pub synced: String, // when it was copied from HashiCorp Vault; "manual" if typed in (a typed-in variable wins over HashiCorp)
    #[serde(default)]
    pub secret: Vec<String>, // field patterns ("*.users.*.pass") the vault marks secret; wins over a plugin manifest that says plain
}

#[derive(Serialize, Deserialize, Default, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Content {
    #[serde(default)]
    pub credentials: Vec<Credential>,
    #[serde(default)]
    pub netbox: Option<NetBox>,
    #[serde(default)]
    pub variables: Vec<Variable>,
}

/// An open vault. Everything secret is wiped from memory when this is dropped (that is what "lock" does).
pub struct Unlocked {
    path: PathBuf,
    kdf: Kdf,
    wrap: Blob,
    bio: Option<Blob>,
    data_key: Zeroizing<[u8; 32]>,
    pub content: Content,
}

fn aad(kdf: &Kdf, tag: &str) -> Vec<u8> {
    format!("ssh-claude-vault|{VERSION}|argon2id|{}|{}|{}|{}|{tag}", kdf.m_kib, kdf.t, kdf.p, kdf.salt).into_bytes()
}

/// Compare two secrets (a token, a password hash) in the same time wherever they differ, so the answer cannot be guessed byte by byte
/// from how long it takes.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// A random 128-bit id for a credential, as hex.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn new_salt() -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    B64.encode(salt)
}

fn derive(password: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>, String> {
    // Refuse absurd costs from a doctored header before allocating gigabytes.
    if kdf.m_kib > 1 << 21 || kdf.t > 20 || kdf.p > 16 {
        return Err("The vault file is damaged.".into());
    }
    let salt = B64.decode(&kdf.salt).map_err(|_| BAD.to_string())?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|_| BAD.to_string())?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut out[..])
        .map_err(|_| BAD.to_string())?;
    Ok(out)
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Blob, String> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| "Encryption failed.".to_string())?;
    Ok(Blob { nonce: B64.encode(nonce), ct: B64.encode(ct) })
}

fn open(key: &[u8; 32], aad: &[u8], blob: &Blob) -> Result<Zeroizing<Vec<u8>>, String> {
    let nonce = B64.decode(&blob.nonce).map_err(|_| BAD.to_string())?;
    let ct = B64.decode(&blob.ct).map_err(|_| BAD.to_string())?;
    if nonce.len() != 24 {
        return Err(BAD.into());
    }
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| BAD.to_string())
}

/// Write via a temp file and rename, so a crash mid-write cannot leave a half-written file. Keeps one `.bak`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    // one writer at a time: the temp file has a fixed name, so two saves at once would mix their bytes into one file
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp); // a leftover temp file keeps its old permissions; the mode below applies only to a new one
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600); // owner only
    }
    let mut f = opts.open(&tmp).map_err(|e| format!("Cannot write {}: {e}", tmp.display()))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| format!("Cannot write {}: {e}", tmp.display()))?;
    drop(f);
    if path.exists() {
        let _ = std::fs::copy(path, path.with_extension("bak"));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("Cannot replace {}: {e}", path.display()))
}

pub fn create(path: &Path, password: &str, cost: Cost) -> Result<Unlocked, String> {
    // held from the "exists" check to the save, so two creates at once cannot both pass it and the second overwrite the first
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if path.exists() {
        return Err("A vault already exists.".into());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    }
    let kdf = Kdf { m_kib: cost.m_kib, t: cost.t, p: cost.p, salt: new_salt() };
    let master = derive(password, &kdf)?;
    let mut data_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut data_key[..]);
    let wrap = seal(&master, &aad(&kdf, "wrap"), &data_key[..])?;
    let vault = Unlocked { path: path.to_path_buf(), kdf, wrap, bio: None, data_key, content: Content::default() };
    vault.save()?;
    Ok(vault)
}

pub fn unlock(path: &Path, password: &str) -> Result<Unlocked, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Cannot read the vault: {e}"))?;
    let f: FileFormat = serde_json::from_slice(&bytes).map_err(|_| "The vault file is damaged.".to_string())?;
    if f.v != VERSION {
        return Err("This vault was made by a different version of the app.".into());
    }
    let master = derive(password, &f.kdf)?;
    let wrapped = open(&master, &aad(&f.kdf, "wrap"), &f.wrap)?;
    if wrapped.len() != 32 {
        return Err(BAD.into());
    }
    let mut data_key = Zeroizing::new([0u8; 32]);
    data_key.copy_from_slice(&wrapped);
    let plain = open(&data_key, &aad(&f.kdf, "data"), &f.data)?;
    let content: Content = serde_json::from_slice(&plain).map_err(|_| BAD.to_string())?;
    Ok(Unlocked { path: path.to_path_buf(), kdf: f.kdf, wrap: f.wrap, bio: f.bio, data_key, content })
}

fn bio_aad() -> Vec<u8> { // not tied to the password's salt (kept as it was, so existing files open; a password change turns bio off anyway)
    format!("ssh-claude-vault|{VERSION}|bio").into_bytes()
}

/// Is the biometric unlock turned on in this vault file?
pub fn has_bio(path: &Path) -> bool {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<FileFormat>(&b).ok()).is_some_and(|f| f.bio.is_some())
}

/// Open the vault with the key the operating system released after a fingerprint, face or PIN, instead of the password.
pub fn unlock_with_key(path: &Path, key: &[u8; 32]) -> Result<Unlocked, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Cannot read the vault: {e}"))?;
    let f: FileFormat = serde_json::from_slice(&bytes).map_err(|_| "The vault file is damaged.".to_string())?;
    if f.v != VERSION {
        return Err("This vault was made by a different version of the app.".into());
    }
    let bio = f.bio.clone().ok_or("Biometric unlock is not turned on for this vault.")?;
    let wrapped = open(key, &bio_aad(), &bio).map_err(|_| "The biometric key no longer fits this vault. Unlock with the master password and turn it on again.".to_string())?;
    if wrapped.len() != 32 {
        return Err(BAD.into());
    }
    let mut data_key = Zeroizing::new([0u8; 32]);
    data_key.copy_from_slice(&wrapped);
    let plain = open(&data_key, &aad(&f.kdf, "data"), &f.data)?;
    let content: Content = serde_json::from_slice(&plain).map_err(|_| BAD.to_string())?;
    Ok(Unlocked { path: path.to_path_buf(), kdf: f.kdf, wrap: f.wrap, bio: f.bio, data_key, content })
}

impl Unlocked {
    /// Encrypt the current content with a fresh nonce and replace the file.
    pub fn save(&self) -> Result<(), String> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.content).map_err(|e| e.to_string())?);
        let data = seal(&self.data_key, &aad(&self.kdf, "data"), &plain)?;
        let file = FileFormat { v: VERSION, kdf: self.kdf.clone(), wrap: self.wrap.clone(), data, bio: self.bio.clone() };
        write_atomic(&self.path, &serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?)
    }

    /// Turn the biometric unlock on (with the key the OS will hand back) or off (None).
    pub fn set_bio(&mut self, key: Option<&[u8; 32]>) -> Result<(), String> {
        self.bio = key.map(|k| seal(k, &bio_aad(), &self.data_key[..])).transpose()?;
        self.save()
    }

    /// New password, new salt and a new data key, so the old password with an old copy of the file (a synced folder's history, a
    /// backup) cannot open anything saved from now on. The biometric copy seals the old data key and cannot be resealed without
    /// asking the person, so it is turned off. If the file cannot be written, nothing changes.
    pub fn change_password(&mut self, new_password: &str) -> Result<(), String> {
        let kdf = Kdf { salt: new_salt(), ..self.kdf.clone() };
        let master = derive(new_password, &kdf)?;
        let mut data_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut data_key[..]);
        let wrap = seal(&master, &aad(&kdf, "wrap"), &data_key[..])?;
        let old = (std::mem::replace(&mut self.kdf, kdf), std::mem::replace(&mut self.wrap, wrap), std::mem::replace(&mut self.data_key, data_key), self.bio.take());
        if let Err(e) = self.save() {
            (self.kdf, self.wrap, self.data_key, self.bio) = old; // else the next save would quietly switch to the new password
            return Err(e);
        }
        // save() kept the file as it was as vault.bak, and the OLD password still opens that: remove it, or the change protects nothing
        let bak = self.path.with_extension("bak");
        match std::fs::remove_file(&bak) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("The password was changed, but {} could not be deleted: {e}. The old password still opens that file, so delete it yourself.", bak.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Cost = Cost { m_kib: 64, t: 1, p: 1 }; // real cost makes tests needlessly slow
    const PW: &str = "correct horse battery staple";

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshclaude-vault-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("vault.json")
    }

    fn cred(id: &str) -> Credential {
        Credential {
            id: id.into(), name: "core switches".into(), username: "netadmin-xyz".into(),
            password: "hunter2-secret".into(), passphrase: "key-pass-777".into(), notes: String::new(),
        }
    }

    #[test]
    fn round_trip() {
        let path = temp("rt");
        let mut v = create(&path, PW, FAST).unwrap();
        v.content.credentials.push(cred("a1"));
        v.content.netbox = Some(NetBox { url: "https://netbox.example".into(), token: "tok-123".into() });
        v.save().unwrap();
        drop(v);
        let v = unlock(&path, PW).unwrap();
        assert_eq!(v.content.credentials.len(), 1);
        assert_eq!(v.content.credentials[0].password, "hunter2-secret");
        assert_eq!(v.content.credentials[0].passphrase, "key-pass-777");
        assert_eq!(v.content.netbox.as_ref().unwrap().token, "tok-123");
    }

    #[test]
    fn wrong_password_is_rejected() {
        let path = temp("wrong");
        create(&path, PW, FAST).unwrap();
        assert!(unlock(&path, "not the password").is_err());
        assert!(unlock(&path, "").is_err());
    }

    #[test]
    fn nothing_readable_on_disk() {
        let path = temp("plain");
        let mut v = create(&path, PW, FAST).unwrap();
        v.content.credentials.push(cred("a1"));
        v.content.netbox = Some(NetBox { url: "https://netbox.internal.example".into(), token: "tok-123".into() });
        v.save().unwrap();
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        for secret in ["hunter2-secret", "netadmin-xyz", "core switches", "key-pass-777", "netbox.internal", "tok-123", PW] {
            assert!(!text.contains(secret), "{secret} is readable in the vault file");
        }
    }

    #[test]
    fn tampering_is_detected() {
        let path = temp("tamper");
        let mut v = create(&path, PW, FAST).unwrap();
        v.content.credentials.push(cred("a1"));
        v.save().unwrap();
        let original = std::fs::read(&path).unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut j: serde_json::Value = serde_json::from_slice(&original).unwrap();
            f(&mut j);
            std::fs::write(&path, serde_json::to_vec(&j).unwrap()).unwrap();
            unlock(&path, PW)
        };
        // flip a byte of the encrypted content
        assert!(edit(&|j| {
            let mut ct = B64.decode(j["data"]["ct"].as_str().unwrap()).unwrap();
            ct[0] ^= 1;
            j["data"]["ct"] = B64.encode(ct).into();
        }).is_err());
        // flip a byte of the wrapped key
        assert!(edit(&|j| {
            let mut ct = B64.decode(j["wrap"]["ct"].as_str().unwrap()).unwrap();
            ct[0] ^= 1;
            j["wrap"]["ct"] = B64.encode(ct).into();
        }).is_err());
        // weaken a key-derivation setting
        assert!(edit(&|j| j["kdf"]["t"] = 2.into()).is_err());
        // swap the encrypted content for another vault's: same password, different data key
        let other = temp("tamper-other");
        let mut o = create(&other, PW, FAST).unwrap();
        o.content.credentials.push(cred("zz"));
        o.save().unwrap();
        let theirs: serde_json::Value = serde_json::from_slice(&std::fs::read(&other).unwrap()).unwrap();
        assert!(edit(&|j| j["data"] = theirs["data"].clone()).is_err());
        // the untouched file still opens
        std::fs::write(&path, &original).unwrap();
        assert!(unlock(&path, PW).is_ok());
    }

    #[test]
    fn absurd_cost_in_header_is_refused_quickly() {
        let path = temp("cost");
        create(&path, PW, FAST).unwrap();
        let mut j: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        j["kdf"]["m_kib"] = 4_000_000_000u64.into();
        std::fs::write(&path, serde_json::to_vec(&j).unwrap()).unwrap();
        assert!(unlock(&path, PW).is_err());
    }

    #[test]
    fn change_password() {
        let path = temp("chpw");
        let mut v = create(&path, PW, FAST).unwrap();
        v.content.credentials.push(cred("a1"));
        v.save().unwrap();
        assert!(path.with_extension("bak").exists(), "saving keeps a backup, locked with the current password");
        let old_key = *v.data_key;
        v.change_password("a brand new passphrase").unwrap();
        assert_ne!(old_key, *v.data_key, "a new data key, so the old password and an old copy cannot open what is saved from now on");
        drop(v);
        assert!(!path.with_extension("bak").exists(), "the backup is locked with the OLD password, so it must go");
        assert!(unlock(&path, PW).is_err(), "old password must stop working");
        let v = unlock(&path, "a brand new passphrase").unwrap();
        assert_eq!(v.content.credentials[0].password, "hunter2-secret");
    }

    #[test]
    fn a_password_change_that_cannot_be_written_changes_nothing() {
        let path = temp("chpw-fail");
        let mut v = create(&path, PW, FAST).unwrap();
        v.content.credentials.push(cred("a1"));
        v.save().unwrap();
        std::fs::create_dir(path.with_extension("tmp")).unwrap(); // the temp file cannot be written
        assert!(v.change_password("a brand new passphrase").is_err());
        std::fs::remove_dir(path.with_extension("tmp")).unwrap();
        v.save().unwrap(); // a later save must not quietly switch to the new password
        drop(v);
        assert!(unlock(&path, "a brand new passphrase").is_err());
        assert_eq!(unlock(&path, PW).unwrap().content.credentials[0].id, "a1");
    }

    #[test]
    fn saves_use_fresh_nonces_and_create_never_overwrites() {
        let path = temp("nonce");
        let v = create(&path, PW, FAST).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        v.save().unwrap();
        assert_ne!(first, std::fs::read_to_string(&path).unwrap(), "identical ciphertext means a reused nonce");
        assert!(create(&path, "other", FAST).is_err(), "an existing vault must never be overwritten");
        assert!(unlock(&path, PW).is_ok());
    }

    #[test]
    fn two_creates_at_once_make_one_vault() {
        let path = temp("create-race");
        let made: Vec<bool> = std::thread::scope(|s| {
            let a = s.spawn(|| create(&path, PW, FAST).is_ok());
            let b = s.spawn(|| create(&path, "other password", FAST).is_ok());
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(made.iter().filter(|&&ok| ok).count(), 1, "the second must be refused, not overwrite the first");
        assert!(unlock(&path, if made[0] { PW } else { "other password" }).is_ok(), "the vault on disk is the one that was reported made");
    }

    #[test]
    fn saves_at_the_same_moment_never_mix() {
        let path = temp("race");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let texts: Vec<String> = (0..8).map(|i| format!("{i}").repeat(200_000)).collect();
        let hs: Vec<_> = texts.iter().cloned().map(|t| { let p = path.clone(); std::thread::spawn(move || for _ in 0..10 { write_atomic(&p, t.as_bytes()).unwrap(); }) }).collect();
        hs.into_iter().for_each(|h| h.join().unwrap());
        let got = std::fs::read_to_string(&path).unwrap();
        assert!(texts.contains(&got), "the file is exactly one of the saves, not a mix");
    }

    #[test]
    fn write_atomic_keeps_a_backup() {
        let path = temp("bak");
        create(&path, PW, FAST).unwrap();
        write_atomic(&path, b"{\"second\":true}").unwrap();
        assert!(path.with_extension("bak").exists());
        assert!(std::fs::read(path.with_extension("bak")).unwrap().len() > 20);
    }

    #[test]
    fn the_biometric_key_opens_the_vault_and_a_password_change_turns_it_off() {
        let path = temp("bio");
        let mut v = create(&path, PW, FAST).unwrap();
        v.content.credentials.push(cred("a"));
        v.save().unwrap();
        assert!(!has_bio(&path));
        let key = [7u8; 32];
        v.set_bio(Some(&key)).unwrap();
        assert!(has_bio(&path));
        assert_eq!(unlock_with_key(&path, &key).unwrap().content.credentials[0].id, "a");
        assert!(unlock_with_key(&path, &[8u8; 32]).is_err(), "another key must not open it");
        v.set_bio(None).unwrap();
        assert!(!has_bio(&path) && unlock_with_key(&path, &key).is_err());
        v.set_bio(Some(&key)).unwrap();
        v.change_password("a different password entirely").unwrap();
        assert!(!has_bio(&path) && unlock_with_key(&path, &key).is_err(), "the biometric copy holds the old data key, so it goes");
        assert!(unlock(&path, "a different password entirely").is_ok());
    }
}
