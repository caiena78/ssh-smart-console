// Web users and sign-in: password hashing, the user record, and the state that rate-limits sign-ins and tracks signed-in sessions.
use super::*;

#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    pub(super) salt: String,
    pub(super) hash: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub last_login: String,
}


pub(super) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(super) fn unhex(s: &str) -> Option<Vec<u8>> {
    (s.len() % 2 == 0).then(|| ())?;
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub(super) fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

pub(super) fn argon(pw: &str, salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    // OWASP's minimum for argon2id: 19 MiB, 2 passes, 1 lane
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19456, 2, 1, Some(32)).expect("params"));
    a.hash_password_into(pw.as_bytes(), salt, &mut out).expect("argon2");
    out
}

pub(super) fn make_user(name: &str, password: &str, role: Role) -> User {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    User { name: name.into(), role, salt: hex(&salt), hash: hex(&argon(password, &salt)), disabled: false,
           created: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(), last_login: String::new() }
}

pub(super) fn check_password(u: &User, password: &str) -> bool {
    match (unhex(&u.salt), unhex(&u.hash)) {
        (Some(salt), Some(hash)) => crate::vault::same(&argon(password, &salt), &hash),
        _ => false,
    }
}

pub fn valid_user_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.@-".contains(c))
}

pub(super) fn check_new_password(name: &str, p: &str) -> Result<(), String> {
    if p.chars().count() < 10 {
        return Err("The password must be at least 10 characters.".into());
    }
    if p.len() > 200 || p.chars().any(|c| c.is_control()) {
        return Err("The password is too long or has a control character.".into());
    }
    if p.eq_ignore_ascii_case(name) {
        return Err("The password may not be the user name.".into());
    }
    Ok(())
}


// ---------- sign-in state ----------

pub(super) struct Sess {
    pub(super) user: String,
    pub(super) created: Instant,
    pub(super) last: Instant,
    pub(super) wall: (SystemTime, SystemTime), // created and last by the wall clock too: on macOS/Linux an Instant stops while asleep
}

impl Sess {
    pub(super) fn new(user: String) -> Sess {
        let (now, wall) = (Instant::now(), SystemTime::now());
        Sess { user, created: now, last: now, wall: (wall, wall) }
    }
    pub(super) fn alive(&self) -> bool {
        let ago = |t: SystemTime| t.elapsed().unwrap_or_default();
        self.last.elapsed() <= IDLE && self.created.elapsed() <= LIFETIME && ago(self.wall.1) <= IDLE && ago(self.wall.0) <= LIFETIME
    }
    pub(super) fn touch(&mut self) {
        (self.last, self.wall.1) = (Instant::now(), SystemTime::now());
    }
}

#[derive(Default)]
pub(super) struct Fail {
    pub(super) count: u32,
    pub(super) until: Option<Instant>,
    pub(super) last: Option<Instant>,
}

#[derive(Default)]
pub(super) struct AuthState {
    pub(super) sessions: HashMap<String, Sess>,
    pub(super) by_ip: HashMap<IpAddr, Fail>,
    pub(super) by_user: HashMap<String, Fail>,
    /// Addresses a user has signed in from since the app started. Strangers' failures lock a user name, so without this anyone could
    /// keep the real user out by failing 20 times; an address that has proved it is them still gets its own try (the per-address limit applies).
    pub(super) known: HashMap<String, Vec<IpAddr>>,
}

pub(super) fn wait_for(f: &Fail, threshold: u32) -> Option<u64> {
    let until = f.until?;
    (f.count >= threshold && until > Instant::now()).then(|| (until - Instant::now()).as_secs() + 1)
}

pub(super) fn bump(f: &mut Fail, threshold: u32, base: u64) {
    f.count += 1;
    f.last = Some(Instant::now());
    if f.count >= threshold {
        let secs = (base << (f.count - threshold).min(6)).min(900);
        f.until = Some(Instant::now() + Duration::from_secs(secs));
    }
}

impl AuthState {
    /// Seconds to wait before another attempt, if this address or this user name has failed too often.
    pub(super) fn locked(&self, ip: IpAddr, user: &str) -> Option<u64> {
        let a = self.by_ip.get(&ip).and_then(|f| wait_for(f, 5));
        let known = self.known.get(user).is_some_and(|v| v.contains(&ip));
        let b = if known { None } else { self.by_user.get(user).and_then(|f| wait_for(f, 20)) };
        a.max(b)
    }
    pub(super) fn failed(&mut self, ip: IpAddr, user: &str) {
        bump(self.by_ip.entry(ip).or_default(), 5, 30);
        bump(self.by_user.entry(user.to_string()).or_default(), 20, 60);
        // elapsed(), not `Instant::now() - 1 hour`: that subtraction panics on a computer that started less than an hour ago, with this lock held
        let recent = |f: &Fail| f.last.is_some_and(|l| l.elapsed() < Duration::from_secs(3600));
        self.by_ip.retain(|_, f| recent(f));
        self.by_user.retain(|_, f| recent(f));
    }
    /// Start a session, dropping the expired ones first: an abandoned session is otherwise only removed when its own cookie is used again.
    pub(super) fn start(&mut self, sid: String, user: String) {
        self.sessions.retain(|_, s| s.alive());
        self.sessions.insert(sid, Sess::new(user));
    }
    pub(super) fn succeeded(&mut self, ip: IpAddr, user: &str) {
        self.by_ip.remove(&ip);
        self.by_user.remove(user);
        let v = self.known.entry(user.to_string()).or_default();
        if !v.contains(&ip) {
            if v.len() >= 20 {
                v.remove(0);
            }
            v.push(ip);
        }
    }
}
