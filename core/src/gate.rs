//! Owner gate: only the owner controls ANGEL.
//! Day to day the owner just types the PASSWORD to open ANGEL and change settings.
//! The RECOVERY KEY is a second, offline secret needed only to (1) stop or remove ANGEL, so a
//! stolen password alone cannot kill the guard, and (2) set a new password if the owner forgets it.
//! Both are hashed with Argon2id. Wrong tries lock the gate for longer and longer (the counter
//! survives restarts) and raise a red alert. The gate file is signed: replacing the hashes with an
//! attacker's own is caught and locks everything.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Policy {
    /// Wrong tries allowed before the first lock.
    pub free_tries: u32,
    /// First lock length (seconds); doubles each further wrong try.
    pub base_lock: u64,
    pub max_lock: u64,
    /// Control session length (seconds).
    pub token_ttl: u64,
    /// Fixed wait on every try (ms), slows down guessing.
    pub attempt_delay_ms: u64,
    /// Light hashing, ONLY for the automatic tests.
    pub test_fast_hash: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { free_tries: 3, base_lock: 60, max_lock: 3600, token_ttl: 300, attempt_delay_ms: 1500, test_fast_hash: false }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct State {
    pw: String,
    rk: String,
    fails: u32,
    locked_until: u64,
    #[serde(default)]
    mac: String,
}

#[derive(Debug, PartialEq, Clone)]
pub enum AuthResult {
    Ok { token: String, expires_in: u64 },
    /// Wrong password or key. `retry_after` > 0 means the gate is now locked for that long.
    Denied { fails: u32, retry_after: u64 },
    /// Locked: nothing is checked until `retry_after` seconds pass.
    Locked { retry_after: u64 },
}

#[derive(Debug, PartialEq)]
pub enum GateError {
    NotSetUp,
    /// The gate file was changed outside ANGEL.
    Tampered,
    WeakPassword,
    Io(String),
}

pub struct Gate {
    path: PathBuf,
    key: Vec<u8>,
    policy: Policy,
    st: State,
    tokens: Vec<(String, u64)>,
}

fn hasher(fast: bool) -> Argon2<'static> {
    let params = if fast { Params::new(1024, 1, 1, None).unwrap() } else { Params::new(64 * 1024, 3, 1, None).unwrap() };
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash(secret: &str, fast: bool) -> String {
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>()).unwrap();
    hasher(fast).hash_password(secret.as_bytes(), &salt).unwrap().to_string()
}

fn check(secret: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        // verify uses the parameters stored inside the hash
        Ok(h) => Argon2::default().verify_password(secret.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

fn sign(key: &[u8], st: &State) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("key");
    m.update(format!("angel-gate|{}|{}|{}|{}", st.pw, st.rk, st.fails, st.locked_until).as_bytes());
    hex::encode(m.finalize().into_bytes())
}

/// "ab12-..." -> "AB12..." (spaces, dashes and case do not matter when typing the key)
pub fn normalize_key(k: &str) -> String {
    k.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

pub fn new_recovery_key() -> String {
    let hexs = hex::encode_upper(rand::random::<[u8; 20]>());
    hexs.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
}

impl Gate {
    /// First-time setup. Returns the recovery key: shown ONCE, the owner keeps it offline.
    pub fn setup(path: &Path, key: &[u8], password: &str, policy: Policy) -> Result<(Gate, String), GateError> {
        if password.chars().count() < 10 {
            return Err(GateError::WeakPassword);
        }
        let rk = new_recovery_key();
        let mut st = State { pw: hash(password, policy.test_fast_hash), rk: hash(&normalize_key(&rk), policy.test_fast_hash), fails: 0, locked_until: 0, mac: String::new() };
        st.mac = sign(key, &st);
        let g = Gate { path: path.to_path_buf(), key: key.to_vec(), policy, st, tokens: vec![] };
        g.save()?;
        Ok((g, rk))
    }

    pub fn load(path: &Path, key: &[u8], policy: Policy) -> Result<Gate, GateError> {
        let raw = std::fs::read(path).map_err(|_| GateError::NotSetUp)?;
        let st: State = serde_json::from_slice(&raw).map_err(|_| GateError::Tampered)?;
        let want = sign(key, &st);
        if want.len() != st.mac.len() || want.bytes().zip(st.mac.bytes()).fold(0, |a, (x, y)| a | (x ^ y)) != 0 {
            return Err(GateError::Tampered);
        }
        Ok(Gate { path: path.to_path_buf(), key: key.to_vec(), policy, st, tokens: vec![] })
    }

    fn save(&self) -> Result<(), GateError> {
        crate::write_atomic(&self.path, &serde_json::to_vec_pretty(&self.st).unwrap()).map_err(|e| GateError::Io(e.to_string()))
    }

    pub fn attempt_delay(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.policy.attempt_delay_ms)
    }

    /// Issue a control session token and clear the fail counter.
    fn grant(&mut self, now: u64) -> AuthResult {
        self.st.fails = 0;
        self.st.locked_until = 0;
        self.st.mac = sign(&self.key, &self.st);
        let _ = self.save();
        let token = hex::encode(rand::random::<[u8; 32]>());
        self.tokens.retain(|t| t.1 > now);
        self.tokens.push((token.clone(), now + self.policy.token_ttl));
        AuthResult::Ok { token, expires_in: self.policy.token_ttl }
    }

    /// Count a wrong try and lock for longer each time.
    fn deny(&mut self, now: u64) -> AuthResult {
        self.st.fails = self.st.fails.saturating_add(1);
        let mut retry = 0;
        if self.st.fails >= self.policy.free_tries {
            let n = (self.st.fails - self.policy.free_tries).min(20);
            retry = self.policy.base_lock.saturating_mul(1u64 << n).min(self.policy.max_lock);
            self.st.locked_until = now + retry;
        }
        self.st.mac = sign(&self.key, &self.st);
        let _ = self.save();
        AuthResult::Denied { fails: self.st.fails, retry_after: retry }
    }

    /// Everyday login: the PASSWORD alone opens ANGEL and lets the owner change settings.
    /// `now` = unix seconds.
    pub fn try_auth(&mut self, password: &str, now: u64) -> AuthResult {
        if now < self.st.locked_until {
            return AuthResult::Locked { retry_after: self.st.locked_until - now };
        }
        if check(password, &self.st.pw) {
            self.grant(now)
        } else {
            self.deny(now)
        }
    }

    /// Is this the right recovery key? Needed only to stop or remove ANGEL (the caller must already
    /// hold a password session). The key is 160-bit, so it cannot be guessed.
    pub fn verify_key(&self, recovery_key: &str) -> bool {
        check(&normalize_key(recovery_key), &self.st.rk)
    }

    /// Owner forgot the password: the recovery key sets a new one and logs in. Locks on wrong keys.
    pub fn reset_password(&mut self, recovery_key: &str, new_password: &str, now: u64) -> Result<AuthResult, GateError> {
        if now < self.st.locked_until {
            return Ok(AuthResult::Locked { retry_after: self.st.locked_until - now });
        }
        if new_password.chars().count() < 10 {
            return Err(GateError::WeakPassword);
        }
        if !check(&normalize_key(recovery_key), &self.st.rk) {
            return Ok(self.deny(now));
        }
        self.st.pw = hash(new_password, self.policy.test_fast_hash);
        Ok(self.grant(now))
    }

    pub fn token_ok(&mut self, token: &str, now: u64) -> bool {
        self.tokens.retain(|t| t.1 > now);
        !token.is_empty() && self.tokens.iter().any(|t| t.0.len() == token.len() && t.0.bytes().zip(token.bytes()).fold(0, |a, (x, y)| a | (x ^ y)) == 0)
    }

    pub fn logout(&mut self, token: &str) {
        self.tokens.retain(|t| t.0 != token);
    }

    pub fn fails(&self) -> u32 {
        self.st.fails
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &[u8] = b"gate-test-key-gate-test-key-gate";

    fn pol() -> Policy {
        Policy { test_fast_hash: true, attempt_delay_ms: 0, ..Policy::default() }
    }
    fn path(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("angel-test-gate-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.join("auth.json")
    }

    #[test]
    fn weak_password_refused() {
        assert_eq!(Gate::setup(&path("weak"), KEY, "short", pol()).err(), Some(GateError::WeakPassword));
    }

    #[test]
    fn password_alone_unlocks() {
        let p = path("pw");
        let (mut g, rk) = Gate::setup(&p, KEY, "correct horse battery", pol()).unwrap();
        assert!(matches!(g.try_auth("wrong password!!", 100), AuthResult::Denied { .. }));
        match g.try_auth("correct horse battery", 100) {
            AuthResult::Ok { token, .. } => {
                assert!(g.token_ok(&token, 101));
                assert!(!g.token_ok(&token, 100 + 301), "token expires");
                assert!(!g.token_ok("", 101) && !g.token_ok("deadbeef", 101));
            }
            r => panic!("{r:?}"),
        }
        assert_eq!(g.fails(), 0, "success resets the counter");
        // the recovery key is only for stopping/removing ANGEL: the password does NOT verify as the key
        assert!(!g.verify_key("correct horse battery"));
        assert!(g.verify_key(&rk));
        // key typed in lower case with spaces still works
        assert!(g.verify_key(&rk.to_lowercase().replace('-', " ")));
    }

    #[test]
    fn recovery_key_resets_forgotten_password() {
        let p = path("reset");
        let (mut g, rk) = Gate::setup(&p, KEY, "the old password", pol()).unwrap();
        // wrong key does not reset
        assert!(matches!(g.reset_password("WRONG-KEY-0000", "a brand new one", 100), Ok(AuthResult::Denied { .. })));
        // too-short new password refused
        assert_eq!(g.reset_password(&rk, "short", 100).err(), Some(GateError::WeakPassword));
        // right key sets the new password and logs in
        assert!(matches!(g.reset_password(&rk, "a brand new one", 100), Ok(AuthResult::Ok { .. })));
        assert!(matches!(g.try_auth("a brand new one", 101), AuthResult::Ok { .. }));
        assert!(matches!(g.try_auth("the old password", 101), AuthResult::Denied { .. }), "old password no longer works");
    }

    #[test]
    fn lockout_grows_and_survives_restart() {
        let p = path("lock");
        let (mut g, _rk) = Gate::setup(&p, KEY, "correct horse battery", pol()).unwrap();
        assert_eq!(g.try_auth("x", 1000), AuthResult::Denied { fails: 1, retry_after: 0 });
        assert_eq!(g.try_auth("x", 1000), AuthResult::Denied { fails: 2, retry_after: 0 });
        assert_eq!(g.try_auth("x", 1000), AuthResult::Denied { fails: 3, retry_after: 60 });
        // even the right secrets are not checked while locked
        assert_eq!(g.try_auth("correct horse battery", 1030), AuthResult::Locked { retry_after: 30 });
        // restart the engine: the lock is still there
        let mut g2 = Gate::load(&p, KEY, pol()).unwrap();
        assert_eq!(g2.try_auth("correct horse battery", 1030), AuthResult::Locked { retry_after: 30 });
        assert_eq!(g2.try_auth("x", 1061), AuthResult::Denied { fails: 4, retry_after: 120 });
        assert!(matches!(g2.try_auth("correct horse battery", 1061 + 120), AuthResult::Ok { .. }));
    }

    #[test]
    fn lock_is_capped() {
        let p = path("cap");
        let (mut g, _) = Gate::setup(&p, KEY, "correct horse battery", pol()).unwrap();
        let mut now = 0;
        for _ in 0..40 {
            if let AuthResult::Denied { retry_after, .. } = g.try_auth("x", now) {
                assert!(retry_after <= 3600);
                now += retry_after;
            }
        }
    }

    #[test]
    fn swapped_hash_or_reset_counter_is_tamper() {
        let p = path("tamper");
        let (mut g, _) = Gate::setup(&p, KEY, "correct horse battery", pol()).unwrap();
        for _ in 0..3 {
            g.try_auth("x", 10);
        }
        // attacker resets the counter by hand
        let s = std::fs::read_to_string(&p).unwrap();
        let s2 = s.replace("\"fails\": 3", "\"fails\": 0");
        assert_ne!(s, s2);
        std::fs::write(&p, s2).unwrap();
        assert_eq!(Gate::load(&p, KEY, pol()).err(), Some(GateError::Tampered));
        // attacker puts in his own password hash
        let p2 = path("tamper2");
        Gate::setup(&p2, KEY, "correct horse battery", pol()).unwrap();
        let (_, _) = Gate::setup(&path("attacker"), b"attacker-key-attacker-key-attack", "attacker password", pol()).unwrap();
        let theirs = std::fs::read(path("attacker")).unwrap();
        std::fs::write(&p2, theirs).unwrap();
        assert_eq!(Gate::load(&p2, KEY, pol()).err(), Some(GateError::Tampered));
        // missing file = not set up
        assert_eq!(Gate::load(&path("none").with_file_name("x.json"), KEY, pol()).err(), Some(GateError::NotSetUp));
    }
}
