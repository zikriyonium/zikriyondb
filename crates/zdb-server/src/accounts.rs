// SPDX-License-Identifier: BUSL-1.1
//! End-user accounts and sessions, stored in system tables (names starting
//! with `_zk_`) inside the database itself.
//!
//! * `_zk_uids`: hands out user ids
//! * `_zk_users`: email (primary key), user id, password hash
//! * `_zk_sessions`: SHA-256 of each session token, user id, expiry
//!
//! Only admin keys can see these tables through the SQL API.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zdb_engine::{Database, EngineError, Value};

use crate::auth::generate_key;
use crate::rls::PolicySet;

/// Session tokens start with this.
pub const SESSION_PREFIX: &str = "zk_ses_";
/// How long a session lasts.
pub const SESSION_LIFETIME_DAYS: i64 = 30;
/// Longest accepted password, in bytes.
pub const MAX_PASSWORD_BYTES: usize = 200;

/// Table names with this prefix belong to the server.
pub fn is_system_table(name: &str) -> bool {
    name.starts_with("_zk_")
}

/// Everything account-related that the router keeps in memory.
#[derive(Default)]
pub struct Accounts {
    /// Row-level security policies for signed-in users.
    pub policies: PolicySet,
    /// Failed-login tracking.
    pub guard: Mutex<LoginGuard>,
    /// Have the system tables been created?
    pub schema_ready: AtomicBool,
    /// Number of logins so far (triggers occasional cleanup).
    pub logins: AtomicU64,
}

/// Current time in microseconds since 1970 (UTC).
pub fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// A new random session token.
pub fn new_session_token() -> Result<String, String> {
    generate_key("ses")
}

/// Lower-case and trim an email address; `None` if it does not look valid.
pub fn normalize_email(raw: &str) -> Option<String> {
    let e = raw.trim().to_lowercase();
    if e.len() < 3 || e.len() > 254 {
        return None;
    }
    if e.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (local, domain) = e.split_once('@')?;
    if local.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return None;
    }
    Some(e)
}

/// New passwords need at least 8 characters.
pub fn check_password(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < 8 {
        return Err("the password must have at least 8 characters");
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err("the password is too long");
    }
    Ok(())
}

// ---- failed-login tracking ------------------------------------------------------

const MAX_FAILURES: u32 = 8;
const WINDOW: Duration = Duration::from_secs(600);
const MAX_TRACKED: usize = 10_000;

/// Blocks an email address after too many failed logins in a short time.
#[derive(Default)]
pub struct LoginGuard {
    failures: HashMap<String, (u32, Instant)>,
}

impl LoginGuard {
    /// `Err(wait)` while the address is blocked.
    pub fn check(&mut self, key: &str, now: Instant) -> Result<(), Duration> {
        let state = self.failures.get(key).copied();
        match state {
            Some((n, first)) => {
                let age = now.saturating_duration_since(first);
                if age >= WINDOW {
                    self.failures.remove(key);
                    Ok(())
                } else if n >= MAX_FAILURES {
                    Err(WINDOW - age)
                } else {
                    Ok(())
                }
            }
            None => Ok(()),
        }
    }

    /// Record a failed attempt.
    pub fn failure(&mut self, key: &str, now: Instant) {
        if self.failures.len() >= MAX_TRACKED {
            self.failures
                .retain(|_, (_, t)| now.saturating_duration_since(*t) < WINDOW);
            if self.failures.len() >= MAX_TRACKED {
                self.failures.clear();
            }
        }
        let entry = self.failures.entry(key.to_string()).or_insert((0, now));
        if now.saturating_duration_since(entry.1) >= WINDOW {
            *entry = (0, now);
        }
        entry.0 += 1;
    }

    /// A successful login clears the record.
    pub fn success(&mut self, key: &str) {
        self.failures.remove(key);
    }
}

// ---- database access -------------------------------------------------------------------

/// Why creating a user failed.
#[derive(Debug)]
pub enum AccountError {
    /// An account with that email already exists.
    EmailTaken,
    /// A database error.
    Engine(EngineError),
}

impl From<EngineError> for AccountError {
    fn from(e: EngineError) -> Self {
        AccountError::Engine(e)
    }
}

/// Create the system tables if they do not exist yet.
pub fn ensure_schema(db: &mut Database) -> Result<(), EngineError> {
    db.execute(
        "CREATE TABLE IF NOT EXISTS _zk_uids (id INT PRIMARY KEY AUTOINCREMENT)",
        &[],
    )?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS _zk_users (email TEXT PRIMARY KEY, uid INT NOT NULL, \
         pw_hash TEXT NOT NULL, created DATETIME DEFAULT NOW())",
        &[],
    )?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS _zk_sessions (token_hash TEXT PRIMARY KEY, uid INT NOT NULL, \
         email TEXT NOT NULL, expires DATETIME NOT NULL)",
        &[],
    )?;
    Ok(())
}

fn insert_user(db: &mut Database, email: &str, pw_hash: &str) -> Result<i64, EngineError> {
    let uid = db
        .execute("INSERT INTO _zk_uids (id) VALUES (NULL)", &[])?
        .last_insert_id
        .ok_or_else(|| EngineError::Sql("could not allocate a user id".into()))?;
    db.execute(
        "INSERT INTO _zk_users (email, uid, pw_hash) VALUES (?, ?, ?)",
        &[Value::from(email), Value::Int(uid), Value::from(pw_hash)],
    )?;
    Ok(uid)
}

/// Create an account and return its user id.
pub fn create_user(db: &mut Database, email: &str, pw_hash: &str) -> Result<i64, AccountError> {
    let existing = db.execute(
        "SELECT uid FROM _zk_users WHERE email = ?",
        &[Value::from(email)],
    )?;
    if !existing.rows.is_empty() {
        return Err(AccountError::EmailTaken);
    }
    db.begin()?;
    match insert_user(db, email, pw_hash) {
        Ok(uid) => {
            db.commit()?;
            Ok(uid)
        }
        Err(EngineError::DuplicateKey(_)) => {
            db.rollback();
            Err(AccountError::EmailTaken)
        }
        Err(e) => {
            db.rollback();
            Err(AccountError::Engine(e))
        }
    }
}

/// Look an account up by (normalized) email: `(user id, password hash)`.
pub fn find_user(db: &mut Database, email: &str) -> Result<Option<(i64, String)>, EngineError> {
    let r = db.execute(
        "SELECT uid, pw_hash FROM _zk_users WHERE email = ?",
        &[Value::from(email)],
    )?;
    Ok(match r.rows.first().map(Vec::as_slice) {
        Some([Value::Int(uid), Value::Text(hash)]) => Some((*uid, hash.clone())),
        _ => None,
    })
}

/// Who a session belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The user's id.
    pub uid: i64,
    /// The user's email.
    pub email: String,
}

/// Store a new session (only the token's hash is kept).
pub fn create_session(
    db: &mut Database,
    token_hash: &str,
    uid: i64,
    email: &str,
    expires_micros: i64,
) -> Result<(), EngineError> {
    db.execute(
        "INSERT INTO _zk_sessions (token_hash, uid, email, expires) VALUES (?, ?, ?, ?)",
        &[
            Value::from(token_hash),
            Value::Int(uid),
            Value::from(email),
            Value::DateTime(expires_micros),
        ],
    )?;
    Ok(())
}

/// The session for this token hash, if it exists and has not expired.
pub fn lookup_session(
    db: &mut Database,
    token_hash: &str,
    now_micros: i64,
) -> Result<Option<SessionInfo>, EngineError> {
    let r = db.execute(
        "SELECT uid, email, expires FROM _zk_sessions WHERE token_hash = ?",
        &[Value::from(token_hash)],
    )?;
    Ok(match r.rows.first().map(Vec::as_slice) {
        Some([Value::Int(uid), Value::Text(email), Value::DateTime(exp)]) if *exp > now_micros => {
            Some(SessionInfo {
                uid: *uid,
                email: email.clone(),
            })
        }
        _ => None,
    })
}

/// End a session.
pub fn delete_session(db: &mut Database, token_hash: &str) -> Result<(), EngineError> {
    db.execute(
        "DELETE FROM _zk_sessions WHERE token_hash = ?",
        &[Value::from(token_hash)],
    )?;
    Ok(())
}

/// Delete expired sessions; returns how many were removed.
pub fn purge_expired(db: &mut Database, now_micros: i64) -> Result<u64, EngineError> {
    Ok(db
        .execute(
            "DELETE FROM _zk_sessions WHERE expires < ?",
            &[Value::DateTime(now_micros)],
        )?
        .rows_affected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_db() -> (tempfile::TempDir, Database) {
        let d = tempfile::tempdir().unwrap();
        let db = Database::create(d.path().join("a.zdb")).unwrap();
        (d, db)
    }

    #[test]
    fn emails_are_normalized_and_checked() {
        assert_eq!(normalize_email("  Arman@Example.COM "), Some("arman@example.com".into()));
        assert_eq!(normalize_email("a.b+tag@mail.example.co"), Some("a.b+tag@mail.example.co".into()));
        for bad in ["", "a", "@b.co", "a@", "a@b", "a b@c.co", "a@@b.co", "a@b@c.co", "a@.co", "a@b.", "a@b..co"] {
            assert_eq!(normalize_email(bad), None, "{bad:?}");
        }
        assert_eq!(normalize_email(&format!("{}@b.co", "x".repeat(260))), None);
    }

    #[test]
    fn passwords_are_checked() {
        assert!(check_password("12345678").is_ok());
        assert!(check_password("1234567").is_err());
        assert!(check_password(&"x".repeat(MAX_PASSWORD_BYTES + 1)).is_err());
        assert!(check_password("पासवर्ड१२३४").is_ok());
    }

    #[test]
    fn users_and_sessions_roundtrip() {
        let (_d, mut db) = new_db();
        ensure_schema(&mut db).unwrap();
        ensure_schema(&mut db).unwrap(); // idempotent

        assert_eq!(create_user(&mut db, "a@x.co", "hash-a").unwrap(), 1);
        assert_eq!(create_user(&mut db, "b@x.co", "hash-b").unwrap(), 2);
        assert!(matches!(create_user(&mut db, "a@x.co", "other"), Err(AccountError::EmailTaken)));
        assert_eq!(create_user(&mut db, "c@x.co", "hash-c").unwrap(), 3, "a refused signup burns no id");

        assert_eq!(find_user(&mut db, "b@x.co").unwrap(), Some((2, "hash-b".to_string())));
        assert_eq!(find_user(&mut db, "ghost@x.co").unwrap(), None);

        let now = now_micros();
        create_session(&mut db, "tok-live", 1, "a@x.co", now + 1_000_000_000).unwrap();
        create_session(&mut db, "tok-dead", 2, "b@x.co", now - 1).unwrap();
        assert_eq!(
            lookup_session(&mut db, "tok-live", now).unwrap(),
            Some(SessionInfo { uid: 1, email: "a@x.co".into() })
        );
        assert_eq!(lookup_session(&mut db, "tok-dead", now).unwrap(), None, "expired");
        assert_eq!(lookup_session(&mut db, "nope", now).unwrap(), None);
        assert_eq!(lookup_session(&mut db, "tok-live", now + 2_000_000_000).unwrap(), None);

        assert_eq!(purge_expired(&mut db, now).unwrap(), 1);
        assert!(lookup_session(&mut db, "tok-live", now).unwrap().is_some());
        delete_session(&mut db, "tok-live").unwrap();
        assert_eq!(lookup_session(&mut db, "tok-live", now).unwrap(), None);
    }

    #[test]
    fn the_login_guard_blocks_then_forgets() {
        let mut g = LoginGuard::default();
        let t0 = Instant::now();
        for _ in 0..MAX_FAILURES {
            assert!(g.check("a@x.co", t0).is_ok());
            g.failure("a@x.co", t0);
        }
        let wait = g.check("a@x.co", t0).unwrap_err();
        assert!(wait > Duration::from_secs(590) && wait <= WINDOW);
        assert!(g.check("b@x.co", t0).is_ok(), "other addresses are unaffected");
        assert!(g.check("a@x.co", t0 + Duration::from_secs(601)).is_ok(), "the block expires");

        g.failure("c@x.co", t0);
        g.success("c@x.co");
        for _ in 0..MAX_FAILURES - 1 {
            g.failure("c@x.co", t0);
        }
        assert!(g.check("c@x.co", t0).is_ok(), "a success resets the counter");
    }
}