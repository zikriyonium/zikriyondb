// SPDX-License-Identifier: BUSL-1.1
//! End-user accounts and sessions.
//!
//! * `POST /v1/auth/signup`, `POST /v1/auth/login`: need an API key (an
//!   `app` key is enough); they return a session token (`zk_ses_...`)
//! * With a session token: `GET /v1/auth/me`, `POST /v1/auth/logout`, and
//!   `/v1/query`, `/v1/batch`, `/v1/tables` under the row-level security
//!   policies (see [`crate::rls`])

use std::sync::atomic::Ordering;
use std::time::Instant;

use serde_json::{json, Value as Json};
use zdb_engine::Database;
use zdb_sql::Statement;

use super::{engine_error, parse_body, prepare, ApiError, App, Reply, Request};
use crate::accounts::{
    check_password, create_session, create_user, delete_session, ensure_schema, find_user,
    lookup_session, new_session_token, normalize_email, now_micros, purge_expired, AccountError,
    SessionInfo, MAX_PASSWORD_BYTES, SESSION_LIFETIME_DAYS,
};
use crate::auth::hash_key;
use crate::json::{result_to_json, value_to_json};
use crate::password::{burn_time, hash_password, verify_password};
use crate::rls::{rewrite, PolicySet, RlsError};

const SESSION_RATE: u32 = 20;
const SESSION_BURST: u32 = 40;
const MAX_BATCH: usize = 100;

fn internal(e: impl std::fmt::Display) -> ApiError {
    eprintln!("zikriyon: internal error: {e}");
    ApiError::new(500, "internal_error", "internal error")
}

fn credentials(req: &Request, signup: bool) -> Result<(String, String), ApiError> {
    let body = parse_body(req)?;
    let missing = |what: &str| ApiError::new(400, "bad_request", format!("\"{what}\" is required"));
    let email = body
        .get("email")
        .and_then(Json::as_str)
        .ok_or_else(|| missing("email"))?;
    let password = body
        .get("password")
        .and_then(Json::as_str)
        .ok_or_else(|| missing("password"))?;
    let email = normalize_email(email).ok_or_else(|| {
        ApiError::new(400, "invalid_email", "that does not look like an email address")
    })?;
    if signup {
        check_password(password).map_err(|m| ApiError::new(400, "weak_password", m))?;
    } else if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::new(400, "bad_request", "invalid password"));
    }
    Ok((email, password.to_string()))
}

fn session_reply(token: &str, uid: i64, email: &str, expires: i64) -> Reply {
    Reply::json(
        200,
        json!({ "token": token, "user": { "id": uid, "email": email }, "expires": expires }),
    )
}

fn new_expiry() -> i64 {
    now_micros() + SESSION_LIFETIME_DAYS * 86_400 * 1_000_000
}

impl App {
    /// Install the row-level security policies (before the app is shared).
    pub fn set_policies(&mut self, policies: PolicySet) {
        self.accounts.policies = policies;
    }

    fn ensure_accounts(&self, db: &mut Database) -> Result<(), ApiError> {
        if !self.accounts.schema_ready.load(Ordering::SeqCst) {
            ensure_schema(db).map_err(|e| engine_error(&e))?;
            self.accounts.schema_ready.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    pub(super) fn auth_signup(&self, req: &Request) -> Result<Reply, ApiError> {
        let (email, password) = credentials(req, true)?;
        // The slow hash is computed before the database lock is taken.
        let pw_hash = hash_password(&password).map_err(internal)?;
        let token = new_session_token().map_err(internal)?;

        let mut db = self.lock_db();
        self.ensure_accounts(&mut db)?;
        let uid = match create_user(&mut db, &email, &pw_hash) {
            Ok(uid) => uid,
            Err(AccountError::EmailTaken) => {
                return Err(ApiError::new(
                    409,
                    "email_taken",
                    "an account with this email already exists",
                ))
            }
            Err(AccountError::Engine(e)) => return Err(engine_error(&e)),
        };
        let expires = new_expiry();
        create_session(&mut db, &hash_key(&token), uid, &email, expires)
            .map_err(|e| engine_error(&e))?;
        Ok(session_reply(&token, uid, &email, expires))
    }

    pub(super) fn auth_login(&self, req: &Request, now: Instant) -> Result<Reply, ApiError> {
        let (email, password) = credentials(req, false)?;
        let blocked = self
            .accounts
            .guard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(&email, now);
        if let Err(wait) = blocked {
            return Err(ApiError::new(
                429,
                "too_many_attempts",
                format!(
                    "too many failed attempts; try again in about {} minute(s)",
                    wait.as_secs() / 60 + 1
                ),
            ));
        }

        let found = {
            let mut db = self.lock_db();
            self.ensure_accounts(&mut db)?;
            find_user(&mut db, &email).map_err(|e| engine_error(&e))?
        };
        // Verification happens without the database lock.
        let uid = match found {
            Some((uid, hash)) if verify_password(&password, &hash) => Some(uid),
            Some(_) => None,
            None => {
                burn_time(&password);
                None
            }
        };
        let Some(uid) = uid else {
            self.accounts
                .guard
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .failure(&email, now);
            return Err(ApiError::new(401, "invalid_credentials", "wrong email or password"));
        };
        self.accounts
            .guard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .success(&email);

        let token = new_session_token().map_err(internal)?;
        let expires = new_expiry();
        let mut db = self.lock_db();
        create_session(&mut db, &hash_key(&token), uid, &email, expires)
            .map_err(|e| engine_error(&e))?;
        if self.accounts.logins.fetch_add(1, Ordering::Relaxed) % 200 == 199 {
            let _ = purge_expired(&mut db, now_micros());
        }
        Ok(session_reply(&token, uid, &email, expires))
    }

    /// Handle a request that carries a session token.
    pub(super) fn dispatch_session(
        &self,
        token: &str,
        req: &Request,
        now: Instant,
    ) -> Result<Reply, ApiError> {
        let hash = hash_key(token);
        let info = {
            let mut db = self.lock_db();
            self.ensure_accounts(&mut db)?;
            lookup_session(&mut db, &hash, now_micros()).map_err(|e| engine_error(&e))?
        };
        let Some(user) = info else {
            return Err(ApiError::new(
                401,
                "invalid_session",
                "the session has expired or is not valid",
            ));
        };
        let limited = self
            .limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(&format!("#session:{}", user.uid), SESSION_RATE, SESSION_BURST, now);
        if limited.is_err() {
            return Err(ApiError::new(429, "rate_limited", "too many requests"));
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/auth/me") => Ok(Reply::json(
                200,
                json!({ "user": { "id": user.uid, "email": user.email } }),
            )),
            ("POST", "/v1/auth/logout") => {
                let mut db = self.lock_db();
                delete_session(&mut db, &hash).map_err(|e| engine_error(&e))?;
                Ok(Reply::json(200, json!({ "ok": true })))
            }
            ("POST", "/v1/query") => self.session_query(&user, req),
            ("POST", "/v1/batch") => self.session_batch(&user, req),
            ("GET", "/v1/tables") => self.session_tables(),
            ("GET", p) if p.starts_with("/v1/tables/") => {
                self.session_table_schema(&p["/v1/tables/".len()..])
            }
            _ => Err(ApiError::new(404, "not_found", "no such route")),
        }
    }

    fn rewrite_for(&self, db: &Database, stmt: &mut Statement, uid: i64) -> Result<(), ApiError> {
        let columns_of = |t: &str| {
            db.schema(t)
                .ok()
                .map(|s| s.columns.into_iter().map(|c| c.name).collect::<Vec<_>>())
        };
        rewrite(stmt, &self.accounts.policies, &columns_of, uid).map_err(|e| match e {
            RlsError::Forbidden(m) => ApiError::new(403, "forbidden", m),
            RlsError::Invalid(m) => ApiError::new(400, "invalid_request", m),
        })
    }

    fn session_query(&self, user: &SessionInfo, req: &Request) -> Result<Reply, ApiError> {
        let body = parse_body(req)?;
        let prepared = prepare(&body)?;
        let parsed = zdb_sql::parse(&prepared.sql)
            .map_err(|e| ApiError::new(400, "syntax_error", e.to_string()))?;
        let mut db = self.lock_db();
        let mut stmt = parsed.statement;
        self.rewrite_for(&db, &mut stmt, user.uid)?;
        let result = db.execute_parsed(stmt, parsed.param_count, &prepared.params);
        if db.in_transaction() {
            db.rollback();
        }
        match result {
            Ok(r) => Ok(Reply::json(200, result_to_json(&r))),
            Err(e) => Err(engine_error(&e)),
        }
    }

    fn session_batch(&self, user: &SessionInfo, req: &Request) -> Result<Reply, ApiError> {
        let body = parse_body(req)?;
        let list = body
            .get("statements")
            .and_then(Json::as_array)
            .ok_or_else(|| ApiError::new(400, "bad_request", "\"statements\" must be an array"))?;
        if list.is_empty() || list.len() > MAX_BATCH {
            return Err(ApiError::new(
                400,
                "bad_request",
                format!("a batch needs 1 to {MAX_BATCH} statements"),
            ));
        }
        let mut items = Vec::with_capacity(list.len());
        for (i, s) in list.iter().enumerate() {
            let p = prepare(s).map_err(|e| e.at(i))?;
            let parsed = zdb_sql::parse(&p.sql)
                .map_err(|e| ApiError::new(400, "syntax_error", e.to_string()).at(i))?;
            items.push((p.params, parsed));
        }

        let mut db = self.lock_db();
        // Rewrite and check everything first: if any statement is refused,
        // nothing runs.
        let mut ready = Vec::with_capacity(items.len());
        for (i, (params, parsed)) in items.into_iter().enumerate() {
            let mut stmt = parsed.statement;
            self.rewrite_for(&db, &mut stmt, user.uid).map_err(|e| e.at(i))?;
            ready.push((stmt, parsed.param_count, params));
        }

        db.begin().map_err(|e| engine_error(&e))?;
        let mut results = Vec::with_capacity(ready.len());
        for (i, (stmt, param_count, params)) in ready.into_iter().enumerate() {
            match db.execute_parsed(stmt, param_count, &params) {
                Ok(r) => results.push(result_to_json(&r)),
                Err(e) => {
                    db.rollback();
                    return Err(engine_error(&e).at(i));
                }
            }
        }
        if let Err(e) = db.commit() {
            db.rollback();
            return Err(engine_error(&e));
        }
        Ok(Reply::json(200, json!({ "results": results })))
    }

    fn session_tables(&self) -> Result<Reply, ApiError> {
        let db = self.lock_db();
        let names = db.tables().map_err(|e| engine_error(&e))?;
        let visible: Vec<String> = names
            .into_iter()
            .filter(|n| self.accounts.policies.get(n).is_some())
            .collect();
        Ok(Reply::json(200, json!({ "tables": visible })))
    }

    fn session_table_schema(&self, name: &str) -> Result<Reply, ApiError> {
        let not_found =
            || ApiError::new(404, "no_such_table", format!("table '{name}' does not exist"));
        if self.accounts.policies.get(name).is_none() {
            return Err(not_found());
        }
        let db = self.lock_db();
        let schema = db.schema(name).map_err(|_| not_found())?;
        let columns: Vec<Json> = schema
            .columns
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "type": c.data_type.name(),
                    "nullable": c.nullable,
                    "default": c.default.as_ref().map_or(Json::Null, value_to_json),
                })
            })
            .collect();
        Ok(Reply::json(
            200,
            json!({ "name": schema.name, "columns": columns, "primary_key": schema.primary_key }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::generate_key;
    use crate::config::{ApiKey, Config, Op, Permissions, Rule};
    use zdb_engine::Database;

    struct Fx {
        _dir: tempfile::TempDir,
        app: App,
        admin: String,
        appkey: String,
        wide: String,
    }

    fn send(f: &Fx, method: &str, path: &str, token: Option<&str>, body: Json) -> (u16, Json) {
        let mut headers = Vec::new();
        if let Some(t) = token {
            headers.push(("authorization".to_string(), format!("Bearer {t}")));
        }
        let req = Request {
            method: method.into(),
            path: path.into(),
            headers,
            body: if body.is_null() { Vec::new() } else { body.to_string().into_bytes() },
        };
        let reply = f.app.handle(&req, Instant::now());
        (reply.status, serde_json::from_str(&reply.body).unwrap_or(Json::Null))
    }

    fn query(f: &Fx, token: &str, sql: &str, params: Json) -> (u16, Json) {
        send(f, "POST", "/v1/query", Some(token), json!({ "sql": sql, "params": params }))
    }

    fn fixture() -> Fx {
        crate::password::set_iterations(1000);
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("s.zdb")).unwrap();
        let admin = generate_key("sec").unwrap();
        let appkey = generate_key("pub").unwrap();
        let wide = generate_key("pub").unwrap();
        let key = |name: &str, secret: &str, permissions| ApiKey {
            name: name.into(),
            hash: hash_key(secret),
            permissions,
            rate_per_sec: 0,
            burst: 0,
        };
        let cfg = Config::with_keys(vec![
            key("admin", &admin, Permissions::Admin),
            key("web", &appkey, Permissions::Custom(Vec::new())),
            key(
                "wide",
                &wide,
                Permissions::Custom(vec![Rule { table: "*".into(), ops: vec![Op::Select] }]),
            ),
        ]);
        let mut app = App::new(cfg, db);
        app.set_policies(
            PolicySet::from_json(
                r#"{"policies": [
                    {"table": "notes", "owner_column": "user_id"},
                    {"table": "posts", "owner_column": "author_id", "select": "all"}
                ]}"#,
            )
            .unwrap(),
        );
        let f = Fx { _dir: dir, app, admin, appkey, wide };
        for sql in [
            "CREATE TABLE notes (id INT PRIMARY KEY AUTOINCREMENT, user_id INT NOT NULL, body TEXT NOT NULL)",
            "CREATE TABLE posts (id INT PRIMARY KEY AUTOINCREMENT, author_id INT NOT NULL, title TEXT NOT NULL)",
            "CREATE TABLE secrets (id INT PRIMARY KEY, v TEXT)",
        ] {
            let (s, b) = query(&f, &f.admin, sql, json!([]));
            assert_eq!(s, 200, "{b}");
        }
        f
    }

    fn signup(f: &Fx, email: &str) -> (String, i64) {
        let (s, b) = send(
            f,
            "POST",
            "/v1/auth/signup",
            Some(&f.appkey),
            json!({ "email": email, "password": "correct horse battery" }),
        );
        assert_eq!(s, 200, "{b}");
        (b["token"].as_str().unwrap().to_string(), b["user"]["id"].as_i64().unwrap())
    }

    fn login(f: &Fx, email: &str, password: &str) -> (u16, Json) {
        send(f, "POST", "/v1/auth/login", Some(&f.appkey), json!({ "email": email, "password": password }))
    }

    fn code(b: &Json) -> &str {
        b["error"]["code"].as_str().unwrap_or("")
    }

    #[test]
    fn accounts_lifecycle() {
        let f = fixture();
        let (s, b) = send(
            &f,
            "POST",
            "/v1/auth/signup",
            Some(&f.appkey),
            json!({ "email": " Alice@Example.COM ", "password": "correct horse battery" }),
        );
        assert_eq!(s, 200, "{b}");
        let token = b["token"].as_str().unwrap().to_string();
        assert!(token.starts_with("zk_ses_"));
        assert_eq!(b["user"]["email"], "alice@example.com");

        let (s, b) = send(&f, "POST", "/v1/auth/signup", Some(&f.appkey), json!({ "email": "alice@example.com", "password": "another password" }));
        assert_eq!((s, code(&b)), (409, "email_taken"));
        let (s, b) = send(&f, "POST", "/v1/auth/signup", Some(&f.appkey), json!({ "email": "x@example.com", "password": "short" }));
        assert_eq!((s, code(&b)), (400, "weak_password"));
        let (s, b) = send(&f, "POST", "/v1/auth/signup", Some(&f.appkey), json!({ "email": "nope", "password": "long enough pw" }));
        assert_eq!((s, code(&b)), (400, "invalid_email"));
        let (s, _) = send(&f, "POST", "/v1/auth/signup", Some(&f.appkey), json!({ "email": "x@example.com" }));
        assert_eq!(s, 400);
        let (s, _) = send(&f, "POST", "/v1/auth/signup", None, json!({ "email": "x@example.com", "password": "long enough pw" }));
        assert_eq!(s, 401, "signup needs an API key");

        let (s, b) = send(&f, "GET", "/v1/auth/me", Some(&token), Json::Null);
        assert_eq!((s, b["user"]["email"].clone()), (200, json!("alice@example.com")));

        let (s, b) = login(&f, "ALICE@example.com", "correct horse battery");
        assert_eq!(s, 200, "{b}");
        let second = b["token"].as_str().unwrap().to_string();
        assert_ne!(second, token);
        let (s, b) = login(&f, "alice@example.com", "wrong password");
        assert_eq!((s, code(&b)), (401, "invalid_credentials"));
        let (s2, b2) = login(&f, "ghost@example.com", "whatever password");
        assert_eq!((s2, code(&b2)), (401, "invalid_credentials"));
        assert_eq!(b["error"]["message"], b2["error"]["message"], "no hint whether the email exists");

        let (s, _) = send(&f, "POST", "/v1/auth/logout", Some(&token), json!({}));
        assert_eq!(s, 200);
        let (s, b) = send(&f, "GET", "/v1/auth/me", Some(&token), Json::Null);
        assert_eq!((s, code(&b)), (401, "invalid_session"));
        let (s, _) = send(&f, "GET", "/v1/auth/me", Some(&second), Json::Null);
        assert_eq!(s, 200, "other sessions survive a logout");

        let fake = format!("zk_ses_{}", "a".repeat(64));
        let (s, b) = send(&f, "GET", "/v1/auth/me", Some(&fake), Json::Null);
        assert_eq!((s, code(&b)), (401, "invalid_session"));

        // Nothing secret is stored in clear.
        let (_, b) = query(&f, &f.admin, "SELECT pw_hash FROM _zk_users", json!([]));
        let stored = b["rows"][0][0].as_str().unwrap();
        assert!(stored.starts_with("pbkdf2-sha256$") && !stored.contains("correct horse"));
        let (_, b) = query(&f, &f.admin, "SELECT token_hash FROM _zk_sessions", json!([]));
        assert!(!b["rows"].to_string().contains(&second));
    }

    #[test]
    fn repeated_wrong_passwords_are_blocked() {
        let f = fixture();
        signup(&f, "carol@example.com");
        for _ in 0..8 {
            let (s, _) = login(&f, "carol@example.com", "wrong password");
            assert_eq!(s, 401);
        }
        let (s, b) = login(&f, "carol@example.com", "correct horse battery");
        assert_eq!((s, code(&b)), (429, "too_many_attempts"), "even the right password is refused now");
        let (s, _) = login(&f, "dave@example.com", "wrong password");
        assert_eq!(s, 401, "other emails are not affected");
    }

    #[test]
    fn expired_sessions_stop_working() {
        let f = fixture();
        let (token, _) = signup(&f, "erin@example.com");
        let (s, _) = query(&f, &f.admin, "UPDATE _zk_sessions SET expires = 1", json!([]));
        assert_eq!(s, 200);
        let (s, b) = send(&f, "GET", "/v1/auth/me", Some(&token), Json::Null);
        assert_eq!((s, code(&b)), (401, "invalid_session"));
    }

    #[test]
    fn users_only_ever_see_and_change_their_own_rows() {
        let f = fixture();
        let (alice, a_id) = signup(&f, "alice@example.com");
        let (bob, b_id) = signup(&f, "bob@example.com");

        let (s, _) = query(&f, &alice, "INSERT INTO notes (body) VALUES (?)", json!(["a1"]));
        assert_eq!(s, 200);
        query(&f, &alice, "INSERT INTO notes (body) VALUES ('a2')", json!([]));
        // Bob tries to write a note as Alice: the owner is forced to Bob.
        let (s, b) = query(&f, &bob, "INSERT INTO notes (user_id, body) VALUES (?, 'b1')", json!([a_id]));
        assert_eq!(s, 200, "{b}");
        let b1 = b["last_insert_id"].as_i64().unwrap();

        let (_, j) = query(&f, &alice, "SELECT body FROM notes ORDER BY id", json!([]));
        assert_eq!(j["rows"], json!([["a1"], ["a2"]]));
        let (_, j) = query(&f, &bob, "SELECT body FROM notes ORDER BY id", json!([]));
        assert_eq!(j["rows"], json!([["b1"]]));
        let (_, j) = query(&f, &f.admin, "SELECT user_id, body FROM notes ORDER BY id", json!([]));
        assert_eq!(j["rows"], json!([[a_id, "a1"], [a_id, "a2"], [b_id, "b1"]]));

        // Attempts to look at someone else's rows return nothing.
        let (_, j) = query(&f, &alice, "SELECT body FROM notes WHERE 1 = 1 OR user_id = ?", json!([b_id]));
        assert_eq!(j["rows"].as_array().unwrap().len(), 2);
        let (_, j) = query(&f, &alice, "SELECT COUNT(*) FROM notes", json!([]));
        assert_eq!(j["rows"], json!([[2]]));
        let (_, j) = query(&f, &alice, "SELECT body FROM notes WHERE id = ?", json!([b1]));
        assert_eq!(j["rows"], json!([]));

        // Attempts to change them affect nothing.
        let (s, j) = query(&f, &alice, "UPDATE notes SET body = 'hacked' WHERE id = ?", json!([b1]));
        assert_eq!((s, j["rows_affected"].clone()), (200, json!(0)));
        let (_, j) = query(&f, &alice, "DELETE FROM notes WHERE id = ?", json!([b1]));
        assert_eq!(j["rows_affected"], 0);
        let (_, j) = query(&f, &f.admin, "SELECT body FROM notes WHERE id = ?", json!([b1]));
        assert_eq!(j["rows"], json!([["b1"]]));
        let (_, j) = query(&f, &alice, "UPDATE notes SET body = 'edited' WHERE body = 'a1'", json!([]));
        assert_eq!(j["rows_affected"], 1);
        let (s, j) = query(&f, &alice, "UPDATE notes SET user_id = ? WHERE body = 'a2'", json!([b_id]));
        assert_eq!((s, code(&j)), (400, "invalid_request"));

        // Everything that is not an allowed data operation is refused.
        for sql in [
            "SELECT * FROM secrets",
            "SELECT * FROM _zk_users",
            "SELECT token_hash FROM _zk_sessions",
            "CREATE TABLE evil (a INT)",
            "DROP TABLE notes",
            "SELECT * FROM notes n JOIN posts p ON n.id = p.id",
            "BEGIN",
            "DELETE FROM secrets",
        ] {
            let (s, j) = query(&f, &alice, sql, json!([]));
            assert_eq!((s, code(&j)), (403, "forbidden"), "{sql}");
        }

        // A table with select=all: everyone reads, only the author writes.
        let (s, _) = query(&f, &alice, "INSERT INTO posts (title) VALUES ('hello')", json!([]));
        assert_eq!(s, 200);
        let (_, j) = query(&f, &bob, "SELECT title FROM posts", json!([]));
        assert_eq!(j["rows"], json!([["hello"]]));
        let (_, j) = query(&f, &bob, "UPDATE posts SET title = 'mine'", json!([]));
        assert_eq!(j["rows_affected"], 0);
        let (_, j) = query(&f, &alice, "UPDATE posts SET title = 'edited'", json!([]));
        assert_eq!(j["rows_affected"], 1);
    }

    #[test]
    fn session_batches_are_atomic_and_checked_up_front() {
        let f = fixture();
        let (alice, _) = signup(&f, "alice@example.com");
        let batch = |statements: Json| send(&f, "POST", "/v1/batch", Some(&alice), json!({ "statements": statements }));
        let count = || {
            let (_, j) = query(&f, &f.admin, "SELECT COUNT(*) FROM notes", json!([]));
            j["rows"][0][0].as_i64().unwrap()
        };

        let (s, j) = batch(json!([
            { "sql": "INSERT INTO notes (body) VALUES (?)", "params": ["one"] },
            { "sql": "INSERT INTO notes (body) VALUES (?)", "params": ["two"] },
            { "sql": "SELECT COUNT(*) FROM notes" },
        ]));
        assert_eq!(s, 200, "{j}");
        assert_eq!(j["results"][2]["rows"], json!([[2]]));

        // A refused statement stops everything before anything runs.
        let (s, j) = batch(json!([
            { "sql": "INSERT INTO notes (body) VALUES ('three')" },
            { "sql": "INSERT INTO secrets VALUES (1, 'x')" },
        ]));
        assert_eq!((s, code(&j), j["error"]["statement_index"].clone()), (403, "forbidden", json!(1)));
        assert_eq!(count(), 2);

        // A statement that fails while running rolls the earlier ones back.
        let (s, j) = batch(json!([
            { "sql": "INSERT INTO notes (body) VALUES ('four')" },
            { "sql": "INSERT INTO notes (body) VALUES (NULL)" },
        ]));
        assert_eq!((s, code(&j)), (409, "constraint_violation"));
        assert_eq!(count(), 2);
    }

    #[test]
    fn api_keys_keep_their_own_rules_and_system_tables_stay_hidden() {
        let f = fixture();
        let (alice, _) = signup(&f, "alice@example.com");
        query(&f, &alice, "INSERT INTO notes (body) VALUES ('private')", json!([]));

        // The app key can only sign users up and in.
        let (s, b) = query(&f, &f.appkey, "SELECT * FROM notes", json!([]));
        assert_eq!((s, code(&b)), (403, "forbidden"));
        // A broad read-only key sees all tables, but never the system tables.
        let (s, _) = query(&f, &f.wide, "SELECT * FROM notes", json!([]));
        assert_eq!(s, 200);
        let (s, b) = query(&f, &f.wide, "SELECT * FROM _zk_users", json!([]));
        assert_eq!((s, code(&b)), (403, "forbidden"));
        let (_, b) = send(&f, "GET", "/v1/tables", Some(&f.wide), Json::Null);
        assert_eq!(b["tables"], json!(["notes", "posts", "secrets"]));
        let (s, _) = send(&f, "GET", "/v1/tables/_zk_users", Some(&f.wide), Json::Null);
        assert_eq!(s, 404);
        let (_, b) = send(&f, "GET", "/v1/tables", Some(&f.appkey), Json::Null);
        assert_eq!(b["tables"], json!([]));
        // The admin can inspect them.
        let (_, b) = send(&f, "GET", "/v1/tables", Some(&f.admin), Json::Null);
        assert!(b["tables"].to_string().contains("_zk_users"));
        // Admin-only endpoints do not accept sessions.
        let (s, _) = send(&f, "POST", "/v1/admin/backup", Some(&alice), json!({}));
        assert_eq!(s, 404);
    }

    #[test]
    fn signed_in_users_see_only_policy_tables() {
        let f = fixture();
        let (alice, _) = signup(&f, "alice@example.com");
        let (s, b) = send(&f, "GET", "/v1/tables", Some(&alice), Json::Null);
        assert_eq!((s, b["tables"].clone()), (200, json!(["notes", "posts"])));
        let (s, b) = send(&f, "GET", "/v1/tables/notes", Some(&alice), Json::Null);
        assert_eq!(s, 200);
        assert_eq!(b["primary_key"], json!(["id"]));
        for hidden in ["secrets", "_zk_users", "nope"] {
            let (s, _) = send(&f, "GET", &format!("/v1/tables/{hidden}"), Some(&alice), Json::Null);
            assert_eq!(s, 404, "{hidden}");
        }
    }
}