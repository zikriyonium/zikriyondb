// SPDX-License-Identifier: BUSL-1.1
//! The request router. It works on plain structs (no sockets), so the whole
//! API can be tested in memory.
//!
//! | Route | Needs | Purpose |
//! |---|---|---|
//! | `GET /v1/health` | nothing | liveness check |
//! | `POST /v1/query` | key | one SQL statement + `params` |
//! | `POST /v1/batch` | key | several statements in one atomic transaction |
//! | `GET /v1/tables` | key | table names the key can see |
//! | `GET /v1/tables/{name}` | key | a table's schema |

use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use serde_json::{json, Value as Json};
use zdb_engine::{Database, EngineError, Value};
use zdb_sql::Statement;

use crate::accounts::Accounts;
use crate::auth::{bearer_token, Authenticator};
use crate::authz::{allowed, can_see, denied_message, required_access};
use crate::config::{ApiKey, Config};
use crate::json::{json_to_value, result_to_json, value_to_json};
use crate::ratelimit::RateLimiter;
mod admin;
mod admin_alter;

/// What this server can do (reported by `GET /v1/health`).
const FEATURES: [&str; 6] = ["sql", "batch", "indexes", "unique_column", "alter_table", "admin_indexes"];
mod session;

const MAX_SQL_BYTES: usize = 64 * 1024;
const MAX_PARAMS: usize = 1000;
const MAX_BATCH: usize = 100;

/// An HTTP request, reduced to what the router needs.
#[derive(Debug, Clone)]
pub struct Request {
    /// `GET`, `POST`, ...
    pub method: String,
    /// The path without the query string.
    pub path: String,
    /// Header names are lower-cased.
    pub headers: Vec<(String, String)>,
    /// The raw body.
    pub body: Vec<u8>,
}

impl Request {
    /// First header with this (lower-case) name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// An HTTP response.
#[derive(Debug, Clone)]
pub struct Reply {
    /// Status code.
    pub status: u16,
    /// Body text (JSON, or empty).
    pub body: String,
    /// Response headers.
    pub headers: Vec<(String, String)>,
}

impl Reply {
    /// A JSON response.
    pub fn json(status: u16, body: Json) -> Reply {
        Reply {
            status,
            body: body.to_string(),
            headers: vec![(
                "Content-Type".to_string(),
                "application/json; charset=utf-8".to_string(),
            )],
        }
    }

    /// A JSON error response: `{"error": {"code": ..., "message": ...}}`.
    pub fn error(status: u16, code: &'static str, message: impl Into<String>) -> Reply {
        ApiError::new(status, code, message).reply()
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Reply {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

struct ApiError {
    status: u16,
    code: &'static str,
    message: String,
    index: Option<usize>,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError {
            status,
            code,
            message: message.into(),
            index: None,
        }
    }

    fn at(mut self, index: usize) -> ApiError {
        self.index = Some(index);
        self
    }

    fn reply(self) -> Reply {
        let mut err = json!({ "code": self.code, "message": self.message });
        if let Some(i) = self.index {
            err["statement_index"] = json!(i);
        }
        Reply::json(self.status, json!({ "error": err }))
    }
}

fn engine_error(e: &EngineError) -> ApiError {
    match e {
        EngineError::Parse(p) => ApiError::new(400, "syntax_error", p.to_string()),
        EngineError::Sql(m) => ApiError::new(400, "sql_error", m.clone()),
        EngineError::TableExists(_) => ApiError::new(409, "table_exists", e.to_string()),
        EngineError::NoSuchTable(_) => ApiError::new(404, "no_such_table", e.to_string()),
        EngineError::DuplicateKey(_) => ApiError::new(409, "duplicate_key", e.to_string()),
        EngineError::InvalidSchema(_) => ApiError::new(400, "invalid_schema", e.to_string()),
        EngineError::TypeMismatch(_) => ApiError::new(400, "type_error", e.to_string()),
        EngineError::Constraint(_) => ApiError::new(409, "constraint_violation", e.to_string()),
        EngineError::InvalidArgument(_) => ApiError::new(400, "invalid_argument", e.to_string()),
        EngineError::Corrupt(_) | EngineError::Storage(_) => {
            // Internal details (paths, page numbers) stay in the server log.
            eprintln!("zikriyon: internal error: {e}");
            ApiError::new(500, "internal_error", "internal storage error")
        }
    }
}

struct Prepared {
    sql: String,
    params: Vec<Value>,
    stmt: Statement,
}

fn prepare(j: &Json) -> Result<Prepared, ApiError> {
    let bad = |m: String| ApiError::new(400, "bad_request", m);
    let Some(o) = j.as_object() else {
        return Err(bad("each statement must be a JSON object".into()));
    };
    let sql = match o.get("sql") {
        Some(Json::String(s)) => s.clone(),
        _ => return Err(bad("\"sql\" must be a string".into())),
    };
    if sql.len() > MAX_SQL_BYTES {
        return Err(bad(format!("\"sql\" is longer than {MAX_SQL_BYTES} bytes")));
    }
    let params = match o.get("params") {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(a)) => {
            if a.len() > MAX_PARAMS {
                return Err(bad(format!("at most {MAX_PARAMS} parameters are allowed")));
            }
            let mut v = Vec::with_capacity(a.len());
            for (i, p) in a.iter().enumerate() {
                v.push(json_to_value(p).map_err(|e| bad(format!("params[{i}]: {e}")))?);
            }
            v
        }
        Some(_) => return Err(bad("\"params\" must be an array".into())),
    };
    let parsed = zdb_sql::parse(&sql)
        .map_err(|e| ApiError::new(400, "syntax_error", e.to_string()))?;
    Ok(Prepared {
        sql,
        params,
        stmt: parsed.statement,
    })
}

fn authorize(key: &ApiKey, stmt: &Statement) -> Result<(), ApiError> {
    let needs = required_access(stmt).map_err(|m| ApiError::new(400, "not_allowed", m))?;
    for (table, access) in needs {
        if !allowed(&key.permissions, &table, access) {
            return Err(ApiError::new(
                403,
                "forbidden",
                denied_message(&table, access),
            ));
        }
    }
    Ok(())
}

fn parse_body(req: &Request) -> Result<Json, ApiError> {
    if req.body.is_empty() {
        return Err(ApiError::new(400, "empty_body", "a JSON body is required"));
    }
    serde_json::from_slice(&req.body)
        .map_err(|e| ApiError::new(400, "invalid_json", format!("invalid JSON: {e}")))
}

fn valid_table_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The application: configuration, database and per-key state.
pub struct App {
    cfg: Config,
    db: Mutex<Database>,
    auth: Authenticator,
    limiter: Mutex<RateLimiter>,
        pub(crate) site: std::sync::OnceLock<crate::site::Site>,
accounts: Accounts,
}

impl App {
    /// Build the app around an open database.
    pub fn new(cfg: Config, db: Database) -> App {
        App {
            auth: Authenticator::new(cfg.keys.clone()),
            limiter: Mutex::new(RateLimiter::new()),
                        site: std::sync::OnceLock::new(),
db: Mutex::new(db),
            accounts: Accounts::default(),
            cfg,
        }
    }

    /// The request body size limit.
    pub fn max_body_bytes(&self) -> usize {
        self.cfg.max_body_bytes
    }

    /// Whether to log one line per request.
    pub fn access_log(&self) -> bool {
        self.cfg.access_log
    }

    fn lock_db(&self) -> MutexGuard<'_, Database> {
        let mut db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        // A request never leaves a transaction open for the next one.
        if db.in_transaction() {
            db.rollback();
        }
        db
    }

    /// Handle one request.
    pub fn handle(&self, req: &Request, now: Instant) -> Reply {
        if let Some(reply) = crate::studio::serve(req) {
            return reply;
        }
        if let Some(reply) = self.site.get().and_then(|site| site.serve(req)) {
            return reply;
        }
        let mut reply = self.dispatch(req, now);
        self.add_common_headers(req, &mut reply);
        reply
    }

    fn add_common_headers(&self, req: &Request, reply: &mut Reply) {
        let h = &mut reply.headers;
        h.push(("Cache-Control".into(), "no-store".into()));
        h.push(("X-Content-Type-Options".into(), "nosniff".into()));

        if let Some(origin) = req.header("origin") {
            let wildcard = self.cfg.cors_origins.iter().any(|o| o == "*");
            if wildcard {
                h.push(("Access-Control-Allow-Origin".into(), "*".into()));
            } else if self.cfg.cors_origins.iter().any(|o| o == origin) {
                h.push(("Access-Control-Allow-Origin".into(), origin.to_string()));
                h.push(("Vary".into(), "Origin".into()));
            }
        }
        if req.method == "OPTIONS" {
            h.push((
                "Access-Control-Allow-Methods".into(),
                "GET, POST, OPTIONS".into(),
            ));
            h.push((
                "Access-Control-Allow-Headers".into(),
                "authorization, content-type, x-zikriyon-key".into(),
            ));
            h.push(("Access-Control-Max-Age".into(), "600".into()));
            if req.header("access-control-request-private-network") == Some("true") {
                h.push((
                    "Access-Control-Allow-Private-Network".into(),
                    "true".into(),
                ));
            }
        }
    }

    fn dispatch(&self, req: &Request, now: Instant) -> Reply {
        if req.method == "OPTIONS" {
            return Reply {
                status: 204,
                body: String::new(),
                headers: Vec::new(),
            };
        }
        if req.method == "GET" && req.path == "/v1/health" {
            return Reply::json(
                200,
                json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION"), "features": FEATURES }),
            );
        }
        if req.body.len() > self.cfg.max_body_bytes {
            return Reply::error(413, "body_too_large", "the request body is too large");
        }

        // Everything below needs a valid key.
        let unauthorized = |msg: &str| {
            Reply::error(401, "unauthorized", msg).with_header("WWW-Authenticate", "Bearer")
        };
        let Some(token) = bearer_token(&req.headers) else {
            return unauthorized("an API key is required (Authorization: Bearer <key>)");
        };
        if token.starts_with(crate::accounts::SESSION_PREFIX) {
            return match self.dispatch_session(&token, req, now) {
                Ok(reply) => reply,
                Err(e) => e.reply(),
            };
        }
        let Some(key) = self.auth.authenticate(&token) else {
            return unauthorized("the API key is not valid");
        };

        let limited = self
            .limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(&key.name, key.rate_per_sec, key.burst, now);
        if let Err(wait) = limited {
            let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
            return Reply::error(429, "rate_limited", "too many requests")
                .with_header("Retry-After", secs.to_string());
        }

        let result = match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/v1/query") => self.query(key, req),
            ("POST", "/v1/batch") => self.batch(key, req),
            ("GET", "/v1/tables") => self.tables(key),
            ("POST", "/v1/auth/signup") => self.auth_signup(req),
            ("POST", "/v1/auth/login") => self.auth_login(req, now),
            ("POST", "/v1/admin/backup") => self.admin_backup(key),
            ("GET", "/v1/admin/backups") => self.admin_list_backups(key),
            ("GET", "/v1/admin/check") => self.admin_check(key),
            ("POST", "/v1/admin/alter") => self.admin_alter(key, req),
            ("GET", "/v1/admin/indexes") => self.admin_indexes(key),
            ("GET", p) if p.starts_with("/v1/tables/") => {
                self.table_schema(key, &p["/v1/tables/".len()..])
            }
            (_, "/v1/query" | "/v1/batch") => {
                return Reply::error(405, "method_not_allowed", "use POST")
                    .with_header("Allow", "POST")
            }
            (_, "/v1/tables") => {
                return Reply::error(405, "method_not_allowed", "use GET")
                    .with_header("Allow", "GET")
            }
            _ => Err(ApiError::new(404, "not_found", "no such route")),
        };
        match result {
            Ok(reply) => reply,
            Err(e) => e.reply(),
        }
    }

    fn query(&self, key: &ApiKey, req: &Request) -> Result<Reply, ApiError> {
        let body = parse_body(req)?;
        let p = prepare(&body)?;
        authorize(key, &p.stmt)?;
        let mut db = self.lock_db();
        let result = db.execute(&p.sql, &p.params);
        if db.in_transaction() {
            db.rollback();
        }
        match result {
            Ok(r) => Ok(Reply::json(200, result_to_json(&r))),
            Err(e) => Err(engine_error(&e)),
        }
    }

    fn batch(&self, key: &ApiKey, req: &Request) -> Result<Reply, ApiError> {
        let body = parse_body(req)?;
        let list = body
            .get("statements")
            .and_then(Json::as_array)
            .ok_or_else(|| {
                ApiError::new(400, "bad_request", "\"statements\" must be an array")
            })?;
        if list.is_empty() || list.len() > MAX_BATCH {
            return Err(ApiError::new(
                400,
                "bad_request",
                format!("a batch needs 1 to {MAX_BATCH} statements"),
            ));
        }
        let mut prepared = Vec::with_capacity(list.len());
        for (i, s) in list.iter().enumerate() {
            let p = prepare(s).map_err(|e| e.at(i))?;
            authorize(key, &p.stmt).map_err(|e| e.at(i))?;
            prepared.push(p);
        }

        let mut db = self.lock_db();
        if let Err(e) = db.begin() {
            return Err(engine_error(&e));
        }
        let mut results = Vec::with_capacity(prepared.len());
        for (i, p) in prepared.iter().enumerate() {
            match db.execute(&p.sql, &p.params) {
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

    fn tables(&self, key: &ApiKey) -> Result<Reply, ApiError> {
        let db = self.lock_db();
        let names = db.tables().map_err(|e| engine_error(&e))?;
        let visible: Vec<String> = names
            .into_iter()
            .filter(|n| can_see(&key.permissions, n))
            .collect();
        Ok(Reply::json(200, json!({ "tables": visible })))
    }

    fn table_schema(&self, key: &ApiKey, name: &str) -> Result<Reply, ApiError> {
        let not_found = || ApiError::new(404, "no_such_table", format!("table '{name}' does not exist"));
        if !valid_table_name(name) || !can_see(&key.permissions, name) {
            return Err(not_found());
        }
        let db = self.lock_db();
        let schema = match db.schema(name) {
            Ok(s) => s,
            Err(EngineError::NoSuchTable(_)) => return Err(not_found()),
            Err(e) => return Err(engine_error(&e)),
        };
        let columns: Vec<Json> = schema
            .columns
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "type": c.data_type.name(),
                    "nullable": c.nullable,
                    "default": c.default.as_ref().map_or(Json::Null, value_to_json),
                    "auto_increment": c.auto_increment,
                    "default_now": c.default_now,
                })
            })
            .collect();
        Ok(Reply::json(
            200,
            json!({
                "name": schema.name,
                "columns": columns,
                "primary_key": schema.primary_key,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use crate::auth::{generate_key, hash_key};
    use crate::config::{Op, Permissions, Rule};

    struct Fixture {
        _dir: tempfile::TempDir,
        app: App,
        admin: String,
        readonly: String,
        web: String,
        limited: String,
    }

    fn api_key(name: &str, secret: &str, permissions: Permissions, rate: u32) -> ApiKey {
        ApiKey {
            name: name.to_string(),
            hash: hash_key(secret),
            permissions,
            rate_per_sec: rate,
            burst: rate,
        }
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("t.zdb")).unwrap();
        let admin = generate_key("sec").unwrap();
        let readonly = generate_key("pub").unwrap();
        let web = generate_key("pub").unwrap();
        let limited = generate_key("pub").unwrap();
        let mut cfg = Config::with_keys(vec![
            api_key("admin", &admin, Permissions::Admin, 0),
            api_key("readonly", &readonly, Permissions::ReadOnly, 0),
            api_key(
                "web",
                &web,
                Permissions::Custom(vec![Rule {
                    table: "posts".into(),
                    ops: vec![Op::Select, Op::Insert],
                }]),
                0,
            ),
            api_key("limited", &limited, Permissions::ReadOnly, 1),
        ]);
        cfg.max_body_bytes = 4096;
        Fixture {
            _dir: dir,
            app: App::new(cfg, db),
            admin,
            readonly,
            web,
            limited,
        }
    }

    fn req(method: &str, path: &str, key: Option<&str>, body: &str) -> Request {
        let mut headers = Vec::new();
        if let Some(k) = key {
            headers.push(("authorization".to_string(), format!("Bearer {k}")));
        }
        Request {
            method: method.to_string(),
            path: path.to_string(),
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    fn call(f: &Fixture, r: &Request) -> (u16, Json) {
        let reply = f.app.handle(r, Instant::now());
        let body = if reply.body.is_empty() {
            Json::Null
        } else {
            serde_json::from_str(&reply.body).unwrap()
        };
        (reply.status, body)
    }

    fn sql(f: &Fixture, key: &str, sql: &str, params: Json) -> (u16, Json) {
        let body = json!({ "sql": sql, "params": params }).to_string();
        call(f, &req("POST", "/v1/query", Some(key), &body))
    }

    fn setup_posts(f: &Fixture) {
        let (s, _) = sql(
            f,
            &f.admin,
            "CREATE TABLE posts (id INT PRIMARY KEY, title TEXT NOT NULL, meta JSON, pic BLOB)",
            json!([]),
        );
        assert_eq!(s, 200);
        let (s, _) = sql(f, &f.admin, "CREATE TABLE secrets (id INT PRIMARY KEY, v TEXT)", json!([]));
        assert_eq!(s, 200);
    }

    fn code(body: &Json) -> &str {
        body["error"]["code"].as_str().unwrap_or("")
    }

    #[test]
    fn health_needs_no_key() {
        let f = fixture();
        let (s, b) = call(&f, &req("GET", "/v1/health", None, ""));
        assert_eq!(s, 200);
        assert_eq!(b["status"], "ok");
    }

    #[test]
    fn missing_or_wrong_keys_are_unauthorized() {
        let f = fixture();
        let r = f.app.handle(&req("POST", "/v1/query", None, "{}"), Instant::now());
        assert_eq!(r.status, 401);
        assert!(r.headers.iter().any(|(k, v)| k == "WWW-Authenticate" && v == "Bearer"));
        let (s, b) = call(&f, &req("POST", "/v1/query", Some("zk_pub_nope"), "{}"));
        assert_eq!((s, code(&b)), (401, "unauthorized"));
        // Unknown paths do not reveal themselves to strangers.
        let (s, _) = call(&f, &req("GET", "/v1/whatever", None, ""));
        assert_eq!(s, 401);
    }

    #[test]
    fn crud_roundtrip_with_every_parameter_type() {
        let f = fixture();
        setup_posts(&f);
        let (s, b) = sql(
            &f,
            &f.admin,
            "INSERT INTO posts VALUES (?, ?, ?, ?)",
            json!([1, "Hello ✓", {"tags": ["a", "b"]}, {"$blob": "AQID"}]),
        );
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["rows_affected"], 1);
        assert_eq!(b["last_insert_id"], 1);

        let (s, b) = sql(&f, &f.admin, "SELECT id, title, meta, pic FROM posts WHERE id = ?", json!([1]));
        assert_eq!(s, 200);
        assert_eq!(b["columns"], json!(["id", "title", "meta", "pic"]));
        assert_eq!(
            b["rows"],
            json!([[1, "Hello ✓", {"tags": ["a", "b"]}, {"$blob": "AQID"}]])
        );

        let (s, b) = sql(&f, &f.admin, "UPDATE posts SET title = ? WHERE id = ?", json!(["New", 1]));
        assert_eq!((s, b["rows_affected"].clone()), (200, json!(1)));
        let (_, b) = sql(&f, &f.admin, "SELECT title FROM posts", json!([]));
        assert_eq!(b["rows"], json!([["New"]]));
        let (_, b) = sql(&f, &f.admin, "DELETE FROM posts WHERE id = 1", json!([]));
        assert_eq!(b["rows_affected"], 1);
    }

    #[test]
    fn engine_errors_map_to_status_codes() {
        let f = fixture();
        setup_posts(&f);
        sql(&f, &f.admin, "INSERT INTO posts (id, title) VALUES (1, 'a')", json!([]));

        let (s, b) = sql(&f, &f.admin, "INSERT INTO posts (id, title) VALUES (1, 'b')", json!([]));
        assert_eq!((s, code(&b)), (409, "duplicate_key"));
        let (s, b) = sql(&f, &f.admin, "SELECT * FROM nope", json!([]));
        assert_eq!((s, code(&b)), (404, "no_such_table"));
        let (s, b) = sql(&f, &f.admin, "SELEC 1", json!([]));
        assert_eq!((s, code(&b)), (400, "syntax_error"));
        assert!(b["error"]["message"].as_str().unwrap().contains("line 1"));
        let (s, b) = sql(&f, &f.admin, "SELECT ?", json!([]));
        assert_eq!((s, code(&b)), (400, "sql_error"));
        let (s, b) = sql(&f, &f.admin, "INSERT INTO posts (id, title) VALUES (2, NULL)", json!([]));
        assert_eq!((s, code(&b)), (409, "constraint_violation"));
        let (s, b) = sql(&f, &f.admin, "CREATE TABLE posts (a INT)", json!([]));
        assert_eq!((s, code(&b)), (409, "table_exists"));
        // Text vs INT: our engine now returns "unknown" (like standard SQL),
        // so this is a valid query that matches no rows, not an error.
        let (s, b) = sql(&f, &f.admin, "SELECT id FROM posts WHERE id = 'abc'", json!([]));
        assert_eq!(s, 200);
        assert_eq!(b["rows"], json!([]));
    }

    #[test]
    fn bad_requests() {
        let f = fixture();
        let k = Some(f.admin.as_str());
        let (s, b) = call(&f, &req("POST", "/v1/query", k, ""));
        assert_eq!((s, code(&b)), (400, "empty_body"));
        let (s, b) = call(&f, &req("POST", "/v1/query", k, "{nope"));
        assert_eq!((s, code(&b)), (400, "invalid_json"));
        let (s, b) = call(&f, &req("POST", "/v1/query", k, "[]"));
        assert_eq!((s, code(&b)), (400, "bad_request"));
        let (s, b) = call(&f, &req("POST", "/v1/query", k, r#"{"params": []}"#));
        assert_eq!((s, code(&b)), (400, "bad_request"));
        let (s, b) = call(&f, &req("POST", "/v1/query", k, r#"{"sql": "SELECT 1", "params": 5}"#));
        assert_eq!((s, code(&b)), (400, "bad_request"));
        let (s, b) = call(
            &f,
            &req("POST", "/v1/query", k, r#"{"sql": "SELECT ?", "params": [18446744073709551615]}"#),
        );
        assert_eq!((s, code(&b)), (400, "bad_request"));

        let big = format!(r#"{{"sql": "SELECT '{}'"}}"#, "x".repeat(5000));
        let (s, b) = call(&f, &req("POST", "/v1/query", k, &big));
        assert_eq!((s, code(&b)), (413, "body_too_large"));

        let (s, _) = call(&f, &req("GET", "/v1/query", k, ""));
        assert_eq!(s, 405);
        let (s, _) = call(&f, &req("POST", "/v1/tables", k, "{}"));
        assert_eq!(s, 405);
        let (s, b) = call(&f, &req("GET", "/v1/nothing", k, ""));
        assert_eq!((s, code(&b)), (404, "not_found"));
    }

    #[test]
    fn transaction_statements_are_refused_on_query() {
        let f = fixture();
        for stmt in ["BEGIN", "COMMIT", "ROLLBACK"] {
            let (s, b) = sql(&f, &f.admin, stmt, json!([]));
            assert_eq!((s, code(&b)), (400, "not_allowed"), "{stmt}");
        }
    }

    #[test]
    fn readonly_keys_can_only_read() {
        let f = fixture();
        setup_posts(&f);
        let (s, _) = sql(&f, &f.readonly, "SELECT * FROM posts", json!([]));
        assert_eq!(s, 200);
        let (s, b) = sql(&f, &f.readonly, "INSERT INTO posts (id, title) VALUES (1, 'x')", json!([]));
        assert_eq!((s, code(&b)), (403, "forbidden"));
        let (s, _) = sql(&f, &f.readonly, "DROP TABLE posts", json!([]));
        assert_eq!(s, 403);
        let (s, _) = sql(&f, &f.readonly, "DELETE FROM posts", json!([]));
        assert_eq!(s, 403);
    }

    #[test]
    fn custom_keys_follow_their_rules() {
        let f = fixture();
        setup_posts(&f);
        let (s, _) = sql(&f, &f.web, "INSERT INTO posts (id, title) VALUES (1, 'hi')", json!([]));
        assert_eq!(s, 200);
        let (s, _) = sql(&f, &f.web, "SELECT * FROM posts", json!([]));
        assert_eq!(s, 200);

        let (s, b) = sql(&f, &f.web, "UPDATE posts SET title = 'x' WHERE id = 1", json!([]));
        assert_eq!((s, code(&b)), (403, "forbidden"));
        let (s, _) = sql(&f, &f.web, "DELETE FROM posts WHERE id = 1", json!([]));
        assert_eq!(s, 403);
        let (s, b) = sql(&f, &f.web, "SELECT * FROM secrets", json!([]));
        assert_eq!(s, 403);
        assert!(b["error"]["message"].as_str().unwrap().contains("secrets"));
        let (s, _) = sql(
            &f,
            &f.web,
            "SELECT * FROM posts p JOIN secrets s ON p.id = s.id",
            json!([]),
        );
        assert_eq!(s, 403, "joining a forbidden table must be refused");
        let (s, _) = sql(&f, &f.web, "CREATE TABLE evil (a INT)", json!([]));
        assert_eq!(s, 403);
        let (s, _) = sql(&f, &f.web, "SELECT NOW()", json!([]));
        assert_eq!(s, 200);
    }

    #[test]
    fn batches_are_atomic() {
        let f = fixture();
        setup_posts(&f);
        let body = json!({ "statements": [
            { "sql": "INSERT INTO posts (id, title) VALUES (?, ?)", "params": [1, "a"] },
            { "sql": "INSERT INTO posts (id, title) VALUES (?, ?)", "params": [2, "b"] },
            { "sql": "SELECT COUNT(*) FROM posts" },
        ]})
        .to_string();
        let (s, b) = call(&f, &req("POST", "/v1/batch", Some(&f.admin), &body));
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["results"].as_array().unwrap().len(), 3);
        assert_eq!(b["results"][2]["rows"], json!([[2]]));

        // The second statement fails: the first must not survive.
        let body = json!({ "statements": [
            { "sql": "INSERT INTO posts (id, title) VALUES (3, 'c')" },
            { "sql": "INSERT INTO posts (id, title) VALUES (1, 'dup')" },
        ]})
        .to_string();
        let (s, b) = call(&f, &req("POST", "/v1/batch", Some(&f.admin), &body));
        assert_eq!((s, code(&b)), (409, "duplicate_key"));
        assert_eq!(b["error"]["statement_index"], 1);
        let (_, b) = sql(&f, &f.admin, "SELECT COUNT(*) FROM posts", json!([]));
        assert_eq!(b["rows"], json!([[2]]));
    }

    #[test]
    fn batch_validation_and_authorization_happen_before_anything_runs() {
        let f = fixture();
        setup_posts(&f);
        let body = json!({ "statements": [
            { "sql": "INSERT INTO posts (id, title) VALUES (1, 'a')" },
            { "sql": "DELETE FROM posts" },
        ]})
        .to_string();
        let (s, b) = call(&f, &req("POST", "/v1/batch", Some(&f.web), &body));
        assert_eq!((s, code(&b)), (403, "forbidden"));
        assert_eq!(b["error"]["statement_index"], 1);
        let (_, b) = sql(&f, &f.admin, "SELECT COUNT(*) FROM posts", json!([]));
        assert_eq!(b["rows"], json!([[0]]), "nothing may have run");

        let bad = json!({ "statements": [ { "sql": "SELEC" } ] }).to_string();
        let (s, b) = call(&f, &req("POST", "/v1/batch", Some(&f.admin), &bad));
        assert_eq!((s, code(&b)), (400, "syntax_error"));
        assert_eq!(b["error"]["statement_index"], 0);

        for body in [r#"{"statements": []}"#, r#"{"statements": 5}"#, r#"{}"#] {
            let (s, _) = call(&f, &req("POST", "/v1/batch", Some(&f.admin), body));
            assert_eq!(s, 400);
        }
        let tx = json!({ "statements": [ { "sql": "BEGIN" } ] }).to_string();
        let (s, _) = call(&f, &req("POST", "/v1/batch", Some(&f.admin), &tx));
        assert_eq!(s, 400);
    }

    #[test]
    fn table_listing_and_schema_respect_visibility() {
        let f = fixture();
        setup_posts(&f);
        let (s, b) = call(&f, &req("GET", "/v1/tables", Some(&f.admin), ""));
        assert_eq!((s, b["tables"].clone()), (200, json!(["posts", "secrets"])));
        let (_, b) = call(&f, &req("GET", "/v1/tables", Some(&f.web), ""));
        assert_eq!(b["tables"], json!(["posts"]));

        let (s, b) = call(&f, &req("GET", "/v1/tables/posts", Some(&f.web), ""));
        assert_eq!(s, 200);
        assert_eq!(b["name"], "posts");
        assert_eq!(b["primary_key"], json!(["id"]));
        assert_eq!(b["columns"][0], json!({"name": "id", "type": "INT", "nullable": false, "default": null, "auto_increment": false, "default_now": false}));
        assert_eq!(b["columns"][2]["type"], "JSON");

        let (s, _) = call(&f, &req("GET", "/v1/tables/secrets", Some(&f.web), ""));
        assert_eq!(s, 404, "hidden tables look like missing tables");
        let (s, _) = call(&f, &req("GET", "/v1/tables/nope", Some(&f.admin), ""));
        assert_eq!(s, 404);
        let (s, _) = call(&f, &req("GET", "/v1/tables/a%20b", Some(&f.admin), ""));
        assert_eq!(s, 404);
    }

    #[test]
    fn rate_limiting() {
        let f = fixture();
        let now = Instant::now();
        let r = req("POST", "/v1/query", Some(&f.limited), r#"{"sql": "SELECT 1"}"#);
        assert_eq!(f.app.handle(&r, now).status, 200);
        let second = f.app.handle(&r, now);
        assert_eq!(second.status, 429);
        assert!(second.headers.iter().any(|(k, _)| k == "Retry-After"));
        assert_eq!(
            f.app.handle(&r, now + Duration::from_secs(2)).status,
            200,
            "the bucket refills"
        );
    }

    #[test]
    fn cors_headers() {
        let f = fixture();
        let mut pre = req("OPTIONS", "/v1/query", None, "");
        pre.headers.push(("origin".into(), "https://site.example".into()));
        pre.headers
            .push(("access-control-request-private-network".into(), "true".into()));
        let r = f.app.handle(&pre, Instant::now());
        assert_eq!(r.status, 204);
        let get = |name: &str| {
            r.headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("Access-Control-Allow-Origin"), Some("*"));
        assert!(get("Access-Control-Allow-Headers").unwrap().contains("authorization"));
        assert_eq!(get("Access-Control-Allow-Private-Network"), Some("true"));

        let h = f.app.handle(&req("GET", "/v1/health", None, ""), Instant::now());
        assert!(h.headers.iter().any(|(k, v)| k == "Cache-Control" && v == "no-store"));
    }

    #[test]
    fn cors_allow_list_echoes_only_listed_origins() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("c.zdb")).unwrap();
        let mut cfg = Config::with_keys(vec![api_key("a", "k", Permissions::Admin, 0)]);
        cfg.cors_origins = vec!["https://good.example".into()];
        let app = App::new(cfg, db);

        let mut good = req("GET", "/v1/health", None, "");
        good.headers.push(("origin".into(), "https://good.example".into()));
        let r = app.handle(&good, Instant::now());
        assert!(r.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "https://good.example"));
        assert!(r.headers.iter().any(|(k, _)| k == "Vary"));

        let mut evil = req("GET", "/v1/health", None, "");
        evil.headers.push(("origin".into(), "https://evil.example".into()));
        let r = app.handle(&evil, Instant::now());
        assert!(!r.headers.iter().any(|(k, _)| k == "Access-Control-Allow-Origin"));
    }

    #[test]
    fn a_request_never_leaves_a_transaction_open() {
        let f = fixture();
        setup_posts(&f);
        {
            let mut db = f.app.db.lock().unwrap();
            db.begin().unwrap(); // simulate a leaked transaction
        }
        let (s, _) = sql(&f, &f.admin, "SELECT 1", json!([]));
        assert_eq!(s, 200);
        assert!(!f.app.db.lock().unwrap().in_transaction());
    }
}