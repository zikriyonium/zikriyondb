// SPDX-License-Identifier: BUSL-1.1
//! Schema changes for the graphical app (admin keys only):
//!
//! * `POST /v1/admin/alter`   : `add_column`, `rename_column`, `drop_column`, `rename_table`
//! * `GET  /v1/admin/indexes` : every index of every table

use serde_json::{json, Map, Value as Json};
use zdb_engine::{Column, DataType, Database, EngineError};

use super::{engine_error, parse_body, ApiError, App, Reply, Request};
use crate::config::{ApiKey, Permissions};
use crate::json::json_to_value;

fn require_admin(key: &ApiKey) -> Result<(), ApiError> {
    if key.permissions == Permissions::Admin {
        Ok(())
    } else {
        Err(ApiError::new(403, "forbidden", "only admin keys may use this endpoint"))
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError::new(400, "bad_request", msg)
}

fn text<'a>(o: &'a Map<String, Json>, key: &str) -> Result<&'a str, ApiError> {
    o.get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| bad(format!("\"{key}\" must be a string")))
}

fn flag(o: &Map<String, Json>, key: &str) -> Result<bool, ApiError> {
    match o.get(key) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(b)) => Ok(*b),
        Some(_) => Err(bad(format!("\"{key}\" must be true or false"))),
    }
}

fn system_table(name: &str) -> bool {
    name.starts_with("_zk_")
}

fn data_type(s: &str) -> Option<DataType> {
    Some(match s.trim().to_ascii_uppercase().as_str() {
        "INT" | "INTEGER" => DataType::Int,
        "REAL" | "FLOAT" | "DOUBLE" => DataType::Real,
        "TEXT" | "STRING" => DataType::Text,
        "BOOL" | "BOOLEAN" => DataType::Bool,
        "DATETIME" | "TIMESTAMP" => DataType::DateTime,
        "JSON" => DataType::Json,
        "BLOB" => DataType::Blob,
        _ => return None,
    })
}

/// A column definition from JSON, and whether it should be UNIQUE.
fn column_from_json(j: &Json) -> Result<(Column, bool), ApiError> {
    let o = j.as_object().ok_or_else(|| bad("\"column\" must be an object"))?;
    let name = text(o, "name")?.to_string();
    let ty = data_type(text(o, "type")?)
        .ok_or_else(|| bad("unknown column type (use INT, REAL, TEXT, BOOL, DATETIME, JSON or BLOB)"))?;
    let default = match o.get("default") {
        None | Some(Json::Null) => None,
        Some(v) => Some(json_to_value(v).map_err(|e| bad(format!("invalid default: {e}")))?),
    };
    let column = Column {
        name,
        data_type: ty,
        nullable: !flag(o, "required")?,
        default,
        auto_increment: false,
        default_now: flag(o, "default_now")?,
    };
    Ok((column, flag(o, "unique")?))
}

fn finish(db: &mut Database, result: Result<(), EngineError>) -> Result<(), ApiError> {
    match result {
        Ok(()) => db.commit().map_err(|e| engine_error(&e)),
        Err(e) => {
            db.rollback();
            Err(engine_error(&e))
        }
    }
}

impl App {
    pub(super) fn admin_alter(&self, key: &ApiKey, req: &Request) -> Result<Reply, ApiError> {
        require_admin(key)?;
        let body = parse_body(req)?;
        let o = body.as_object().ok_or_else(|| bad("the body must be a JSON object"))?;
        let table = text(o, "table")?;
        let op = text(o, "op")?;
        if system_table(table) {
            return Err(ApiError::new(403, "forbidden", "system tables cannot be altered"));
        }
        let mut db = self.lock_db();
        match op {
            "add_column" => {
                let cj = o.get("column").ok_or_else(|| bad("\"column\" is required"))?;
                let (column, unique) = column_from_json(cj)?;
                let cname = column.name.clone();
                let index_name = format!("{table}_{cname}_key");
                db.begin().map_err(|e| engine_error(&e))?;
                let r = db.add_column(table, column).and_then(|()| {
                    if unique {
                        db.create_index(table, &index_name, &[cname.as_str()], true)
                    } else {
                        Ok(())
                    }
                });
                finish(&mut db, r)?;
            }
            "rename_column" => {
                db.rename_column(table, text(o, "from")?, text(o, "to")?)
                    .map_err(|e| engine_error(&e))?;
            }
            "drop_column" => {
                db.drop_column(table, text(o, "column")?).map_err(|e| engine_error(&e))?;
            }
            "rename_table" => {
                let to = text(o, "to")?;
                if system_table(to) {
                    return Err(ApiError::new(403, "forbidden", "names starting with _zk_ are reserved"));
                }
                db.rename_table(table, to).map_err(|e| engine_error(&e))?;
            }
            other => {
                return Err(bad(format!(
                    "unknown op '{other}' (use add_column, rename_column, drop_column or rename_table)"
                )))
            }
        }
        Ok(Reply::json(200, json!({ "ok": true, "op": op, "table": table })))
    }

    pub(super) fn admin_indexes(&self, key: &ApiKey) -> Result<Reply, ApiError> {
        require_admin(key)?;
        let db = self.lock_db();
        let mut out = Vec::new();
        for table in db.tables().map_err(|e| engine_error(&e))? {
            for ix in db.indexes(&table).map_err(|e| engine_error(&e))? {
                out.push(json!({
                    "name": ix.name, "table": ix.table, "columns": ix.columns, "unique": ix.unique
                }));
            }
        }
        Ok(Reply::json(200, json!({ "indexes": out })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{generate_key, hash_key};
    use crate::config::Config;
    use std::time::Instant;

    struct Fx {
        _dir: tempfile::TempDir,
        app: App,
        admin: String,
        viewer: String,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("db.zdb")).unwrap();
        let admin = generate_key("sec").unwrap();
        let viewer = generate_key("pub").unwrap();
        let key = |name: &str, secret: &str, permissions| ApiKey {
            name: name.into(),
            hash: hash_key(secret),
            permissions,
            rate_per_sec: 0,
            burst: 0,
        };
        let cfg = Config::with_keys(vec![
            key("admin", &admin, Permissions::Admin),
            key("viewer", &viewer, Permissions::ReadOnly),
        ]);
        Fx { _dir: dir, app: App::new(cfg, db), admin, viewer }
    }

    fn call(f: &Fx, method: &str, path: &str, key: &str, body: &str) -> (u16, Json) {
        let req = Request {
            method: method.into(),
            path: path.into(),
            headers: vec![("authorization".into(), format!("Bearer {key}"))],
            body: body.as_bytes().to_vec(),
        };
        let reply = f.app.handle(&req, Instant::now());
        (reply.status, serde_json::from_str(&reply.body).unwrap_or(Json::Null))
    }

    fn sql(f: &Fx, text: &str) -> (u16, Json) {
        call(f, "POST", "/v1/query", &f.admin, &json!({ "sql": text }).to_string())
    }

    fn alter(f: &Fx, body: Json) -> (u16, Json) {
        call(f, "POST", "/v1/admin/alter", &f.admin, &body.to_string())
    }

    fn code(j: &Json) -> &str {
        j["error"]["code"].as_str().unwrap_or("")
    }

    #[test]
    fn only_admins_may_alter_or_list_indexes() {
        let f = fx();
        let body = json!({"table": "t", "op": "drop_column", "column": "a"}).to_string();
        assert_eq!(call(&f, "POST", "/v1/admin/alter", &f.viewer, &body).0, 403);
        assert_eq!(call(&f, "POST", "/v1/admin/alter", "zk_pub_unknown", &body).0, 401);
        assert_eq!(call(&f, "GET", "/v1/admin/indexes", &f.viewer, "").0, 403);
        assert_eq!(call(&f, "GET", "/v1/admin/indexes", "zk_pub_unknown", "").0, 401);
    }

    #[test]
    fn columns_can_be_added_renamed_and_dropped_over_http() {
        let f = fx();
        sql(&f, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, name TEXT)");
        sql(&f, "INSERT INTO t (name) VALUES ('a'), ('b')");

        let (s, j) = alter(&f, json!({"table": "t", "op": "add_column", "column": {"name": "phone", "type": "TEXT"}}));
        assert_eq!(s, 200, "{j}");
        let (_, j) = sql(&f, "SELECT name, phone FROM t ORDER BY id");
        assert_eq!(j["rows"], json!([["a", null], ["b", null]]));

        assert_eq!(alter(&f, json!({"table": "t", "op": "rename_column", "from": "phone", "to": "mobile"})).0, 200);
        sql(&f, "UPDATE t SET mobile = '123' WHERE name = 'a'");
        let (_, j) = sql(&f, "SELECT mobile FROM t WHERE name = 'a'");
        assert_eq!(j["rows"], json!([["123"]]));

        assert_eq!(alter(&f, json!({"table": "t", "op": "drop_column", "column": "mobile"})).0, 200);
        let (s, j) = sql(&f, "SELECT mobile FROM t");
        assert_eq!((s, code(&j)), (400, "sql_error"));
        let (_, j) = sql(&f, "SELECT COUNT(*) FROM t");
        assert_eq!(j["rows"], json!([[2]]));
    }

    #[test]
    fn a_unique_column_can_be_added_and_is_listed() {
        let f = fx();
        sql(&f, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, name TEXT)");
        sql(&f, "INSERT INTO t (name) VALUES ('a'), ('b')");
        let (s, j) = alter(
            &f,
            json!({"table": "t", "op": "add_column", "column": {"name": "code", "type": "TEXT", "unique": true}}),
        );
        assert_eq!(s, 200, "{j}");
        assert_eq!(sql(&f, "INSERT INTO t (name, code) VALUES ('c', 'X1')").0, 200);
        let (s, j) = sql(&f, "INSERT INTO t (name, code) VALUES ('d', 'X1')");
        assert_eq!((s, code(&j)), (409, "constraint_violation"));

        let (s, j) = call(&f, "GET", "/v1/admin/indexes", &f.admin, "");
        assert_eq!(s, 200);
        assert_eq!(j["indexes"], json!([{"name": "t_code_key", "table": "t", "columns": ["code"], "unique": true}]));

        // a unique column over duplicate defaults fails and leaves nothing behind
        let (s, _) = alter(
            &f,
            json!({"table": "t", "op": "add_column", "column": {"name": "dup", "type": "TEXT", "default": "same", "unique": true}}),
        );
        assert_eq!(s, 409);
        let (s, _) = sql(&f, "SELECT dup FROM t");
        assert_eq!(s, 400, "the failed column was rolled back");
    }

    #[test]
    fn renamed_tables_keep_their_data_and_indexes() {
        let f = fx();
        sql(&f, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, email TEXT)");
        sql(&f, "INSERT INTO t (email) VALUES ('a@x.com')");
        sql(&f, "CREATE UNIQUE INDEX t_email ON t (email)");
        assert_eq!(alter(&f, json!({"table": "t", "op": "rename_table", "to": "u"})).0, 200);
        let (_, j) = sql(&f, "SELECT email FROM u WHERE email = 'a@x.com'");
        assert_eq!(j["rows"], json!([["a@x.com"]]));
        let (s, j) = sql(&f, "SELECT * FROM t");
        assert_eq!((s, code(&j)), (404, "no_such_table"));
        let (_, j) = call(&f, "GET", "/v1/admin/indexes", &f.admin, "");
        assert_eq!(j["indexes"][0]["table"], "u");
    }

    #[test]
    fn bad_requests_are_reported_clearly() {
        let f = fx();
        sql(&f, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, name TEXT)");
        sql(&f, "CREATE TABLE other (id INT PRIMARY KEY)");
        sql(&f, "INSERT INTO t (name) VALUES ('a')");
        let cases = [
            (json!({"table": "t", "op": "explode"}), 400, "bad_request"),
            (json!({"op": "drop_column", "column": "a"}), 400, "bad_request"),
            (json!({"table": "t", "op": "add_column"}), 400, "bad_request"),
            (json!({"table": "t", "op": "add_column", "column": {"name": "x", "type": "SPACESHIP"}}), 400, "bad_request"),
            (json!({"table": "_zk_users", "op": "drop_column", "column": "email"}), 403, "forbidden"),
            (json!({"table": "t", "op": "rename_table", "to": "_zk_x"}), 403, "forbidden"),
            (json!({"table": "t", "op": "rename_table", "to": "other"}), 409, "table_exists"),
            (json!({"table": "ghost", "op": "drop_column", "column": "a"}), 404, "no_such_table"),
            (json!({"table": "t", "op": "drop_column", "column": "id"}), 400, "sql_error"),
            (json!({"table": "t", "op": "add_column", "column": {"name": "req", "type": "INT", "required": true}}), 400, "sql_error"),
            (json!({"table": "t", "op": "add_column", "column": {"name": "name", "type": "TEXT"}}), 400, "sql_error"),
        ];
        for (body, status, c) in cases {
            let (s, j) = alter(&f, body.clone());
            assert_eq!((s, code(&j)), (status, c), "{body}: {j}");
        }
        assert_eq!(call(&f, "POST", "/v1/admin/alter", &f.admin, "not json").0, 400);
        assert_eq!(call(&f, "POST", "/v1/admin/alter", &f.admin, "").0, 400);
    }

    #[test]
    fn health_lists_the_server_features() {
        let f = fx();
        let (s, j) = call(&f, "GET", "/v1/health", "", "");
        assert_eq!(s, 200);
        let features: Vec<&str> = j["features"].as_array().unwrap().iter().filter_map(Json::as_str).collect();
        for want in ["sql", "batch", "indexes", "unique_column", "alter_table", "admin_indexes"] {
            assert!(features.contains(&want), "missing feature {want}");
        }
    }
}
