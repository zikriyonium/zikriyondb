// SPDX-License-Identifier: BUSL-1.1
//! Admin endpoints (admin keys only): backups and integrity checks.
//!
//! * `POST /v1/admin/backup`  : write a snapshot next to the database, in `backups/`
//! * `GET  /v1/admin/backups` : list snapshots, newest first
//! * `GET  /v1/admin/check`   : verify every table and row

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use super::{engine_error, ApiError, App, Reply};
use crate::config::{ApiKey, Permissions};
use crate::util::now_stamp;

const MAX_BACKUPS: usize = 30;
const PREFIX: &str = "zikriyon-";
const SUFFIX: &str = ".zdb";

fn require_admin(key: &ApiKey) -> Result<(), ApiError> {
    if key.permissions == Permissions::Admin {
        Ok(())
    } else {
        Err(ApiError::new(
            403,
            "forbidden",
            "only admin keys may use this endpoint",
        ))
    }
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    eprintln!("zikriyon: internal error: {e}");
    ApiError::new(500, "internal_error", "internal error")
}

fn backups_dir(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .map_or_else(|| PathBuf::from("backups"), |p| p.join("backups"))
}

/// Backup files in `dir`, sorted oldest first.
///
/// Names are `zikriyon-YYYYMMDD-HHMMSS-NNN.zdb`. We sort by (stamp, NNN)
/// where NNN is compared numerically, so "002" comes before "010".
fn backup_files(dir: &Path) -> Vec<(String, u64)> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(PREFIX) && name.ends_with(SUFFIX) {
                if let Ok(meta) = e.metadata() {
                    files.push((name, meta.len()));
                }
            }
        }
    }
    files.sort_by_key(|a| backup_sort_key(&a.0));
    files
}

fn backup_sort_key(name: &str) -> (String, u32) {
    let trimmed = name.trim_end_matches(SUFFIX);
    if let Some((stamp, num)) = trimmed.rsplit_once('-') {
        (stamp.to_string(), num.parse::<u32>().unwrap_or(0))
    } else {
        (trimmed.to_string(), 0)
    }
}

/// Delete the oldest backups beyond `MAX_BACKUPS`.
fn prune(dir: &Path) {
    let files = backup_files(dir);
    if files.len() <= MAX_BACKUPS {
        return;
    }
    let to_delete = files.len() - MAX_BACKUPS;
    for (name, _) in &files[..to_delete] {
        let _ = fs::remove_file(dir.join(name));
    }
}

/// Find the next free backup name for `stamp`.
///
/// Scans existing files with the same stamp and returns (max_counter + 1).
/// This means a pruned backup's number is never reused, so ordering by name
/// is always ordering by creation time.
fn next_backup_name(dir: &Path, stamp: &str) -> String {
    let prefix = format!("{PREFIX}{stamp}-");
    let mut max_n: u32 = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = name.strip_prefix(&prefix) {
                if let Some(num) = rest.strip_suffix(SUFFIX) {
                    if let Ok(v) = num.parse::<u32>() {
                        max_n = max_n.max(v);
                    }
                }
            }
        }
    }
    format!("{PREFIX}{stamp}-{:03}{SUFFIX}", max_n + 1)
}

impl App {
    pub(super) fn admin_backup(&self, key: &ApiKey) -> Result<Reply, ApiError> {
        require_admin(key)?;
        let mut db = self.lock_db();
        let dir = backups_dir(&db.path());
        fs::create_dir_all(&dir).map_err(internal)?;

        let stamp = now_stamp();
        let name = next_backup_name(&dir, &stamp);
        let dest = dir.join(&name);
        let info = db.backup_to(&dest).map_err(|e| engine_error(&e))?;
        prune(&dir);
        Ok(Reply::json(
            200,
            json!({ "name": name, "bytes": info.bytes, "pages": info.pages }),
        ))
    }

    pub(super) fn admin_list_backups(&self, key: &ApiKey) -> Result<Reply, ApiError> {
        require_admin(key)?;
        let db_path = self.lock_db().path();
        let mut files = backup_files(&backups_dir(&db_path));
        files.reverse();
        let list: Vec<_> = files
            .into_iter()
            .map(|(name, bytes)| json!({ "name": name, "bytes": bytes }))
            .collect();
        Ok(Reply::json(200, json!({ "backups": list })))
    }

    pub(super) fn admin_check(&self, key: &ApiKey) -> Result<Reply, ApiError> {
        require_admin(key)?;
        let db = self.lock_db();
        let body = match db.check() {
            Ok(r) => json!({
                "ok": true,
                "tables": r.tables,
                "rows": r.rows,
                "tree_pages": r.tree_pages,
                "total_pages": r.total_pages,
                "free_pages": r.free_pages,
            }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        };
        Ok(Reply::json(200, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{generate_key, hash_key};
    use crate::config::Config;
    use crate::routes::Request;
    use serde_json::Value as Json;
    use std::time::Instant;
    use zdb_engine::Database;

    struct Fx {
        dir: tempfile::TempDir,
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
        Fx {
            dir,
            app: App::new(cfg, db),
            admin,
            viewer,
        }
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

    #[test]
    fn an_admin_can_back_up_a_live_database() {
        let f = fx();
        let (s, _) = call(
            &f,
            "POST",
            "/v1/query",
            &f.admin,
            r#"{"sql":"CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, v TEXT)"}"#,
        );
        assert_eq!(s, 200);
        call(
            &f,
            "POST",
            "/v1/query",
            &f.admin,
            r#"{"sql":"INSERT INTO t (v) VALUES ('x'), ('y')"}"#,
        );

        let (s, j) = call(&f, "POST", "/v1/admin/backup", &f.admin, "");
        assert_eq!(s, 200, "{j}");
        let name = j["name"].as_str().unwrap().to_string();
        assert!(
            name.starts_with("zikriyon-") && name.ends_with("-001.zdb"),
            "{name}"
        );
        assert!(j["bytes"].as_u64().unwrap() > 0);

        let path = f.dir.path().join("backups").join(&name);
        assert!(path.exists());
        let mut copy = Database::open(&path).unwrap();
        let rows = copy.execute("SELECT COUNT(*) FROM t", &[]).unwrap().rows;
        assert_eq!(rows[0][0], zdb_engine::Value::Int(2));
    }

    #[test]
    fn only_admins_may_use_these_endpoints() {
        let f = fx();
        for (m, p) in [
            ("POST", "/v1/admin/backup"),
            ("GET", "/v1/admin/backups"),
            ("GET", "/v1/admin/check"),
        ] {
            let (s, j) = call(&f, m, p, &f.viewer, "");
            assert_eq!(s, 403, "{p}: {j}");
            let (s, _) = call(&f, m, p, "zk_pub_unknown", "");
            assert_eq!(s, 401, "{p}");
        }
        assert!(!f.dir.path().join("backups").exists(), "nothing was written");
    }

    #[test]
    fn backups_are_listed_newest_first_and_old_ones_are_pruned() {
        let f = fx();
        // Make MAX_BACKUPS + 3 backups. Every backup gets a counter that
        // never repeats (a deleted backup's number is not reused), so
        // creation order equals sort order.
        let total = MAX_BACKUPS + 3;
        let mut created: Vec<String> = Vec::with_capacity(total);
        for i in 0..total {
            let (s, j) = call(&f, "POST", "/v1/admin/backup", &f.admin, "");
            assert_eq!(s, 200, "backup {} failed: {j}", i + 1);
            created.push(j["name"].as_str().unwrap().to_string());
        }

        // Exactly MAX_BACKUPS entries must remain.
        let (s, j) = call(&f, "GET", "/v1/admin/backups", &f.admin, "");
        assert_eq!(s, 200);
        let list = j["backups"].as_array().unwrap();
        assert_eq!(
            list.len(),
            MAX_BACKUPS,
            "expected {MAX_BACKUPS} backups, got {}",
            list.len()
        );

        // Newest-first: list[0] must be the last one created.
        let newest = created.last().unwrap();
        assert_eq!(
            list[0]["name"].as_str().unwrap(),
            newest.as_str(),
            "list[0] must be the newest backup"
        );

        // Oldest three must be gone, everything else must still be there.
        let kept: Vec<&str> = list
            .iter()
            .map(|b| b["name"].as_str().unwrap_or(""))
            .collect();
        for pruned in &created[..3] {
            assert!(
                !kept.contains(&pruned.as_str()),
                "backup {pruned:?} should have been pruned"
            );
        }
        for survivor in &created[3..] {
            assert!(
                kept.contains(&survivor.as_str()),
                "backup {survivor:?} should have survived pruning"
            );
        }
    }

    #[test]
    fn the_integrity_check_reports_counts() {
        let f = fx();
        call(
            &f,
            "POST",
            "/v1/query",
            &f.admin,
            r#"{"sql":"CREATE TABLE t (id INT PRIMARY KEY, v TEXT)"}"#,
        );
        call(
            &f,
            "POST",
            "/v1/query",
            &f.admin,
            r#"{"sql":"INSERT INTO t VALUES (1, 'a'), (2, 'b')"}"#,
        );
        let (s, j) = call(&f, "GET", "/v1/admin/check", &f.admin, "");
        assert_eq!(s, 200);
        assert_eq!(j["ok"], true);
        assert_eq!(j["tables"], 1);
        assert_eq!(j["rows"], 2);
    }
}