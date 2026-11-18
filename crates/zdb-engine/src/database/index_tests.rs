// SPDX-License-Identifier: BUSL-1.1
//! Tests for secondary indexes: CREATE [UNIQUE] INDEX, DROP INDEX, UNIQUE
//! enforcement, and keeping the indexes in step with every write.

use std::ops::Bound;
use std::path::PathBuf;

use super::*;
use crate::result::QueryResult;

fn new_db() -> (tempfile::TempDir, PathBuf, Database) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("idx.zdb");
    let db = Database::create(&p).unwrap();
    (d, p, db)
}

fn run(db: &mut Database, sql: &str) -> QueryResult {
    db.execute(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}"))
}

fn cell(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Int(i) => i.to_string(),
        Value::Real(f) => f.to_string(),
        Value::Text(s) | Value::Json(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::DateTime(t) => format!("@{t}"),
        Value::Blob(b) => format!("blob{}", b.len()),
    }
}

fn q(db: &mut Database, sql: &str) -> Vec<String> {
    run(db, sql)
        .rows
        .iter()
        .map(|r| r.iter().map(cell).collect::<Vec<_>>().join("|"))
        .collect()
}

const USERS: &str = "CREATE TABLE users (id INT PRIMARY KEY AUTOINCREMENT, email TEXT, name TEXT)";

#[test]
fn an_index_is_filled_from_existing_rows_and_answers_lookups() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, USERS);
    run(
        &mut db,
        "INSERT INTO users (email, name) VALUES ('a@x.com','A'), ('b@x.com','B'), ('c@x.com','C'), ('b@x.com','B2')",
    );
    run(&mut db, "CREATE INDEX users_email ON users (email)");
    assert_eq!(q(&mut db, "SELECT id FROM users WHERE email = 'b@x.com'"), ["2", "4"]);
    assert_eq!(q(&mut db, "SELECT id FROM users WHERE email = 'nobody'").len(), 0);
    assert_eq!(q(&mut db, "SELECT name FROM users WHERE email = 'c@x.com' AND name = 'C'"), ["C"]);
    assert_eq!(db.check_indexes().unwrap(), 4);

    let info = db.indexes("users").unwrap();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].name, "users_email");
    assert_eq!(info[0].columns, ["email"]);
    assert!(!info[0].unique);
}

#[test]
fn unique_indexes_reject_duplicates_but_allow_many_nulls() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, USERS);
    run(&mut db, "CREATE UNIQUE INDEX users_email ON users (email)");
    run(&mut db, "INSERT INTO users (email, name) VALUES ('a@x.com', 'A')");
    assert!(matches!(
        db.execute("INSERT INTO users (email, name) VALUES ('a@x.com', 'dup')", &[]),
        Err(EngineError::Constraint(_))
    ));
    assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["1"], "the failed insert left nothing behind");

    run(&mut db, "INSERT INTO users (email, name) VALUES (NULL, 'n1')");
    run(&mut db, "INSERT INTO users (email, name) VALUES (NULL, 'n2')");
    run(&mut db, "INSERT INTO users (email, name) VALUES ('b@x.com', 'B')");

    assert!(matches!(
        db.execute("UPDATE users SET email = 'a@x.com' WHERE name = 'B'", &[]),
        Err(EngineError::Constraint(_))
    ));
    assert_eq!(q(&mut db, "SELECT email FROM users WHERE name = 'B'"), ["b@x.com"]);

    run(&mut db, "DELETE FROM users WHERE email = 'a@x.com'");
    run(&mut db, "INSERT INTO users (email, name) VALUES ('a@x.com', 'again')");
    run(&mut db, "UPDATE users SET email = 'a@x.com', name = 'again2' WHERE name = 'again'");
    assert_eq!(q(&mut db, "SELECT name FROM users WHERE email = 'a@x.com'"), ["again2"]);
    assert_eq!(db.check_indexes().unwrap(), 4);
}

#[test]
fn a_unique_index_cannot_be_built_over_duplicates() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, USERS);
    run(&mut db, "INSERT INTO users (email, name) VALUES ('a@x.com','A'), ('a@x.com','A2')");
    assert!(matches!(
        db.execute("CREATE UNIQUE INDEX u ON users (email)", &[]),
        Err(EngineError::Constraint(_))
    ));
    assert!(db.indexes("users").unwrap().is_empty(), "nothing half-created");
    run(&mut db, "CREATE INDEX u ON users (email)"); // the name is free again
}

#[test]
fn indexes_survive_a_restart_and_keep_enforcing() {
    let (_d, p, mut db) = new_db();
    run(&mut db, USERS);
    run(&mut db, "CREATE UNIQUE INDEX users_email ON users (email)");
    run(&mut db, "INSERT INTO users (email, name) VALUES ('a@x.com','A'), ('b@x.com','B')");
    drop(db);

    let mut db = Database::open(&p).unwrap();
    assert_eq!(db.indexes("users").unwrap().len(), 1);
    assert!(db.indexes("users").unwrap()[0].unique);
    assert!(matches!(
        db.execute("INSERT INTO users (email, name) VALUES ('b@x.com','dup')", &[]),
        Err(EngineError::Constraint(_))
    ));
    assert_eq!(q(&mut db, "SELECT name FROM users WHERE email = 'b@x.com'"), ["B"]);
    assert_eq!(db.check_indexes().unwrap(), 2);
}

#[test]
fn composite_indexes_and_nulls() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, a INT, b TEXT)");
    run(
        &mut db,
        "INSERT INTO t (a, b) VALUES (1,'x'), (1,'y'), (2,'x'), (NULL,'x'), (1,NULL)",
    );
    run(&mut db, "CREATE INDEX t_ab ON t (a, b)");
    assert_eq!(q(&mut db, "SELECT id FROM t WHERE a = 1 AND b = 'x'"), ["1"]);
    assert_eq!(q(&mut db, "SELECT id FROM t WHERE b = 'x' AND a = 1"), ["1"]);
    assert_eq!(q(&mut db, "SELECT id FROM t WHERE a = 1 ORDER BY id"), ["1", "2", "5"]);
    assert_eq!(q(&mut db, "SELECT id FROM t WHERE a IS NULL"), ["4"]);
    assert_eq!(db.check_indexes().unwrap(), 5);
}

#[test]
fn rows_that_change_their_primary_key_keep_their_index_entries() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE p (code TEXT PRIMARY KEY, tag TEXT)");
    run(&mut db, "INSERT INTO p VALUES ('a','red'), ('b','blue')");
    run(&mut db, "CREATE INDEX p_tag ON p (tag)");
    run(&mut db, "UPDATE p SET code = 'z' WHERE code = 'a'");
    assert_eq!(q(&mut db, "SELECT code FROM p WHERE tag = 'red'"), ["z"]);
    assert_eq!(db.check_indexes().unwrap(), 2);
}

#[test]
fn dropping_indexes_and_tables_cleans_up() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, USERS);
    run(&mut db, "INSERT INTO users (email, name) VALUES ('a@x.com','A')");
    run(&mut db, "CREATE INDEX users_email ON users (email)");
    run(&mut db, "DROP INDEX users_email");
    assert!(db.indexes("users").unwrap().is_empty());
    assert_eq!(q(&mut db, "SELECT name FROM users WHERE email = 'a@x.com'"), ["A"], "scans still work");
    assert!(db.execute("DROP INDEX users_email", &[]).is_err());
    run(&mut db, "DROP INDEX IF EXISTS users_email");

    run(&mut db, "CREATE UNIQUE INDEX users_email ON users (email)");
    run(&mut db, "DROP TABLE users");
    run(&mut db, "CREATE TABLE users2 (id INT PRIMARY KEY, email TEXT)");
    run(&mut db, "CREATE INDEX users_email ON users2 (email)"); // the name was released
    assert_eq!(db.indexes("users2").unwrap().len(), 1);
}

#[test]
fn bad_index_definitions_are_refused() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, USERS);
    run(&mut db, "CREATE TABLE docs (id INT PRIMARY KEY, body JSON)");
    for sql in [
        "CREATE INDEX ix ON nope (a)",
        "CREATE INDEX ix ON users (nope)",
        "CREATE INDEX ix ON users (email, email)",
        "CREATE INDEX ix ON docs (body)",
    ] {
        assert!(db.execute(sql, &[]).is_err(), "{sql}");
    }
    run(&mut db, "CREATE INDEX ix ON users (email)");
    assert!(db.execute("CREATE INDEX ix ON users (name)", &[]).is_err(), "the name is taken");
    run(&mut db, "CREATE INDEX IF NOT EXISTS ix ON users (name)");
    assert_eq!(db.indexes("users").unwrap().len(), 1);
    assert!(db.indexes("nope").is_err());

    let long = "a".repeat(600);
    assert!(matches!(
        db.execute(&format!("INSERT INTO users (email, name) VALUES ('{long}', 'x')"), &[]),
        Err(EngineError::Constraint(_))
    ));
    assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["0"]);
}

#[test]
fn a_damaged_index_is_detected() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, USERS);
    run(&mut db, "INSERT INTO users (email, name) VALUES ('a@x.com','A'), ('b@x.com','B'), ('c@x.com','C')");
    run(&mut db, "CREATE INDEX users_email ON users (email)");
    assert_eq!(db.check_indexes().unwrap(), 3);

    db.begin().unwrap();
    let ix = db.catalog.indexes_of(&db.store, "users").unwrap().remove(0);
    let itree = KvTree::open(ix.root);
    let first = itree
        .range(&db.store, Bound::Unbounded, Bound::Unbounded)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .0;
    itree.delete(&mut db.store, &first).unwrap();
    db.commit().unwrap();
    assert!(matches!(db.check_indexes(), Err(EngineError::Corrupt(_))));
}

type Model = Vec<(i64, Option<i64>, String)>;

fn verify(db: &mut Database, model: &Model) {
    for k in 0..6i64 {
        let want: Vec<String> = model
            .iter()
            .filter(|(_, a, _)| *a == Some(k))
            .map(|(id, _, _)| id.to_string())
            .collect();
        assert_eq!(q(db, &format!("SELECT id FROM t WHERE a = {k} ORDER BY id")), want, "a = {k}");
        let want: Vec<String> = model
            .iter()
            .filter(|(_, a, b)| *a == Some(k) && b == "x")
            .map(|(id, _, _)| id.to_string())
            .collect();
        assert_eq!(
            q(db, &format!("SELECT id FROM t WHERE a = {k} AND b = 'x' ORDER BY id")),
            want,
            "a = {k} AND b = 'x'"
        );
    }
    assert_eq!(db.check_indexes().unwrap(), 2 * model.len() as u64);
}

#[test]
fn indexes_stay_in_step_with_random_writes() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, a INT, b TEXT)");
    run(&mut db, "CREATE INDEX t_a ON t (a)");
    run(&mut db, "CREATE INDEX t_ab ON t (a, b)");

    let mut model: Model = Vec::new();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let letters = ["x", "y", "z"];

    for step in 0..300 {
        match next() % 4 {
            0 | 1 => {
                let a = if next() % 7 == 0 { None } else { Some((next() % 6) as i64) };
                let b = letters[(next() % 3) as usize].to_string();
                let a_sql = a.map_or("NULL".to_string(), |v| v.to_string());
                let res = run(&mut db, &format!("INSERT INTO t (a, b) VALUES ({a_sql}, '{b}')"));
                model.push((res.last_insert_id.unwrap(), a, b));
            }
            2 if !model.is_empty() => {
                let i = (next() as usize) % model.len();
                let a = if next() % 7 == 0 { None } else { Some((next() % 6) as i64) };
                let b = letters[(next() % 3) as usize].to_string();
                let a_sql = a.map_or("NULL".to_string(), |v| v.to_string());
                let id = model[i].0;
                run(&mut db, &format!("UPDATE t SET a = {a_sql}, b = '{b}' WHERE id = {id}"));
                model[i].1 = a;
                model[i].2 = b;
            }
            3 if !model.is_empty() => {
                let i = (next() as usize) % model.len();
                let id = model[i].0;
                run(&mut db, &format!("DELETE FROM t WHERE id = {id}"));
                model.remove(i);
            }
            _ => {}
        }
        if step % 25 == 0 {
            verify(&mut db, &model);
        }
    }
    verify(&mut db, &model);
}
