// SPDX-License-Identifier: BUSL-1.1
//! Tests for AUTOINCREMENT keys and DEFAULT NOW().

use std::path::PathBuf;

use super::*;
use crate::result::QueryResult;
use crate::schema::TableSchema;

fn new_db() -> (tempfile::TempDir, PathBuf, Database) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("auto.zdb");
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

const POSTS: &str = "CREATE TABLE posts (id INT PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL)";

#[test]
fn ids_are_assigned_in_order() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, POSTS);
    assert_eq!(
        run(&mut db, "INSERT INTO posts (title) VALUES ('a')").last_insert_id,
        Some(1)
    );
    let r = run(&mut db, "INSERT INTO posts (title) VALUES ('b'), ('c')");
    assert_eq!((r.rows_affected, r.last_insert_id), (2, Some(3)));
    assert_eq!(
        q(&mut db, "SELECT id, title FROM posts ORDER BY id"),
        ["1|a", "2|b", "3|c"]
    );
    assert_eq!(q(&mut db, "SELECT title FROM posts WHERE id = 2"), ["b"]);
}

#[test]
fn explicit_ids_move_the_counter_forward() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, POSTS);
    run(&mut db, "INSERT INTO posts (id, title) VALUES (10, 'x')");
    assert_eq!(run(&mut db, "INSERT INTO posts (title) VALUES ('y')").last_insert_id, Some(11));
    run(&mut db, "INSERT INTO posts (id, title) VALUES (5, 'old')");
    assert_eq!(run(&mut db, "INSERT INTO posts (title) VALUES ('z')").last_insert_id, Some(12));
    assert_eq!(q(&mut db, "SELECT id FROM posts ORDER BY id"), ["5", "10", "11", "12"]);
}

#[test]
fn ids_are_never_reused_even_after_delete_and_restart() {
    let (_d, p, mut db) = new_db();
    run(&mut db, POSTS);
    run(&mut db, "INSERT INTO posts (title) VALUES ('a'), ('b'), ('c')");
    run(&mut db, "DELETE FROM posts WHERE id = 3");
    assert_eq!(run(&mut db, "INSERT INTO posts (title) VALUES ('d')").last_insert_id, Some(4));
    drop(db);

    let mut db = Database::open(&p).unwrap();
    assert_eq!(run(&mut db, "INSERT INTO posts (title) VALUES ('e')").last_insert_id, Some(5));
    assert_eq!(q(&mut db, "SELECT id FROM posts ORDER BY id"), ["1", "2", "4", "5"]);
    assert!(db.schema("posts").unwrap().columns[0].auto_increment, "flag survives a restart");
}

#[test]
fn an_explicit_null_also_generates_a_key() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, POSTS);
    let r = run(&mut db, "INSERT INTO posts VALUES (NULL, 'n')");
    assert_eq!(r.last_insert_id, Some(1));
}

#[test]
fn failed_inserts_do_not_burn_numbers() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, POSTS);
    run(&mut db, "INSERT INTO posts (title) VALUES ('a')");
    assert!(matches!(
        db.execute("INSERT INTO posts (id, title) VALUES (1, 'dup')", &[]),
        Err(EngineError::DuplicateKey(_))
    ));
    assert!(db.execute("INSERT INTO posts (title) VALUES (NULL)", &[]).is_err());
    assert_eq!(run(&mut db, "INSERT INTO posts (title) VALUES ('b')").last_insert_id, Some(2));
}

#[test]
fn the_rust_api_assigns_keys_too() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, POSTS);
    assert_eq!(db.insert("posts", vec![Value::Null, Value::from("t")]).unwrap(), vec![Value::Int(1)]);
    assert_eq!(db.insert("posts", vec![Value::Int(7), Value::from("u")]).unwrap(), vec![Value::Int(7)]);
    assert_eq!(db.insert("posts", vec![Value::Null, Value::from("v")]).unwrap(), vec![Value::Int(8)]);
    assert_eq!(db.count("posts").unwrap(), 3);
}

#[test]
fn update_and_delete_work_with_generated_keys() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, POSTS);
    run(&mut db, "INSERT INTO posts (title) VALUES ('a'), ('b')");
    assert_eq!(run(&mut db, "UPDATE posts SET title = 'B' WHERE id = 2").rows_affected, 1);
    assert_eq!(q(&mut db, "SELECT title FROM posts ORDER BY id"), ["a", "B"]);
    assert_eq!(run(&mut db, "DELETE FROM posts WHERE id = 1").rows_affected, 1);
    assert_eq!(q(&mut db, "SELECT COUNT(*) FROM posts"), ["1"]);
}

#[test]
fn default_now_fills_omitted_columns_only() {
    let (_d, _p, mut db) = new_db();
    run(
        &mut db,
        "CREATE TABLE logs (id INT PRIMARY KEY AUTOINCREMENT, msg TEXT, created DATETIME DEFAULT NOW())",
    );
    run(&mut db, "INSERT INTO logs (msg) VALUES ('a')");
    let r = run(&mut db, "SELECT created FROM logs WHERE id = 1");
    assert!(matches!(r.rows[0][0], Value::DateTime(t) if t > 1_600_000_000_000_000));

    run(&mut db, "INSERT INTO logs (msg, created) VALUES ('b', NULL)");
    run(&mut db, "INSERT INTO logs (msg, created) VALUES ('c', 5)");
    assert_eq!(
        q(&mut db, "SELECT created FROM logs WHERE id > 1 ORDER BY id"),
        ["NULL", "@5"]
    );

    run(&mut db, "CREATE TABLE t2 (id INT PRIMARY KEY, at DATETIME DEFAULT CURRENT_TIMESTAMP)");
    run(&mut db, "INSERT INTO t2 (id) VALUES (1)");
    let r = run(&mut db, "SELECT at FROM t2");
    assert!(matches!(r.rows[0][0], Value::DateTime(t) if t > 1_600_000_000_000_000));
}

#[test]
fn schema_rules_are_enforced_through_sql_and_the_api() {
    let (_d, _p, mut db) = new_db();
    assert!(matches!(
        db.execute("CREATE TABLE x (id INT AUTOINCREMENT, v TEXT)", &[]),
        Err(EngineError::Parse(_))
    ));
    let bad = TableSchema::new("t").column("id", DataType::Text).auto_increment().primary_key(&["id"]);
    assert!(matches!(db.create_table(bad), Err(EngineError::InvalidSchema(_))));
    let good = TableSchema::new("t").column("id", DataType::Int).auto_increment().primary_key(&["id"]);
    db.create_table(good).unwrap();
}