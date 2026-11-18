// SPDX-License-Identifier: BUSL-1.1
//! Tests for add / rename / drop column and rename table.

use std::path::PathBuf;

use super::*;
use crate::result::QueryResult;
use crate::schema::Column;
use crate::value::{DataType, Value};

fn new_db() -> (tempfile::TempDir, PathBuf, Database) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("alter.zdb");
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

fn col(name: &str, ty: DataType, nullable: bool, default: Option<Value>) -> Column {
    Column { name: name.into(), data_type: ty, nullable, default, auto_increment: false, default_now: false }
}

#[test]
fn added_columns_read_their_default_in_old_rows() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, name TEXT)");
    run(&mut db, "INSERT INTO t (name) VALUES ('a'), ('b')");
    db.add_column("t", col("note", DataType::Text, true, None)).unwrap();
    db.add_column("t", col("kind", DataType::Text, false, Some(Value::Text("x".into())))).unwrap();
    assert_eq!(q(&mut db, "SELECT name, note, kind FROM t ORDER BY id"), ["a|NULL|x", "b|NULL|x"]);
    run(&mut db, "INSERT INTO t (name, note) VALUES ('c', 'hi')");
    assert_eq!(q(&mut db, "SELECT note, kind FROM t WHERE name = 'c'"), ["hi|x"]);
    run(&mut db, "UPDATE t SET note = 'n' WHERE name = 'a'");
    assert_eq!(q(&mut db, "SELECT name, note, kind FROM t WHERE id = 1"), ["a|n|x"]);
    db.check().unwrap();
}

#[test]
fn add_column_rules() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, name TEXT)");
    run(&mut db, "INSERT INTO t (name) VALUES ('a')");
    assert!(db.add_column("t", col("req", DataType::Int, false, None)).is_err(), "NOT NULL without default on a filled table");
    db.add_column("t", col("req2", DataType::Int, false, Some(Value::Int(7)))).unwrap();
    assert_eq!(q(&mut db, "SELECT req2 FROM t"), ["7"]);

    run(&mut db, "CREATE TABLE e (id INT PRIMARY KEY)");
    db.add_column("e", col("req", DataType::Int, false, None)).unwrap(); // empty table: fine

    assert!(db.add_column("t", col("name", DataType::Text, true, None)).is_err(), "duplicate name");
    assert!(matches!(
        db.add_column("t", col("bad name", DataType::Text, true, None)),
        Err(EngineError::InvalidSchema(_))
    ));
    let mut auto = col("n", DataType::Int, true, None);
    auto.auto_increment = true;
    assert!(db.add_column("t", auto).is_err());
    let mut now_on_text = col("n2", DataType::Text, true, None);
    now_on_text.default_now = true;
    assert!(db.add_column("t", now_on_text).is_err());
    assert!(matches!(
        db.add_column("nope", col("x", DataType::Int, true, None)),
        Err(EngineError::NoSuchTable(_))
    ));

    let mut created = col("created", DataType::DateTime, true, None);
    created.default_now = true;
    db.add_column("t", created).unwrap();
    run(&mut db, "INSERT INTO t (name) VALUES ('b')");
    assert_eq!(q(&mut db, "SELECT created FROM t WHERE name = 'a'"), ["NULL"]);
    let r = run(&mut db, "SELECT created FROM t WHERE name = 'b'");
    assert!(matches!(r.rows[0][0], Value::DateTime(t) if t > 1_600_000_000_000_000));
    db.check().unwrap();
}

#[test]
fn renaming_a_table_keeps_its_rows_and_indexes() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE users (id INT PRIMARY KEY AUTOINCREMENT, email TEXT)");
    run(&mut db, "INSERT INTO users (email) VALUES ('a@x.com'), ('b@x.com')");
    run(&mut db, "CREATE UNIQUE INDEX users_email ON users (email)");

    db.rename_table("users", "clients").unwrap();
    assert_eq!(q(&mut db, "SELECT email FROM clients WHERE email = 'b@x.com'"), ["b@x.com"]);
    assert!(matches!(db.execute("SELECT * FROM users", &[]), Err(EngineError::NoSuchTable(_))));
    assert!(matches!(
        db.execute("INSERT INTO clients (email) VALUES ('a@x.com')", &[]),
        Err(EngineError::Constraint(_))
    ));
    assert_eq!(db.indexes("clients").unwrap().len(), 1);
    assert!(db.indexes("users").is_err());
    assert_eq!(db.check_indexes().unwrap(), 2);
    assert_eq!(run(&mut db, "INSERT INTO clients (email) VALUES ('c@x.com')").last_insert_id, Some(3));

    run(&mut db, "CREATE TABLE other (id INT PRIMARY KEY)");
    assert!(matches!(db.rename_table("clients", "other"), Err(EngineError::TableExists(_))));
    assert!(db.rename_table("clients", "bad name").is_err());
    assert!(matches!(db.rename_table("ghost", "x"), Err(EngineError::NoSuchTable(_))));
    db.rename_table("clients", "clients").unwrap();

    run(&mut db, "DROP TABLE clients");
    run(&mut db, "CREATE TABLE z (id INT PRIMARY KEY, email TEXT)");
    run(&mut db, "CREATE INDEX users_email ON z (email)"); // the index name was released
    db.check().unwrap();
}

#[test]
fn renaming_a_column_updates_keys_and_indexes() {
    let (_d, _p, mut db) = new_db();
    run(&mut db, "CREATE TABLE t (id INT PRIMARY KEY, full_name TEXT, tag TEXT)");
    run(&mut db, "INSERT INTO t VALUES (1, 'A', 'x'), (2, 'B', 'y')");
    run(&mut db, "CREATE INDEX t_name ON t (full_name)");
    db.rename_column("t", "full_name", "name").unwrap();
    db.rename_column("t", "id", "uid").unwrap();
    assert_eq!(q(&mut db, "SELECT uid, name FROM t WHERE name = 'B'"), ["2|B"]);
    assert_eq!(q(&mut db, "SELECT name FROM t WHERE uid = 1"), ["A"]);
    assert!(db.execute("SELECT full_name FROM t", &[]).is_err());
    assert_eq!(db.indexes("t").unwrap()[0].columns, ["name"]);

    run(&mut db, "INSERT INTO t VALUES (3, 'C', 'z')");
    run(&mut db, "UPDATE t SET name = 'CC' WHERE uid = 3");
    assert_eq!(q(&mut db, "SELECT uid FROM t WHERE name = 'CC'"), ["3"]);

    assert!(db.rename_column("t", "name", "tag").is_err(), "name taken");
    assert!(db.rename_column("t", "ghost", "x").is_err());
    assert!(db.rename_column("t", "name", "bad name").is_err());
    db.check().unwrap();
}

#[test]
fn dropping_a_column_rewrites_every_row() {
    let (_d, p, mut db) = new_db();
    run(&mut db, "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, a INT, b TEXT, c TEXT)");
    db.begin().unwrap();
    for i in 0..4500i64 {
        db.insert(
            "t",
            vec![Value::Null, Value::Int(i), Value::Text(format!("b{i}")), Value::Text(format!("c{i}"))],
        )
        .unwrap();
    }
    db.commit().unwrap();

    db.drop_column("t", "b").unwrap();
    let sum = (4499u64 * 4500 / 2).to_string();
    for round in 0..2 {
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM t"), ["4500"]);
        assert_eq!(q(&mut db, "SELECT a, c FROM t WHERE id = 1"), ["0|c0"]);
        assert_eq!(q(&mut db, "SELECT a, c FROM t WHERE id = 4500"), ["4499|c4499"]);
        assert_eq!(q(&mut db, "SELECT SUM(a) FROM t"), [sum.as_str()]);
        assert!(db.execute("SELECT b FROM t", &[]).is_err());
        db.check().unwrap();
        if round == 0 {
            drop(db);
            db = Database::open(&p).unwrap(); // the change survives a restart
        }
    }

    run(&mut db, "CREATE INDEX t_c ON t (c)");
    assert!(db.drop_column("t", "c").is_err(), "used by an index");
    run(&mut db, "DROP INDEX t_c");
    db.drop_column("t", "c").unwrap();
    assert!(db.drop_column("t", "id").is_err(), "primary key");
    assert!(db.drop_column("t", "ghost").is_err());
    run(&mut db, "CREATE TABLE one (id INT PRIMARY KEY)");
    assert!(db.drop_column("one", "id").is_err());
    db.check().unwrap();
}
