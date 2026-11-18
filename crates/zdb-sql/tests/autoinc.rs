// SPDX-License-Identifier: BUSL-1.1
//! Tests for AUTOINCREMENT and DEFAULT NOW() in the SQL parser.
use zdb_sql::{parse, CreateTable, Statement};

fn create(sql: &str) -> CreateTable {
    match parse(sql).unwrap().statement {
        Statement::CreateTable(c) => c,
        other => panic!("not CREATE TABLE: {other:?}"),
    }
}

#[test]
fn autoincrement_forms() {
    let c = create("CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, n TEXT)");
    assert!(c.columns[0].autoincrement && !c.columns[1].autoincrement);
    assert_eq!(c.primary_key, vec!["id".to_string()]);

    let c = create("CREATE TABLE t (id INTEGER AUTO_INCREMENT, n TEXT, PRIMARY KEY (id))");
    assert!(c.columns[0].autoincrement);
    assert_eq!(c.primary_key, vec!["id".to_string()]);

    let c = create("create table t (id int primary key autoincrement)");
    assert!(c.columns[0].autoincrement);
}

#[test]
fn autoincrement_rules() {
    for bad in [
        "CREATE TABLE t (id TEXT PRIMARY KEY AUTOINCREMENT)",
        "CREATE TABLE t (id INT AUTOINCREMENT, n TEXT)",
        "CREATE TABLE t (a INT AUTOINCREMENT, b INT, PRIMARY KEY (a, b))",
        "CREATE TABLE t (a INT, c INT AUTOINCREMENT, PRIMARY KEY (a))",
    ] {
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}

#[test]
fn default_now_forms() {
    for ok in [
        "CREATE TABLE t (at DATETIME DEFAULT NOW())",
        "CREATE TABLE t (at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)",
        "CREATE TABLE t (at DATETIME DEFAULT now ( ))",
    ] {
        let c = create(ok);
        assert!(c.columns[0].default_now, "{ok}");
        assert!(c.columns[0].default.is_none());
    }
    for bad in [
        "CREATE TABLE t (n INT DEFAULT NOW())",
        "CREATE TABLE t (at DATETIME DEFAULT 5 DEFAULT NOW())",
        "CREATE TABLE t (at DATETIME DEFAULT NOW() DEFAULT 5)",
        "CREATE TABLE t (at DATETIME DEFAULT NOW(1))",
    ] {
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}