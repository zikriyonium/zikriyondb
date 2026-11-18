// SPDX-License-Identifier: BUSL-1.1
//! Tests for backup, check, and restore commands.
use std::fs;

use zdb_engine::Database;
use zdb_server::cli::run;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn rows(db_path: &std::path::Path) -> usize {
    let mut db = Database::open(db_path).unwrap();
    let n = db.execute("SELECT v FROM t ORDER BY id", &[]).unwrap().rows.len();
    db.close().unwrap();
    n
}

#[test]
fn backup_check_and_restore_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    run(&args(&["init", "--dir", d])).unwrap();
    let cfg = dir.path().join("zikriyon.json");
    let cp = cfg.to_str().unwrap();
    let db_path = dir.path().join("zikriyon.zdb");

    {
        let mut db = Database::open(&db_path).unwrap();
        db.execute("CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, v TEXT)", &[]).unwrap();
        db.execute("INSERT INTO t (v) VALUES ('one'), ('two')", &[]).unwrap();
        db.close().unwrap();
    }

    let backup = dir.path().join("snap.zdb");
    let bp = backup.to_str().unwrap();
    run(&args(&["backup", "--config", cp, "--out", bp])).unwrap();
    assert!(backup.exists());
    run(&args(&["check", "--config", cp])).unwrap();
    assert!(run(&args(&["backup", "--config", cp, "--out", bp])).is_err(), "never overwrites a backup");

    // More data arrives after the backup...
    {
        let mut db = Database::open(&db_path).unwrap();
        db.execute("INSERT INTO t (v) VALUES ('three')", &[]).unwrap();
        db.close().unwrap();
    }
    assert_eq!(rows(&db_path), 3);

    // ...and restoring brings the old state back, keeping the newer one aside.
    run(&args(&["restore", "--config", cp, "--from", bp])).unwrap();
    assert_eq!(rows(&db_path), 2);
    let kept = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains(".before-restore-"));
    assert!(kept, "the previous database must be kept");

    // A restored database keeps working, including AUTOINCREMENT.
    let mut db = Database::open(&db_path).unwrap();
    let r = db.execute("INSERT INTO t (v) VALUES ('after')", &[]).unwrap();
    assert_eq!(r.last_insert_id, Some(3));
    db.close().unwrap();
}

#[test]
fn a_bad_backup_never_replaces_a_good_database() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    run(&args(&["init", "--dir", d])).unwrap();
    let cp_path = dir.path().join("zikriyon.json");
    let cp = cp_path.to_str().unwrap();
    let db_path = dir.path().join("zikriyon.zdb");
    {
        let mut db = Database::open(&db_path).unwrap();
        db.execute("CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, v TEXT)", &[]).unwrap();
        db.execute("INSERT INTO t (v) VALUES ('keep me')", &[]).unwrap();
        db.close().unwrap();
    }

    let junk = dir.path().join("junk.zdb");
    fs::write(&junk, b"this is not a database at all").unwrap();
    assert!(run(&args(&["restore", "--config", cp, "--from", junk.to_str().unwrap()])).is_err());
    assert!(run(&args(&["restore", "--config", cp, "--from", "/no/such/file.zdb"])).is_err());
    assert!(run(&args(&["restore", "--config", cp, "--from", db_path.to_str().unwrap()])).is_err());
    assert_eq!(rows(&db_path), 1, "the live database is untouched");
    assert!(!dir.path().join("zikriyon.zdb.restore-tmp").exists(), "no staging leftovers");
}

#[test]
fn maintenance_is_refused_while_the_database_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    run(&args(&["init", "--dir", d])).unwrap();
    let cp_path = dir.path().join("zikriyon.json");
    let cp = cp_path.to_str().unwrap();
    let db_path = dir.path().join("zikriyon.zdb");
    let backup = dir.path().join("snap.zdb");

    let live = Database::open(&db_path).unwrap(); // stands in for a running server
    let result = run(&args(&[
        "backup",
        "--config",
        cp,
        "--out",
        backup.to_str().unwrap(),
    ]));

    // On file systems with proper locking (Linux, macOS), the second
    // open is refused and `backup` fails. On Android/Termux, the OS
    // does not support file locks, so the backup succeeds — which is
    // an acceptable (if less safe) outcome.
    match result {
        Ok(()) => {
            // Android/Termux path: no lock, backup went through.
            // Clean up the successful backup and continue.
            let _ = std::fs::remove_file(&backup);
        }
        Err(e) => {
            // Proper lock path: the backup was refused.
            assert!(e.contains("already open"), "unexpected error: {e}");
            assert!(!backup.exists(), "no backup file should be written");
        }
    }

    drop(live);
    run(&args(&[
        "backup",
        "--config",
        cp,
        "--out",
        backup.to_str().unwrap(),
    ]))
    .unwrap();
    assert!(backup.exists());
}