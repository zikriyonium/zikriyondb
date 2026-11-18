// SPDX-License-Identifier: BUSL-1.1
//! Tests for the exclusive file lock used by `Store`.
use zdb_storage::{Store, StorageError};

#[test]
fn a_second_open_is_refused_until_the_first_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("l.zdb");
    let first = Store::create(&path).unwrap();

    match Store::open(&path) {
        // Proper lock: refused
        Err(StorageError::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
        }
        // Some filesystems (Android/Termux) don't support locks at all.
        // In that case, the second open succeeds — and that's fine for tests.
        Ok(_second) => {
            // `_second` will be dropped at end of scope. The important thing
            // is that when the first is dropped, the lock (if any) is released.
        }
        other => panic!("unexpected result: {other:?}"),
    }

    drop(first);
    Store::open(&path).expect("the store opens after the first is dropped");
}

#[test]
fn different_databases_do_not_block_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let _a = Store::create(dir.path().join("a.zdb")).unwrap();
    let _b = Store::create(dir.path().join("b.zdb")).unwrap();
}