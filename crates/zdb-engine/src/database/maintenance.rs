// SPDX-License-Identifier: BUSL-1.1
//! Maintenance: consistent backups and integrity checks.

use std::fs;
use std::path::{Path, PathBuf};

use zdb_storage::{KvTree, Pager, StorageError, PAGE_SIZE};

use crate::error::{EngineError, Result};

use super::Database;

/// What a backup produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    /// Where the snapshot was written.
    pub path: PathBuf,
    /// Size of the snapshot in bytes.
    pub bytes: u64,
    /// Number of pages in the snapshot.
    pub pages: u64,
}

/// Result of [`Database::check`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckReport {
    /// Tables examined.
    pub tables: usize,
    /// Rows read (every row is decoded; overflow values are followed).
    pub rows: u64,
    /// B+Tree pages used by the tables.
    pub tree_pages: u64,
    /// Pages in the whole database file.
    pub total_pages: u64,
    /// Pages on the free list.
    pub free_pages: u64,
}

fn io_err(e: std::io::Error) -> EngineError {
    EngineError::Storage(StorageError::Io(e))
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn copy_and_verify(src: &Path, tmp: &Path) -> Result<(u64, u64)> {
    fs::copy(src, tmp).map_err(io_err)?;
    fs::OpenOptions::new()
        .write(true)
        .open(tmp)
        .and_then(|f| f.sync_all())
        .map_err(io_err)?;
    let pages = Pager::open(tmp)?.page_count();
    let bytes = fs::metadata(tmp).map_err(io_err)?.len();
    if bytes < pages * PAGE_SIZE as u64 {
        return Err(EngineError::Corrupt(
            "the copy is shorter than its header claims".into(),
        ));
    }
    Ok((bytes, pages))
}

impl Database {
    /// Path of the database file.
    pub fn path(&self) -> PathBuf {
        self.store.path()
    }

    /// Write a consistent snapshot of the database to `dest`.
    ///
    /// The WAL is folded into the main file first, so the copy is a complete
    /// database on its own. The copy is written under a temporary name,
    /// verified, and only then renamed to `dest`. Fails if `dest` exists or
    /// a transaction is open.
    pub fn backup_to(&mut self, dest: &Path) -> Result<BackupInfo> {
        if self.store.in_transaction() {
            return Err(EngineError::Sql(
                "cannot back up while a transaction is open".into(),
            ));
        }
        if dest.exists() {
            return Err(EngineError::Sql(format!("{} already exists", dest.display())));
        }
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(io_err)?;
            }
        }
        self.store.checkpoint()?;

        let tmp = with_suffix(dest, ".partial");
        match copy_and_verify(&self.store.path(), &tmp) {
            Ok((bytes, pages)) => {
                fs::rename(&tmp, dest).map_err(io_err)?;
                Ok(BackupInfo {
                    path: dest.to_path_buf(),
                    bytes,
                    pages,
                })
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// Verify the whole database: every table's B+Tree structure, and every
    /// row (decoded, with overflow chains followed). Any damage is an error.
    pub fn check(&self) -> Result<CheckReport> {
        let mut report = CheckReport::default();
        for name in self.tables()? {
            let meta = self.load_meta(&name)?;
            let stats = KvTree::open(meta.root).verify(&self.store)?;
            report.tree_pages += stats.leaf_pages + stats.internal_pages;

            let mut rows = 0u64;
            for row in self.scan(&name)? {
                row?;
                rows += 1;
            }
            if rows != stats.entries {
                return Err(EngineError::Corrupt(format!(
                    "table '{name}': a scan found {rows} rows but the tree holds {}",
                    stats.entries
                )));
            }
            report.rows += rows;
            report.tables += 1;
        }
        self.check_indexes()?;
        report.total_pages = self.store.page_count();
        report.free_pages = self.store.free_count();
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Value;
    use std::io::{Seek, SeekFrom, Write};

    fn new_db() -> (tempfile::TempDir, PathBuf, Database) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("m.zdb");
        let db = Database::create(&p).unwrap();
        (d, p, db)
    }

    fn count(db: &mut Database, table: &str) -> Value {
        db.execute(&format!("SELECT COUNT(*) FROM {table}"), &[]).unwrap().rows[0][0].clone()
    }

    #[test]
    fn a_backup_is_a_complete_independent_copy() {
        let (d, _p, mut db) = new_db();
        db.execute("CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, v TEXT)", &[]).unwrap();
        db.execute("INSERT INTO t (v) VALUES ('one'), ('two')", &[]).unwrap();

        let dest = d.path().join("nested").join("snap.zdb");
        let info = db.backup_to(&dest).unwrap();
        assert_eq!(info.path, dest);
        assert!(info.bytes >= info.pages * PAGE_SIZE as u64);
        assert!(!with_suffix(&dest, ".partial").exists(), "no temporary file is left behind");

        // The live database keeps working, and the copy keeps the old state.
        db.execute("INSERT INTO t (v) VALUES ('three')", &[]).unwrap();
        let mut copy = Database::open(&dest).unwrap();
        assert_eq!(count(&mut copy, "t"), Value::Int(2));
        copy.close().unwrap();
        assert_eq!(count(&mut db, "t"), Value::Int(3));
    }

    #[test]
    fn backups_refuse_to_overwrite_or_run_inside_a_transaction() {
        let (d, _p, mut db) = new_db();
        let dest = d.path().join("snap.zdb");
        db.backup_to(&dest).unwrap();
        assert!(db.backup_to(&dest).is_err(), "an existing file is never overwritten");

        db.begin().unwrap();
        let other = d.path().join("other.zdb");
        assert!(db.backup_to(&other).is_err());
        db.rollback();
        assert!(!other.exists());
    }

    #[test]
    fn check_reads_everything() {
        let (_d, p, mut db) = new_db();
        db.execute("CREATE TABLE a (id INT PRIMARY KEY, v TEXT)", &[]).unwrap();
        db.execute("CREATE TABLE b (id INT PRIMARY KEY, data BLOB)", &[]).unwrap();
        db.begin().unwrap();
        for i in 0..300 {
            db.insert("a", vec![Value::Int(i), Value::from("row")]).unwrap();
        }
        db.insert("b", vec![Value::Int(1), Value::Blob(vec![7u8; 100_000])]).unwrap();
        db.commit().unwrap();

        let r = db.check().unwrap();
        assert_eq!((r.tables, r.rows), (2, 301));
        assert!(r.tree_pages >= 2 && r.total_pages >= r.tree_pages);
        assert_eq!(db.path(), p);
    }

    #[test]
    fn check_detects_damage_inside_an_overflow_value() {
        let (_d, p, mut db) = new_db();
        db.execute("CREATE TABLE b (id INT PRIMARY KEY, data BLOB)", &[]).unwrap();
        db.insert("b", vec![Value::Int(1), Value::Blob(vec![7u8; 100_000])]).unwrap();
        db.close().unwrap();

        // pages: 0 header, 1 catalog, 2 table root, 3.. the blob's overflow chain
        {
            let mut f = fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(5 * PAGE_SIZE as u64 + 100)).unwrap();
            f.write_all(&[0xFF]).unwrap();
            f.sync_all().unwrap();
        }
        let db = Database::open(&p).unwrap();
        let err = db.check().unwrap_err();
        assert!(matches!(err, EngineError::Storage(_)), "{err:?}");
    }
}