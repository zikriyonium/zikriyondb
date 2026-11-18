// SPDX-License-Identifier: BUSL-1.1
//! The [`Database`] API: tables, rows and transactions.
//!
//! * Without an explicit [`Database::begin`], every write is its own
//!   transaction: atomic, durable, and rolled back automatically on error.
//! * With `begin()`, several operations commit or roll back together. After
//!   an `Err` inside an explicit transaction, call [`Database::rollback`].
//! * Rows are `Vec<Value>` in schema column order. Tables without a primary
//!   key get a hidden auto-incrementing rowid, which `insert` returns and
//!   `get`/`update`/`delete` accept as `[Value::Int(rowid)]`.
//! * Table and column names are case-sensitive.

use std::ops::Bound;
use std::path::Path;

use zdb_storage::{KvRangeIter, KvTree, Store};

use crate::catalog::{Catalog, TableMeta};
use crate::error::{EngineError, Result};
use crate::keycodec::encode_key;
use crate::rowcodec::{decode_row, encode_row};
use crate::schema::TableSchema;
use crate::value::{DataType, Row, Value};
mod exec;
mod index;
mod alter;
pub mod maintenance;

#[cfg(test)]
mod autoinc_tests;

#[cfg(test)]
mod index_tests;

#[cfg(test)]
mod alter_tests;
/// An open ZikriyonDB database file.
#[derive(Debug)]
pub struct Database {
    store: Store,
    catalog: Catalog,
}

fn key_types(schema: &TableSchema) -> Vec<DataType> {
    if schema.has_rowid() {
        vec![DataType::Int]
    } else {
        schema
            .pk_indexes()
            .iter()
            .map(|&i| schema.columns[i].data_type)
            .collect()
    }
}

fn row_pk_values(schema: &TableSchema, row: &[Value]) -> Vec<Value> {
    schema
        .pk_indexes()
        .iter()
        .map(|&i| row[i].clone())
        .collect()
}

fn encode_bound(types: &[DataType], b: Bound<&[Value]>) -> Result<Bound<Vec<u8>>> {
    Ok(match b {
        Bound::Included(v) => Bound::Included(encode_key(types, v)?),
        Bound::Excluded(v) => Bound::Excluded(encode_key(types, v)?),
        Bound::Unbounded => Bound::Unbounded,
    })
}

fn as_slice_bound(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    match b {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

impl Database {
    /// Create a new database file.
    pub fn create(path: impl AsRef<Path>) -> Result<Database> {
        let mut store = Store::create(path)?;
        store.begin()?;
        let catalog = match Catalog::create(&mut store) {
            Ok(c) => c,
            Err(e) => {
                store.rollback();
                return Err(e);
            }
        };
        store.commit()?;
        Ok(Database { store, catalog })
    }

    /// Open an existing database, recovering from any crash first.
    pub fn open(path: impl AsRef<Path>) -> Result<Database> {
        let store = Store::open(path)?;
        let catalog = Catalog::open(&store)?;
        Ok(Database { store, catalog })
    }

    /// Open the database if it exists, otherwise create it.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Database> {
        if path.as_ref().exists() {
            Self::open(path)
        } else {
            Self::create(path)
        }
    }

    /// Roll back any open transaction, checkpoint, and close.
    pub fn close(self) -> Result<()> {
        Ok(self.store.close()?)
    }

    // ---- transactions ---------------------------------------------------------

    /// Start an explicit transaction.
    pub fn begin(&mut self) -> Result<()> {
        Ok(self.store.begin()?)
    }

    /// Commit the explicit transaction (atomic and durable).
    pub fn commit(&mut self) -> Result<()> {
        Ok(self.store.commit()?)
    }

    /// Discard the explicit transaction.
    pub fn rollback(&mut self) {
        self.store.rollback();
    }

    /// `true` while an explicit transaction is open.
    pub fn in_transaction(&self) -> bool {
        self.store.in_transaction()
    }

    fn with_txn<R>(&mut self, f: impl FnOnce(&mut Database) -> Result<R>) -> Result<R> {
        if self.store.in_transaction() {
            return f(self);
        }
        self.store.begin()?;
        match f(self) {
            Ok(v) => {
                self.store.commit()?;
                Ok(v)
            }
            Err(e) => {
                self.store.rollback();
                Err(e)
            }
        }
    }

    fn load_meta(&self, table: &str) -> Result<TableMeta> {
        self.catalog
            .get(&self.store, table)?
            .ok_or_else(|| EngineError::NoSuchTable(table.to_string()))
    }

    // ---- schema ---------------------------------------------------------------

    /// Create a table.
    pub fn create_table(&mut self, schema: TableSchema) -> Result<()> {
        schema.validate()?;
        self.with_txn(|db| {
            if db.catalog.get(&db.store, &schema.name)?.is_some() {
                return Err(EngineError::TableExists(schema.name.clone()));
            }
            let tree = KvTree::create(&mut db.store)?;
            let meta = TableMeta {
                schema,
                root: tree.root(),
                next_rowid: 1,
            };
            db.catalog.put(&mut db.store, &meta)
        })
    }

    /// Drop a table and free all of its pages.
    pub fn drop_table(&mut self, name: &str) -> Result<()> {
        self.with_txn(|db| {
            let meta = db.load_meta(name)?;
            db.drop_all_indexes(name)?;
            KvTree::open(meta.root).destroy(&mut db.store)?;
            db.catalog.remove(&mut db.store, name)?;
            Ok(())
        })
    }

    /// Names of all tables, sorted.
    pub fn tables(&self) -> Result<Vec<String>> {
        self.catalog.names(&self.store)
    }

    /// The schema of a table.
    pub fn schema(&self, table: &str) -> Result<TableSchema> {
        Ok(self.load_meta(table)?.schema)
    }

    // ---- rows -----------------------------------------------------------------

        /// Insert a row. Returns its primary key values (the new rowid for
    /// tables without a declared key). For an `AUTOINCREMENT` table, a NULL
    /// key is replaced by the next number, and an explicit key moves the
    /// counter forward so numbers are never handed out twice.
    pub fn insert(&mut self, table: &str, mut row: Row) -> Result<Vec<Value>> {
        self.with_txn(|db| {
            let mut meta = db.load_meta(table)?;
            let mut counter_changed = false;

            if let Some(ci) = meta.schema.auto_increment_index() {
                if ci < row.len() {
                    let current = row[ci].clone();
                    match current {
                        Value::Null => {
                            let id = meta.next_rowid;
                            meta.next_rowid = id.checked_add(1).ok_or_else(|| {
                                EngineError::Constraint("auto-increment keys are exhausted".into())
                            })?;
                            row[ci] = Value::Int(id);
                            counter_changed = true;
                        }
                        Value::Int(v) if v >= meta.next_rowid => {
                            meta.next_rowid = v.checked_add(1).ok_or_else(|| {
                                EngineError::Constraint("auto-increment keys are exhausted".into())
                            })?;
                            counter_changed = true;
                        }
                        _ => {}
                    }
                }
            }
            meta.schema.validate_row(&row)?;

            let (key, pk) = if meta.schema.has_rowid() {
                let id = meta.next_rowid;
                meta.next_rowid = id
                    .checked_add(1)
                    .ok_or_else(|| EngineError::Constraint("rowid space exhausted".into()))?;
                let pk = vec![Value::Int(id)];
                (encode_key(&[DataType::Int], &pk)?, pk)
            } else {
                let pk = row_pk_values(&meta.schema, &row);
                (encode_key(&key_types(&meta.schema), &pk)?, pk)
            };

            let tree = KvTree::open(meta.root);
            if tree.btree().get(&db.store, &key)?.is_some() {
                return Err(EngineError::DuplicateKey(table.to_string()));
            }
            let data = encode_row(&meta.schema, &row)?;
            tree.insert(&mut db.store, &key, &data)?;
            db.index_after_insert(&meta, &row, &key)?;
            if meta.schema.has_rowid() || counter_changed {
                db.catalog.put(&mut db.store, &meta)?;
            }
            Ok(pk)
        })
    }
    /// Fetch a row by its primary key, if it exists.
    pub fn get(&self, table: &str, pk: &[Value]) -> Result<Option<Row>> {
        let meta = self.load_meta(table)?;
        let key = encode_key(&key_types(&meta.schema), pk)?;
        match KvTree::open(meta.root).get(&self.store, &key)? {
            Some(bytes) => Ok(Some(decode_row(&meta.schema, &bytes)?)),
            None => Ok(None),
        }
    }

    /// Replace the row stored under `pk`. The new row may carry a different
    /// primary key (the row moves); that fails with `DuplicateKey` if the new
    /// key is taken. Returns `false` if no row had key `pk`.
    fn update_raw(&mut self, table: &str, pk: &[Value], row: Row) -> Result<bool> {
        self.with_txn(|db| {
            let meta = db.load_meta(table)?;
            let types = key_types(&meta.schema);
            let old_key = encode_key(&types, pk)?;
            let tree = KvTree::open(meta.root);
            if tree.btree().get(&db.store, &old_key)?.is_none() {
                return Ok(false);
            }
            meta.schema.validate_row(&row)?;

            let new_key = if meta.schema.has_rowid() {
                old_key.clone()
            } else {
                encode_key(&types, &row_pk_values(&meta.schema, &row))?
            };
            if new_key != old_key {
                if tree.btree().get(&db.store, &new_key)?.is_some() {
                    return Err(EngineError::DuplicateKey(table.to_string()));
                }
                tree.delete(&mut db.store, &old_key)?;
            }
            let data = encode_row(&meta.schema, &row)?;
            tree.insert(&mut db.store, &new_key, &data)?;
            Ok(true)
        })
    }

    /// Delete the row with key `pk`. Returns `false` if it did not exist.
    fn delete_raw(&mut self, table: &str, pk: &[Value]) -> Result<bool> {
        self.with_txn(|db| {
            let meta = db.load_meta(table)?;
            let key = encode_key(&key_types(&meta.schema), pk)?;
            Ok(KvTree::open(meta.root).delete(&mut db.store, &key)?)
        })
    }

    /// Iterate all rows in primary-key order.
    pub fn scan(&self, table: &str) -> Result<TableScan<'_>> {
        self.scan_range(table, Bound::Unbounded, Bound::Unbounded)
    }

    /// Iterate rows whose full primary key lies between the bounds.
    pub fn scan_range(
        &self,
        table: &str,
        start: Bound<&[Value]>,
        end: Bound<&[Value]>,
    ) -> Result<TableScan<'_>> {
        let meta = self.load_meta(table)?;
        let types = key_types(&meta.schema);
        let start = encode_bound(&types, start)?;
        let end = encode_bound(&types, end)?;
        let inner = KvTree::open(meta.root).range(
            &self.store,
            as_slice_bound(&start),
            as_slice_bound(&end),
        )?;
        Ok(TableScan {
            schema: meta.schema,
            inner,
        })
    }

    /// Number of rows in a table.
    pub fn count(&self, table: &str) -> Result<u64> {
        let meta = self.load_meta(table)?;
        let mut n = 0u64;
        for item in KvTree::open(meta.root)
            .btree()
            .range(&self.store, Bound::Unbounded, Bound::Unbounded)?
        {
            item?;
            n += 1;
        }
        Ok(n)
    }
}

/// Iterator over table rows, in primary-key order.
pub struct TableScan<'a> {
    schema: TableSchema,
    inner: KvRangeIter<'a>,
}

impl Iterator for TableScan<'_> {
    type Item = Result<Row>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.inner.next()? {
            Ok((_, bytes)) => Some(decode_row(&self.schema, &bytes)),
            Err(e) => Some(Err(e.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    fn new_db() -> (tempfile::TempDir, PathBuf, Database) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("db.zdb");
        let db = Database::create(&p).unwrap();
        (d, p, db)
    }

    fn users() -> TableSchema {
        TableSchema::new("users")
            .column("id", DataType::Int)
            .column("name", DataType::Text)
            .not_null()
            .column("bio", DataType::Text)
            .primary_key(&["id"])
    }

    fn user(id: i64, name: &str, bio: Option<&str>) -> Row {
        vec![
            Value::Int(id),
            Value::from(name),
            bio.map_or(Value::Null, Value::from),
        ]
    }

    fn rows(db: &Database, table: &str) -> Result<Vec<Row>> {
        db.scan(table)?.collect()
    }

    #[test]
    fn basic_crud_and_persistence() -> Result<()> {
        let (_d, p, mut db) = new_db();
        db.create_table(users())?;
        assert!(matches!(
            db.create_table(users()),
            Err(EngineError::TableExists(_))
        ));
        assert_eq!(db.tables()?, vec!["users".to_string()]);

        assert_eq!(db.insert("users", user(2, "Bilal", None))?, vec![Value::Int(2)]);
        db.insert("users", user(1, "Arman", Some("founder")))?;
        assert!(matches!(
            db.insert("users", user(1, "X", None)),
            Err(EngineError::DuplicateKey(_))
        ));

        assert_eq!(
            db.get("users", &[Value::Int(1)])?,
            Some(user(1, "Arman", Some("founder")))
        );
        assert_eq!(db.get("users", &[Value::Int(9)])?, None);
        assert_eq!(
            rows(&db, "users")?,
            vec![user(1, "Arman", Some("founder")), user(2, "Bilal", None)]
        );
        assert_eq!(db.count("users")?, 2);

        assert!(db.delete("users", &[Value::Int(2)])?);
        assert!(!db.delete("users", &[Value::Int(2)])?);
        drop(db); // crash without close

        let db = Database::open(&p)?;
        assert_eq!(db.count("users")?, 1);
        assert_eq!(db.schema("users")?, users());
        assert!(matches!(
            db.get("nope", &[Value::Int(1)]),
            Err(EngineError::NoSuchTable(_))
        ));
        db.close()?;
        Ok(())
    }

    #[test]
    fn composite_primary_key_orders_correctly() -> Result<()> {
        let (_d, _p, mut db) = new_db();
        db.create_table(
            TableSchema::new("events")
                .column("user", DataType::Text)
                .column("ts", DataType::DateTime)
                .column("kind", DataType::Text)
                .primary_key(&["user", "ts"]),
        )?;
        let ev = |u: &str, ts: i64| vec![Value::from(u), Value::DateTime(ts), Value::from("x")];
        db.begin()?;
        for (u, ts) in [("bob", 100), ("alice", 200), ("alice", -50), ("alice", 100), ("bob", -1)] {
            db.insert("events", ev(u, ts))?;
        }
        db.commit()?;

        let order: Vec<(String, i64)> = rows(&db, "events")?
            .into_iter()
            .map(|r| match (&r[0], &r[1]) {
                (Value::Text(u), Value::DateTime(t)) => (u.clone(), *t),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            order,
            vec![
                ("alice".to_string(), -50),
                ("alice".to_string(), 100),
                ("alice".to_string(), 200),
                ("bob".to_string(), -1),
                ("bob".to_string(), 100),
            ]
        );
        assert_eq!(
            db.get("events", &[Value::from("alice"), Value::DateTime(100)])?,
            Some(ev("alice", 100))
        );

        let lo = [Value::from("alice"), Value::DateTime(100)];
        let hi = [Value::from("bob"), Value::DateTime(-1)];
        let part: Vec<Row> = db
            .scan_range("events", Bound::Included(&lo[..]), Bound::Excluded(&hi[..]))?
            .collect::<Result<_>>()?;
        assert_eq!(part, vec![ev("alice", 100), ev("alice", 200)]);
        Ok(())
    }

    #[test]
    fn tables_without_a_key_get_a_rowid_that_is_never_reused() -> Result<()> {
        let (_d, p, mut db) = new_db();
        db.create_table(TableSchema::new("logs").column("msg", DataType::Text))?;
        let msg = |s: &str| vec![Value::from(s)];
        assert_eq!(db.insert("logs", msg("a"))?, vec![Value::Int(1)]);
        assert_eq!(db.insert("logs", msg("b"))?, vec![Value::Int(2)]);
        assert_eq!(db.insert("logs", msg("c"))?, vec![Value::Int(3)]);
        assert!(db.delete("logs", &[Value::Int(2)])?);
        assert_eq!(db.insert("logs", msg("d"))?, vec![Value::Int(4)]);
        drop(db);

        let mut db = Database::open(&p)?;
        assert_eq!(db.insert("logs", msg("e"))?, vec![Value::Int(5)]);
        assert_eq!(db.get("logs", &[Value::Int(3)])?, Some(msg("c")));
        assert_eq!(db.get("logs", &[Value::Int(2)])?, None);
        assert_eq!(
            rows(&db, "logs")?,
            vec![msg("a"), msg("c"), msg("d"), msg("e")]
        );
        assert!(db.update("logs", &[Value::Int(3)], msg("C!"))?);
        assert_eq!(db.get("logs", &[Value::Int(3)])?, Some(msg("C!")));
        Ok(())
    }

    #[test]
    fn update_can_move_a_row_to_a_new_key() -> Result<()> {
        let (_d, _p, mut db) = new_db();
        db.create_table(users())?;
        db.insert("users", user(1, "A", None))?;
        db.insert("users", user(2, "B", None))?;

        assert!(db.update("users", &[Value::Int(1)], user(1, "A2", Some("hi")))?);
        assert_eq!(db.get("users", &[Value::Int(1)])?, Some(user(1, "A2", Some("hi"))));

        assert!(db.update("users", &[Value::Int(1)], user(10, "A3", None))?);
        assert_eq!(db.get("users", &[Value::Int(1)])?, None);
        assert_eq!(db.get("users", &[Value::Int(10)])?, Some(user(10, "A3", None)));

        // Moving onto an existing key fails and changes nothing.
        assert!(matches!(
            db.update("users", &[Value::Int(10)], user(2, "C", None)),
            Err(EngineError::DuplicateKey(_))
        ));
        assert_eq!(db.get("users", &[Value::Int(10)])?, Some(user(10, "A3", None)));
        assert_eq!(db.get("users", &[Value::Int(2)])?, Some(user(2, "B", None)));

        assert!(!db.update("users", &[Value::Int(404)], user(404, "Z", None))?);
        Ok(())
    }

    #[test]
    fn explicit_transactions_commit_or_roll_back_together() -> Result<()> {
        let (_d, p, mut db) = new_db();
        db.create_table(users())?;

        db.begin()?;
        db.insert("users", user(1, "A", None))?;
        db.insert("users", user(2, "B", None))?;
        assert_eq!(db.count("users")?, 2, "a transaction sees its own writes");
        db.rollback();
        assert_eq!(db.count("users")?, 0);

        db.begin()?;
        db.insert("users", user(1, "A", None))?;
        db.insert("users", user(2, "B", None))?;
        db.commit()?;
        drop(db);

        let db = Database::open(&p)?;
        assert_eq!(db.count("users")?, 2);
        Ok(())
    }

    #[test]
    fn a_failed_auto_commit_write_changes_nothing() -> Result<()> {
        let (_d, _p, mut db) = new_db();
        db.create_table(users())?;
        db.insert("users", user(1, "A", None))?;
        assert!(db
            .insert("users", vec![Value::Int(2), Value::Null, Value::Null])
            .is_err());
        assert!(!db.in_transaction());
        assert_eq!(db.count("users")?, 1);
        Ok(())
    }

    #[test]
    fn invalid_rows_are_rejected() -> Result<()> {
        let (_d, _p, mut db) = new_db();
        db.create_table(users())?;
        db.create_table(
            TableSchema::new("m")
                .column("id", DataType::Int)
                .column("x", DataType::Real)
                .column("j", DataType::Json)
                .primary_key(&["id"]),
        )?;

        assert!(matches!(
            db.insert("users", vec![Value::Int(1)]),
            Err(EngineError::InvalidArgument(_))
        ));
        assert!(matches!(
            db.insert("users", vec![Value::from("x"), Value::from("n"), Value::Null]),
            Err(EngineError::TypeMismatch(_))
        ));
        assert!(matches!(
            db.insert("users", vec![Value::Int(1), Value::Null, Value::Null]),
            Err(EngineError::Constraint(_))
        ));
        assert!(matches!(
            db.insert("users", vec![Value::Null, Value::from("n"), Value::Null]),
            Err(EngineError::Constraint(_))
        ));
        assert!(matches!(
            db.insert("m", vec![Value::Int(1), Value::Real(f64::NAN), Value::Null]),
            Err(EngineError::Constraint(_))
        ));
        assert!(matches!(
            db.insert("m", vec![Value::Int(1), Value::Null, Value::Json("{".into())]),
            Err(EngineError::TypeMismatch(_))
        ));
        db.insert(
            "m",
            vec![Value::Int(1), Value::Real(1.5), Value::Json("{\"ok\":true}".into())],
        )?;
        assert_eq!(db.count("users")?, 0);
        assert_eq!(db.count("m")?, 1);
        Ok(())
    }

    #[test]
    fn large_text_and_blob_values_roundtrip() -> Result<()> {
        let (_d, p, mut db) = new_db();
        db.create_table(
            TableSchema::new("docs")
                .column("id", DataType::Int)
                .column("body", DataType::Text)
                .column("data", DataType::Blob)
                .primary_key(&["id"]),
        )?;
        let body = "z".repeat(100_000);
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let row = vec![Value::Int(1), Value::Text(body), Value::Blob(data)];
        db.insert("docs", row.clone())?;
        assert_eq!(db.get("docs", &[Value::Int(1)])?, Some(row.clone()));
        drop(db);
        let db = Database::open(&p)?;
        assert_eq!(db.get("docs", &[Value::Int(1)])?, Some(row));
        Ok(())
    }

    #[test]
    fn drop_table_frees_every_page() -> Result<()> {
        let (_d, _p, mut db) = new_db();
        db.create_table(users())?;
        db.create_table(
            TableSchema::new("docs")
                .column("id", DataType::Int)
                .column("data", DataType::Blob)
                .primary_key(&["id"]),
        )?;
        db.begin()?;
        for i in 0..300 {
            db.insert("users", user(i, "someone", Some("a bio")))?;
        }
        for i in 0..10 {
            db.insert("docs", vec![Value::Int(i), Value::Blob(vec![i as u8; 200_000])])?;
        }
        db.commit()?;

        db.drop_table("docs")?;
        assert_eq!(db.tables()?, vec!["users".to_string()]);
        assert!(matches!(
            db.get("docs", &[Value::Int(1)]),
            Err(EngineError::NoSuchTable(_))
        ));
        db.drop_table("users")?;
        assert!(db.tables()?.is_empty());
        assert_eq!(
            db.store.page_count() - 1 - db.store.free_count(),
            1,
            "only the catalog root page may remain"
        );
        assert!(matches!(
            db.drop_table("users"),
            Err(EngineError::NoSuchTable(_))
        ));
        Ok(())
    }

    #[test]
    fn model_based_random_operations() -> Result<()> {
        let (_d, p, mut db) = new_db();
        db.create_table(
            TableSchema::new("kv")
                .column("id", DataType::Int)
                .column("v", DataType::Text)
                .primary_key(&["id"]),
        )?;
        let mut model: BTreeMap<i64, Option<String>> = BTreeMap::new();
        let mut rng = Rng(0xC0FF_EE00_1234_5678);
        let to_row = |id: i64, v: &Option<String>| -> Row {
            vec![Value::Int(id), v.clone().map_or(Value::Null, Value::Text)]
        };

        for _ in 0..12 {
            db.begin()?;
            for _ in 0..250 {
                let id = (rng.next() % 300) as i64;
                let v = if rng.next().is_multiple_of(4) {
                    None
                } else {
                    Some(format!("val-{}", rng.next() % 100_000))
                };
                match rng.next() % 10 {
                    0..=3 => {
    let r = db.insert("kv", to_row(id, &v));
    match model.entry(id) {
        std::collections::btree_map::Entry::Vacant(e) => {
            r?;
            e.insert(v);
        }
        std::collections::btree_map::Entry::Occupied(_) => {
            assert!(matches!(r, Err(EngineError::DuplicateKey(_))));
        }
    }
}
                    4..=5 => {
                        let ok = db.update("kv", &[Value::Int(id)], to_row(id, &v))?;
                        assert_eq!(ok, model.contains_key(&id));
                        if ok {
                            model.insert(id, v);
                        }
                    }
                    6..=7 => {
                        let ok = db.delete("kv", &[Value::Int(id)])?;
                        assert_eq!(ok, model.remove(&id).is_some());
                    }
                    _ => {
                        let got = db.get("kv", &[Value::Int(id)])?;
                        assert_eq!(got, model.get(&id).map(|v| to_row(id, v)));
                    }
                }
            }
            db.commit()?;
        }

        let want: Vec<Row> = model.iter().map(|(id, v)| to_row(*id, v)).collect();
        assert_eq!(rows(&db, "kv")?, want);
        assert_eq!(db.count("kv")?, want.len() as u64);
        drop(db);
        let db = Database::open(&p)?;
        assert_eq!(rows(&db, "kv")?, want);
        Ok(())
    }
}