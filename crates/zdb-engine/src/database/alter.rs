// SPDX-License-Identifier: BUSL-1.1
//! Changing a table after it was created: add a column, rename a table or a
//! column, drop a column. Changing a column's *type* is not supported.
//!
//! Adding a column rewrites no row: rows written before the column existed
//! read its default (or NULL). Dropping a column rewrites every row.

use std::ops::Bound;

use zdb_storage::KvTree;

use crate::error::{EngineError, Result};
use crate::ops::sql_err;
use crate::rowcodec::{decode_row, encode_row};
use crate::schema::{is_valid_identifier, Column};
use crate::value::DataType;

use super::Database;

const REWRITE_CHUNK: usize = 2000;

fn invalid_name(kind: &str, name: &str) -> EngineError {
    EngineError::InvalidSchema(format!("'{name}' is not a valid {kind} name"))
}

impl Database {
    /// Add a column at the end of a table. A NOT NULL column needs a default
    /// unless the table is empty, so that the existing rows stay valid.
    pub fn add_column(&mut self, table: &str, column: Column) -> Result<()> {
        self.with_txn(|db| {
            let mut meta = db.load_meta(table)?;
            if !is_valid_identifier(&column.name) {
                return Err(invalid_name("column", &column.name));
            }
            if meta.schema.column_index(&column.name).is_some() {
                return sql_err(format!("table '{table}' already has a column '{}'", column.name));
            }
            if column.auto_increment {
                return sql_err("an added column cannot be AUTOINCREMENT");
            }
            if column.default_now && column.data_type != DataType::DateTime {
                return sql_err("DEFAULT NOW() needs a DATETIME column");
            }
            if !column.nullable && column.default.is_none() {
                let empty = KvTree::open(meta.root)
                    .range(&db.store, Bound::Unbounded, Bound::Unbounded)?
                    .next()
                    .transpose()?
                    .is_none();
                if !empty {
                    return sql_err("a NOT NULL column needs a default value so that the existing rows stay valid");
                }
            }
            meta.schema.columns.push(column);
            meta.schema.validate()?;
            db.catalog.put(&mut db.store, &meta)?;
            Ok(())
        })
    }

    /// Rename a table. Its indexes move with it.
    pub fn rename_table(&mut self, old: &str, new: &str) -> Result<()> {
        self.with_txn(|db| {
            let mut meta = db.load_meta(old)?;
            if !is_valid_identifier(new) {
                return Err(invalid_name("table", new));
            }
            if old == new {
                return Ok(());
            }
            if db.catalog.get(&db.store, new)?.is_some() {
                return Err(EngineError::TableExists(new.to_string()));
            }
            let indexes = db.catalog.indexes_of(&db.store, old)?;
            for ix in &indexes {
                db.catalog.remove_index(&mut db.store, &ix.table, &ix.name)?;
            }
            db.catalog.remove(&mut db.store, old)?;
            meta.schema.name = new.to_string();
            db.catalog.put(&mut db.store, &meta)?;
            for mut ix in indexes {
                ix.table = new.to_string();
                db.catalog.put_index(&mut db.store, &ix)?;
            }
            Ok(())
        })
    }

    /// Rename a column (also in the primary key and in indexes).
    pub fn rename_column(&mut self, table: &str, old: &str, new: &str) -> Result<()> {
        self.with_txn(|db| {
            let mut meta = db.load_meta(table)?;
            let Some(i) = meta.schema.column_index(old) else {
                return sql_err(format!("table '{table}' has no column '{old}'"));
            };
            if !is_valid_identifier(new) {
                return Err(invalid_name("column", new));
            }
            if old == new {
                return Ok(());
            }
            if meta.schema.column_index(new).is_some() {
                return sql_err(format!("table '{table}' already has a column '{new}'"));
            }
            meta.schema.columns[i].name = new.to_string();
            for p in meta.schema.primary_key.iter_mut() {
                if p == old {
                    *p = new.to_string();
                }
            }
            meta.schema.validate()?;
            db.catalog.put(&mut db.store, &meta)?;
            for mut ix in db.catalog.indexes_of(&db.store, table)? {
                if ix.columns.iter().any(|c| c == old) {
                    for c in ix.columns.iter_mut() {
                        if c == old {
                            *c = new.to_string();
                        }
                    }
                    db.catalog.put_index(&mut db.store, &ix)?;
                }
            }
            Ok(())
        })
    }

    /// Drop a column and rewrite every row without it. Refused for primary-key
    /// columns and for columns used by an index (drop the index first).
    pub fn drop_column(&mut self, table: &str, name: &str) -> Result<()> {
        self.with_txn(|db| {
            let mut meta = db.load_meta(table)?;
            let Some(i) = meta.schema.column_index(name) else {
                return sql_err(format!("table '{table}' has no column '{name}'"));
            };
            if meta.schema.primary_key.iter().any(|p| p == name) {
                return sql_err("a primary key column cannot be dropped");
            }
            if meta.schema.columns.len() == 1 {
                return sql_err("a table needs at least one column");
            }
            for ix in db.catalog.indexes_of(&db.store, table)? {
                if ix.columns.iter().any(|c| c == name) {
                    return sql_err(format!("column '{name}' is used by the index '{}'; drop the index first", ix.name));
                }
            }
            let old_schema = meta.schema.clone();
            meta.schema.columns.remove(i);
            let tree = KvTree::open(meta.root);
            let mut last: Option<Vec<u8>> = None;
            loop {
                let mut chunk: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                {
                    let lower = match &last {
                        Some(k) => Bound::Excluded(k.as_slice()),
                        None => Bound::Unbounded,
                    };
                    for item in tree.range(&db.store, lower, Bound::Unbounded)? {
                        chunk.push(item?);
                        if chunk.len() >= REWRITE_CHUNK {
                            break;
                        }
                    }
                }
                if chunk.is_empty() {
                    break;
                }
                for (key, bytes) in &chunk {
                    let mut row = decode_row(&old_schema, bytes)?;
                    row.remove(i);
                    let data = encode_row(&meta.schema, &row)?;
                    tree.insert(&mut db.store, key, &data)?;
                }
                if chunk.len() < REWRITE_CHUNK {
                    break;
                }
                last = chunk.last().map(|(k, _)| k.clone());
            }
            meta.schema.validate()?;
            db.catalog.put(&mut db.store, &meta)?;
            Ok(())
        })
    }
}
