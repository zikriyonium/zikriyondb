// SPDX-License-Identifier: BUSL-1.1
//! Secondary indexes: `CREATE [UNIQUE] INDEX`, `DROP INDEX`, and keeping them
//! in step with every INSERT, UPDATE and DELETE.
//!
//! Each index is its own B+Tree. An entry's key is the encoded values of the
//! indexed columns followed by the row's primary-key bytes; its value is those
//! primary-key bytes again, so a lookup can fetch the row directly. Index
//! definitions live in the catalog tree under their own key prefixes (`i:` and
//! `x:`), so the table metadata format is unchanged and old files keep working.
//!
//! `NULL` is encoded as a marker byte and sorts first. In a UNIQUE index two
//! NULLs never conflict, as SQL requires.

use std::ops::Bound;

use zdb_storage::{KvTree, PageId, Store};

use crate::catalog::{Catalog, TableMeta};
use crate::error::{EngineError, Result};
use crate::keycodec::encode_key;
use crate::ops::sql_err;
use crate::result::QueryResult;
use crate::rowcodec::{decode_row, put_string, put_varint, Reader};
use crate::schema::{is_valid_identifier, TableSchema};
use crate::value::{DataType, Row, Value};

use super::{key_types, row_pk_values, Database};

const DEF_PREFIX: &[u8] = b"i:";
const NAME_PREFIX: &[u8] = b"x:";
const INDEX_META_VERSION: u8 = 1;
const MAX_INDEX_COLUMNS: usize = 8;
/// Longest encoded value part of an index key.
const MAX_PREFIX_BYTES: usize = 400;
const BACKFILL_CHUNK: usize = 2000;

fn corrupt(msg: impl Into<String>) -> EngineError {
    EngineError::Corrupt(msg.into())
}

// ---- definitions -----------------------------------------------------------------

/// Everything the engine persists about one index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexMeta {
    pub name: String,
    pub table: String,
    pub unique: bool,
    pub root: PageId,
    pub columns: Vec<String>,
}

impl IndexMeta {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![INDEX_META_VERSION, u8::from(self.unique)];
        put_string(&mut out, &self.name);
        put_string(&mut out, &self.table);
        out.extend_from_slice(&self.root.0.to_le_bytes());
        put_varint(&mut out, self.columns.len() as u64);
        for c in &self.columns {
            put_string(&mut out, c);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<IndexMeta> {
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        if version != INDEX_META_VERSION {
            return Err(corrupt(format!("unsupported index metadata version {version}")));
        }
        let unique = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupt("invalid index flags")),
        };
        let name = r.string()?;
        let table = r.string()?;
        let root = PageId(r.u64_le()?);
        let n = usize::try_from(r.varint()?).map_err(|_| corrupt("index column count too large"))?;
        if n == 0 || n > MAX_INDEX_COLUMNS {
            return Err(corrupt("invalid index column count"));
        }
        let mut columns = Vec::with_capacity(n);
        for _ in 0..n {
            columns.push(r.string()?);
        }
        if !r.is_empty() {
            return Err(corrupt("trailing bytes in index metadata"));
        }
        Ok(IndexMeta { name, table, unique, root, columns })
    }
}

fn def_key(table: &str, name: &str) -> Vec<u8> {
    let mut k = DEF_PREFIX.to_vec();
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(name.as_bytes());
    k
}

fn name_key(name: &str) -> Vec<u8> {
    let mut k = NAME_PREFIX.to_vec();
    k.extend_from_slice(name.as_bytes());
    k
}

impl Catalog {
    pub(crate) fn put_index(&self, store: &mut Store, ix: &IndexMeta) -> Result<()> {
        self.tree.insert(store, &def_key(&ix.table, &ix.name), &ix.encode())?;
        self.tree.insert(store, &name_key(&ix.name), ix.table.as_bytes())?;
        Ok(())
    }

    pub(crate) fn remove_index(&self, store: &mut Store, table: &str, name: &str) -> Result<()> {
        self.tree.delete(store, &def_key(table, name))?;
        self.tree.delete(store, &name_key(name))?;
        Ok(())
    }

    /// The table an index belongs to (index names are unique in the database).
    pub(crate) fn index_table(&self, store: &Store, name: &str) -> Result<Option<String>> {
        match self.tree.get(store, &name_key(name))? {
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| corrupt("index registry entry is not valid UTF-8")),
            None => Ok(None),
        }
    }

    pub(crate) fn indexes_of(&self, store: &Store, table: &str) -> Result<Vec<IndexMeta>> {
        let mut lo = DEF_PREFIX.to_vec();
        lo.extend_from_slice(table.as_bytes());
        lo.push(0);
        let mut hi = DEF_PREFIX.to_vec();
        hi.extend_from_slice(table.as_bytes());
        hi.push(1);
        let mut out = Vec::new();
        for item in self
            .tree
            .range(store, Bound::Included(lo.as_slice()), Bound::Excluded(hi.as_slice()))?
        {
            let (_, bytes) = item?;
            out.push(IndexMeta::decode(&bytes)?);
        }
        Ok(out)
    }
}

// ---- keys ---------------------------------------------------------------------------

/// One value, closed by its own terminator: encoding it together with a
/// trailing dummy integer makes sure no value can run into the next part of the key.
fn component(ty: DataType, v: &Value) -> Result<Vec<u8>> {
    encode_key(&[ty, DataType::Int], &[v.clone(), Value::Int(0)])
        .map_err(|_| EngineError::Constraint("this column type cannot be indexed".into()))
}

/// The value part of an index key, and whether any value was NULL.
pub(super) fn index_prefix(types: &[DataType], values: &[Value]) -> Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut has_null = false;
    for (ty, v) in types.iter().zip(values) {
        if v.is_null() {
            out.push(0);
            has_null = true;
        } else {
            out.push(1);
            out.extend_from_slice(&component(*ty, v)?);
        }
    }
    if out.len() > MAX_PREFIX_BYTES {
        return Err(EngineError::Constraint(format!(
            "an indexed value is too long (the limit is {MAX_PREFIX_BYTES} bytes)"
        )));
    }
    Ok((out, has_null))
}

/// The smallest key greater than every key that starts with `prefix`.
pub(super) fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut e = prefix.to_vec();
    while let Some(last) = e.pop() {
        if last < 0xFF {
            e.push(last + 1);
            return Some(e);
        }
    }
    None
}

fn entry_key(prefix: &[u8], pk_key: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + pk_key.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(pk_key);
    k
}

fn prefix_for(schema: &TableSchema, ix: &IndexMeta, row: &[Value]) -> Result<(Vec<u8>, bool)> {
    let mut types = Vec::with_capacity(ix.columns.len());
    let mut values = Vec::with_capacity(ix.columns.len());
    for name in &ix.columns {
        let ci = schema.column_index(name).ok_or_else(|| {
            corrupt(format!("index '{}' refers to the missing column '{name}'", ix.name))
        })?;
        types.push(schema.columns[ci].data_type);
        values.push(
            row.get(ci)
                .cloned()
                .ok_or_else(|| corrupt("a row is shorter than its schema"))?,
        );
    }
    index_prefix(&types, &values)
}

// ---- the public API ---------------------------------------------------------------

/// What the engine knows about one index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexInfo {
    /// The index name (unique in the database).
    pub name: String,
    /// The table it belongs to.
    pub table: String,
    /// The indexed columns, in order.
    pub columns: Vec<String>,
    /// Whether it enforces uniqueness.
    pub unique: bool,
}

impl Database {
    /// The indexes of a table.
    pub fn indexes(&self, table: &str) -> Result<Vec<IndexInfo>> {
        self.load_meta(table)?; // NoSuchTable for an unknown table
        Ok(self
            .catalog
            .indexes_of(&self.store, table)?
            .into_iter()
            .map(|ix| IndexInfo {
                name: ix.name,
                table: ix.table,
                columns: ix.columns,
                unique: ix.unique,
            })
            .collect())
    }

    /// Create an index and fill it from the rows already in the table. A
    /// UNIQUE index fails (and nothing is created) if the table already holds duplicates.
    pub fn create_index(&mut self, table: &str, name: &str, columns: &[&str], unique: bool) -> Result<()> {
        self.with_txn(|db| db.create_index_inner(table, name, columns, unique))
    }

    /// Drop an index by name. Returns `false` if there was none.
    pub fn drop_index(&mut self, name: &str) -> Result<bool> {
        self.with_txn(|db| {
            let Some(table) = db.catalog.index_table(&db.store, name)? else {
                return Ok(false);
            };
            let ix = db
                .catalog
                .indexes_of(&db.store, &table)?
                .into_iter()
                .find(|i| i.name == name)
                .ok_or_else(|| corrupt("the index registry points to a missing definition"))?;
            KvTree::open(ix.root).destroy(&mut db.store)?;
            db.catalog.remove_index(&mut db.store, &table, name)?;
            Ok(true)
        })
    }

    /// Replace the row stored under `pk`, keeping every index in step. The
    /// new row may carry a different primary key. Fails with `DuplicateKey` if
    /// that key is taken, or with `Constraint` if it would break a UNIQUE
    /// index. Returns `false` if no row had key `pk`.
    pub fn update(&mut self, table: &str, pk: &[Value], row: Row) -> Result<bool> {
        self.with_txn(|db| {
            let indexes = db.catalog.indexes_of(&db.store, table)?;
            if indexes.is_empty() {
                return db.update_raw(table, pk, row);
            }
            let meta = db.load_meta(table)?;
            let types = key_types(&meta.schema);
            let old_key = encode_key(&types, pk)?;
            let Some(old_bytes) = KvTree::open(meta.root).get(&db.store, &old_key)? else {
                return Ok(false);
            };
            let old_row = decode_row(&meta.schema, &old_bytes)?;
            meta.schema.validate_row(&row)?;
            let new_key = if meta.schema.has_rowid() {
                old_key.clone()
            } else {
                encode_key(&types, &row_pk_values(&meta.schema, &row))?
            };
            for ix in &indexes {
                db.index_remove_one(ix, &meta.schema, &old_row, &old_key)?;
            }
            let found = db.update_raw(table, pk, row.clone())?;
            for ix in &indexes {
                db.index_add_one(ix, &meta.schema, &row, &new_key)?;
            }
            Ok(found)
        })
    }

    /// Delete the row with key `pk`, keeping every index in step. Returns
    /// `false` if it did not exist.
    pub fn delete(&mut self, table: &str, pk: &[Value]) -> Result<bool> {
        self.with_txn(|db| {
            let indexes = db.catalog.indexes_of(&db.store, table)?;
            if indexes.is_empty() {
                return db.delete_raw(table, pk);
            }
            let meta = db.load_meta(table)?;
            let key = encode_key(&key_types(&meta.schema), pk)?;
            let Some(bytes) = KvTree::open(meta.root).get(&db.store, &key)? else {
                return Ok(false);
            };
            let row = decode_row(&meta.schema, &bytes)?;
            for ix in &indexes {
                db.index_remove_one(ix, &meta.schema, &row, &key)?;
            }
            db.delete_raw(table, pk)
        })
    }

    /// Verify every index entry: it points to an existing row, matches that
    /// row's current values, and the entry count equals the row count.
    /// Returns the number of entries checked.
    pub fn check_indexes(&self) -> Result<u64> {
        let mut checked = 0u64;
        for table in self.tables()? {
            let indexes = self.catalog.indexes_of(&self.store, &table)?;
            if indexes.is_empty() {
                continue;
            }
            let meta = self.load_meta(&table)?;
            let tree = KvTree::open(meta.root);
            let mut rows = 0u64;
            for item in tree.range(&self.store, Bound::Unbounded, Bound::Unbounded)? {
                item?;
                rows += 1;
            }
            for ix in &indexes {
                let mut entries = 0u64;
                let itree = KvTree::open(ix.root);
                itree.verify(&self.store)?;
                for item in itree.range(&self.store, Bound::Unbounded, Bound::Unbounded)? {
                    let (key, pk_key) = item?;
                    let Some(bytes) = tree.get(&self.store, &pk_key)? else {
                        return Err(corrupt(format!("index '{}' points to a missing row", ix.name)));
                    };
                    let row = decode_row(&meta.schema, &bytes)?;
                    let (prefix, _) = prefix_for(&meta.schema, ix, &row)?;
                    if key != entry_key(&prefix, &pk_key) {
                        return Err(corrupt(format!(
                            "index '{}' is out of date for table '{table}'",
                            ix.name
                        )));
                    }
                    entries += 1;
                }
                if entries != rows {
                    return Err(corrupt(format!(
                        "index '{}' has {entries} entries but table '{table}' has {rows} rows",
                        ix.name
                    )));
                }
                checked += entries;
            }
        }
        Ok(checked)
    }

    // ---- internals --------------------------------------------------------------

    pub(super) fn create_index_inner(&mut self, table: &str, name: &str, columns: &[&str], unique: bool) -> Result<()> {
        if !is_valid_identifier(name) {
            return sql_err(format!("'{name}' is not a valid index name"));
        }
        let meta = self.load_meta(table)?;
        if columns.is_empty() || columns.len() > MAX_INDEX_COLUMNS {
            return sql_err(format!("an index needs between 1 and {MAX_INDEX_COLUMNS} columns"));
        }
        let mut names: Vec<String> = Vec::new();
        for c in columns {
            let Some(ci) = meta.schema.column_index(c) else {
                return sql_err(format!("table '{table}' has no column '{c}'"));
            };
            if names.iter().any(|n| n == c) {
                return sql_err(format!("column '{c}' is listed twice"));
            }
            if meta.schema.columns[ci].data_type == DataType::Json {
                return sql_err(format!("column '{c}' is JSON and cannot be indexed"));
            }
            names.push((*c).to_string());
        }
        if self.catalog.index_table(&self.store, name)?.is_some() {
            return sql_err(format!("an index named '{name}' already exists"));
        }
        let tree = KvTree::create(&mut self.store)?;
        let ix = IndexMeta {
            name: name.to_string(),
            table: table.to_string(),
            unique,
            root: tree.root(),
            columns: names,
        };
        self.backfill(&meta, &ix)?;
        self.catalog.put_index(&mut self.store, &ix)
    }

    fn backfill(&mut self, meta: &TableMeta, ix: &IndexMeta) -> Result<()> {
        let tree = KvTree::open(meta.root);
        let mut last: Option<Vec<u8>> = None;
        loop {
            let mut chunk: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            {
                let lower = match &last {
                    Some(k) => Bound::Excluded(k.as_slice()),
                    None => Bound::Unbounded,
                };
                for item in tree.range(&self.store, lower, Bound::Unbounded)? {
                    chunk.push(item?);
                    if chunk.len() >= BACKFILL_CHUNK {
                        break;
                    }
                }
            }
            if chunk.is_empty() {
                return Ok(());
            }
            for (key, bytes) in &chunk {
                let row = decode_row(&meta.schema, bytes)?;
                self.index_add_one(ix, &meta.schema, &row, key)?;
            }
            if chunk.len() < BACKFILL_CHUNK {
                return Ok(());
            }
            last = chunk.last().map(|(k, _)| k.clone());
        }
    }

    fn index_add_one(&mut self, ix: &IndexMeta, schema: &TableSchema, row: &[Value], pk_key: &[u8]) -> Result<()> {
        let (prefix, has_null) = prefix_for(schema, ix, row)?;
        let itree = KvTree::open(ix.root);
        if ix.unique && !has_null {
            let end = prefix_end(&prefix);
            let upper = match &end {
                Some(e) => Bound::Excluded(e.as_slice()),
                None => Bound::Unbounded,
            };
            let taken = itree
                .range(&self.store, Bound::Included(prefix.as_slice()), upper)?
                .next()
                .transpose()?
                .is_some();
            if taken {
                return Err(EngineError::Constraint(format!(
                    "UNIQUE constraint failed: index '{}' on {}({})",
                    ix.name,
                    ix.table,
                    ix.columns.join(", ")
                )));
            }
        }
        itree.insert(&mut self.store, &entry_key(&prefix, pk_key), pk_key)?;
        Ok(())
    }

    fn index_remove_one(&mut self, ix: &IndexMeta, schema: &TableSchema, row: &[Value], pk_key: &[u8]) -> Result<()> {
        let (prefix, _) = prefix_for(schema, ix, row)?;
        KvTree::open(ix.root).delete(&mut self.store, &entry_key(&prefix, pk_key))?;
        Ok(())
    }

    /// Called by `insert` right after the row has been written.
    pub(super) fn index_after_insert(&mut self, meta: &TableMeta, row: &[Value], pk_key: &[u8]) -> Result<()> {
        let indexes = self.catalog.indexes_of(&self.store, &meta.schema.name)?;
        for ix in &indexes {
            self.index_add_one(ix, &meta.schema, row, pk_key)?;
        }
        Ok(())
    }

    /// Called by `drop_table`: free every index of the table.
    pub(super) fn drop_all_indexes(&mut self, table: &str) -> Result<()> {
        for ix in self.catalog.indexes_of(&self.store, table)? {
            KvTree::open(ix.root).destroy(&mut self.store)?;
            self.catalog.remove_index(&mut self.store, &ix.table, &ix.name)?;
        }
        Ok(())
    }

    pub(super) fn exec_create_index(&mut self, ci: &zdb_sql::CreateIndex) -> Result<QueryResult> {
        if ci.if_not_exists && self.catalog.index_table(&self.store, &ci.name)?.is_some() {
            return Ok(QueryResult::default());
        }
        let cols: Vec<&str> = ci.columns.iter().map(String::as_str).collect();
        self.create_index_inner(&ci.table, &ci.name, &cols, ci.unique)?;
        Ok(QueryResult::default())
    }

    pub(super) fn exec_drop_index(&mut self, name: &str, if_exists: bool) -> Result<QueryResult> {
        if self.catalog.index_table(&self.store, name)?.is_none() {
            if if_exists {
                return Ok(QueryResult::default());
            }
            return sql_err(format!("no index named '{name}'"));
        }
        self.drop_index(name)?;
        Ok(QueryResult::default())
    }
}
