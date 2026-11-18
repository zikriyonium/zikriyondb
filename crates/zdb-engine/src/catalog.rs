// SPDX-License-Identifier: BUSL-1.1
//! The system catalog: table definitions, stored in a `KvTree` whose root
//! page is recorded in the database file header.
//!
//! Column flag bits: `1` nullable, `2` has default, `4` DEFAULT NOW(),
//! `8` AUTOINCREMENT. Older files only use the first two, so they stay
//! readable. For AUTOINCREMENT tables, `next_rowid` is the next key to hand out.

use std::ops::Bound;

use zdb_storage::{KvTree, PageId, Store};

use crate::error::{EngineError, Result};
use crate::rowcodec::{
    decode_value, encode_value, put_string, put_varint, unzigzag, zigzag, Reader,
};
use crate::schema::{Column, TableSchema};
use crate::value::DataType;

const TABLE_PREFIX: &[u8] = b"t:";
const TABLE_PREFIX_END: &[u8] = b"t;"; // ':' + 1
const META_VERSION: u8 = 1;

const FLAG_NULLABLE: u8 = 1;
const FLAG_DEFAULT: u8 = 2;
const FLAG_DEFAULT_NOW: u8 = 4;
const FLAG_AUTO_INCREMENT: u8 = 8;
const FLAG_ALL: u8 = 15;

fn corrupt(msg: impl Into<String>) -> EngineError {
    EngineError::Corrupt(msg.into())
}

fn table_key(name: &str) -> Vec<u8> {
    let mut k = TABLE_PREFIX.to_vec();
    k.extend_from_slice(name.as_bytes());
    k
}

/// Everything the engine persists about one table.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TableMeta {
    pub schema: TableSchema,
    pub root: PageId,
    pub next_rowid: i64,
}

impl TableMeta {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![META_VERSION];
        put_string(&mut out, &self.schema.name);
        put_varint(&mut out, self.schema.columns.len() as u64);
        for c in &self.schema.columns {
            put_string(&mut out, &c.name);
            out.push(c.data_type.tag());
            let mut flags = 0u8;
            if c.nullable {
                flags |= FLAG_NULLABLE;
            }
            if c.default.is_some() {
                flags |= FLAG_DEFAULT;
            }
            if c.default_now {
                flags |= FLAG_DEFAULT_NOW;
            }
            if c.auto_increment {
                flags |= FLAG_AUTO_INCREMENT;
            }
            out.push(flags);
            if let Some(d) = &c.default {
                encode_value(&mut out, d, c.data_type)?;
            }
        }
        let pk = self.schema.pk_indexes();
        put_varint(&mut out, pk.len() as u64);
        for i in pk {
            put_varint(&mut out, i as u64);
        }
        out.extend_from_slice(&self.root.0.to_le_bytes());
        put_varint(&mut out, zigzag(self.next_rowid));
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<TableMeta> {
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        if version != META_VERSION {
            return Err(corrupt(format!("unsupported table metadata version {version}")));
        }
        let name = r.string()?;
        let ncols = usize::try_from(r.varint()?).map_err(|_| corrupt("column count too large"))?;
        if ncols > crate::schema::MAX_COLUMNS {
            return Err(corrupt("too many columns in table metadata"));
        }
        let mut columns = Vec::with_capacity(ncols);
        for _ in 0..ncols {
            let cname = r.string()?;
            let data_type = DataType::from_tag(r.u8()?)?;
            let flags = r.u8()?;
            if flags & !FLAG_ALL != 0 {
                return Err(corrupt("unknown column flags (written by a newer version?)"));
            }
            let default = if flags & FLAG_DEFAULT != 0 {
                Some(decode_value(&mut r, data_type)?)
            } else {
                None
            };
            columns.push(Column {
                name: cname,
                data_type,
                nullable: flags & FLAG_NULLABLE != 0,
                default,
                auto_increment: flags & FLAG_AUTO_INCREMENT != 0,
                default_now: flags & FLAG_DEFAULT_NOW != 0,
            });
        }
        let npk = usize::try_from(r.varint()?).map_err(|_| corrupt("key size too large"))?;
        let mut primary_key = Vec::with_capacity(npk.min(64));
        for _ in 0..npk {
            let i = usize::try_from(r.varint()?).map_err(|_| corrupt("key index too large"))?;
            let col = columns
                .get(i)
                .ok_or_else(|| corrupt("primary key refers to a missing column"))?;
            primary_key.push(col.name.clone());
        }
        let root = PageId(r.u64_le()?);
        let next_rowid = unzigzag(r.varint()?);
        if !r.is_empty() {
            return Err(corrupt("trailing bytes in table metadata"));
        }
        let schema = TableSchema {
            name,
            columns,
            primary_key,
        };
        schema
            .validate()
            .map_err(|e| corrupt(format!("stored schema is invalid: {e}")))?;
        Ok(TableMeta {
            schema,
            root,
            next_rowid,
        })
    }
}

/// Handle to the catalog tree.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Catalog {
    pub(crate) tree: KvTree,
}

impl Catalog {
    /// Create the catalog in a new database. Needs an active transaction.
    pub(crate) fn create(store: &mut Store) -> Result<Catalog> {
        let tree = KvTree::create(store)?;
        store.set_catalog_root(tree.root())?;
        Ok(Catalog { tree })
    }

    /// Attach to the catalog of an existing database.
    pub(crate) fn open(store: &Store) -> Result<Catalog> {
        let root = store
            .catalog_root()
            .ok_or_else(|| corrupt("database has no catalog"))?;
        Ok(Catalog {
            tree: KvTree::open(root),
        })
    }

    pub(crate) fn get(&self, store: &Store, name: &str) -> Result<Option<TableMeta>> {
        match self.tree.get(store, &table_key(name))? {
            Some(bytes) => Ok(Some(TableMeta::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    pub(crate) fn put(&self, store: &mut Store, meta: &TableMeta) -> Result<()> {
        self.tree
            .insert(store, &table_key(&meta.schema.name), &meta.encode()?)?;
        Ok(())
    }

    pub(crate) fn remove(&self, store: &mut Store, name: &str) -> Result<bool> {
        Ok(self.tree.delete(store, &table_key(name))?)
    }

    pub(crate) fn names(&self, store: &Store) -> Result<Vec<String>> {
        let mut names = Vec::new();
        let range = self.tree.range(
            store,
            Bound::Included(TABLE_PREFIX),
            Bound::Excluded(TABLE_PREFIX_END),
        )?;
        for item in range {
            let (key, _) = item?;
            let name = std::str::from_utf8(&key[TABLE_PREFIX.len()..])
                .map_err(|_| corrupt("table name is not valid UTF-8"))?;
            names.push(name.to_string());
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Value;

    #[test]
    fn meta_roundtrip() -> Result<()> {
        let schema = TableSchema::new("orders")
            .column("id", DataType::Int)
            .column("who", DataType::Text)
            .not_null()
            .default_value(Value::from("anon"))
            .column("ts", DataType::DateTime)
            .column("payload", DataType::Json)
            .primary_key(&["id", "ts"]);
        schema.validate()?;
        let meta = TableMeta {
            schema,
            root: PageId(77),
            next_rowid: -5,
        };
        assert_eq!(TableMeta::decode(&meta.encode()?)?, meta);
        Ok(())
    }

    #[test]
    fn meta_roundtrip_with_auto_increment_and_default_now() -> Result<()> {
        let schema = TableSchema::new("posts")
            .column("id", DataType::Int)
            .auto_increment()
            .primary_key(&["id"])
            .column("title", DataType::Text)
            .not_null()
            .column("created", DataType::DateTime)
            .default_now();
        schema.validate()?;
        let meta = TableMeta {
            schema,
            root: PageId(9),
            next_rowid: 42,
        };
        let back = TableMeta::decode(&meta.encode()?)?;
        assert_eq!(back, meta);
        assert!(back.schema.columns[0].auto_increment);
        assert!(back.schema.columns[2].default_now);
        assert_eq!(back.next_rowid, 42);
        Ok(())
    }

    #[test]
    fn damaged_meta_is_rejected() -> Result<()> {
        let meta = TableMeta {
            schema: TableSchema::new("t").column("a", DataType::Int),
            root: PageId(3),
            next_rowid: 1,
        };
        let bytes = meta.encode()?;
        assert!(TableMeta::decode(&bytes[..bytes.len() - 2]).is_err());
        let mut bad_version = bytes.clone();
        bad_version[0] = 99;
        assert!(TableMeta::decode(&bad_version).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(TableMeta::decode(&trailing).is_err());
        Ok(())
    }

    #[test]
    fn unknown_column_flags_are_rejected() -> Result<()> {
        let meta = TableMeta {
            schema: TableSchema::new("t").column("a", DataType::Int),
            root: PageId(3),
            next_rowid: 1,
        };
        let mut bytes = meta.encode()?;
        // layout: version, name("t"), ncols, col name("a"), type tag, flags, ...
        let flags_at = 1 + 2 + 1 + 2 + 1;
        assert_eq!(bytes[flags_at], FLAG_NULLABLE);
        bytes[flags_at] |= 0x40;
        assert!(matches!(
            TableMeta::decode(&bytes),
            Err(EngineError::Corrupt(_))
        ));
        Ok(())
    }
}