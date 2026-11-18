// SPDX-License-Identifier: BUSL-1.1
//! # zdb-storage
//!
//! Lowest layer of ZikriyonDB. It owns the on-disk format and durability:
//!
//! * [`page`]: fixed-size, checksummed pages
//! * [`file_header`]: page 0, the database file header
//! * [`pager`]: raw page reads/writes on the database file
//! * [`wal`]: write-ahead log (crash-safe commits, recovery, checkpoint)
//! * [`store`]: transactional page store = pager + WAL
//! * [`btree`]: ordered key/value B+Tree on top of the store
//! * [`overflow`]: page chains for large values
//! * [`kv`]: B+Tree + overflow = ordered map with values up to 16 MiB
//!
//! Corruption is always *detected* (per-page CRC, chained WAL CRC), never
//! silently returned.

pub mod btree;
pub mod error;
pub mod file_header;
pub mod kv;
pub mod overflow;
pub mod page;
pub mod pager;
pub mod store;
pub mod wal;

pub(crate) mod fileio;

pub use btree::{BTree, RangeIter, TreeStats};
pub use error::{Result, StorageError};
pub use file_header::{FileHeader, FORMAT_VERSION, MAGIC};
pub use kv::{KvRangeIter, KvTree, MAX_LARGE_VALUE_SIZE};
pub use page::{Page, PageId, PageType, PAGE_HEADER_SIZE, PAGE_PAYLOAD_SIZE, PAGE_SIZE};
pub use pager::Pager;
pub use store::Store;
pub use wal::Wal;