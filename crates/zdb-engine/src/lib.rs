// SPDX-License-Identifier: BUSL-1.1
//! # zdb-engine
//!
//! The table layer and SQL executor of ZikriyonDB, built on `zdb-storage`
//! and `zdb-sql`:
//!
//! * [`value`]: data types and values
//! * [`schema`]: table schemas and validation
//! * [`keycodec`]: order-preserving primary-key encoding
//! * [`rowcodec`]: compact row encoding
//! * [`database`]: the [`Database`] API (tables, rows, transactions)
//! * [`Database::execute`]: run SQL text with bound parameters
//!
//! Without an explicit `BEGIN`, every write statement is its own atomic,
//! durable transaction (auto-commit).

mod catalog;
pub mod database;
pub mod error;
mod eval;
pub mod keycodec;
mod ops;
pub mod result;
pub mod rowcodec;
pub mod schema;
pub mod value;

pub use database::{Database, TableScan};
pub use error::{EngineError, Result};
pub use result::QueryResult;
pub use schema::{Column, TableSchema};
pub use value::{DataType, Row, Value};