// SPDX-License-Identifier: BUSL-1.1
//! Engine error type.

use thiserror::Error;
use zdb_storage::StorageError;

/// Every way an engine operation can fail.
#[derive(Debug, Error)]
pub enum EngineError {
    /// Failure in the storage layer (I/O, corruption, ...).
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// The SQL text could not be parsed.
    #[error("SQL syntax error: {0}")]
    Parse(#[from] zdb_sql::ParseError),

    /// The SQL is valid but cannot be executed (unknown column, bad argument, ...).
    #[error("{0}")]
    Sql(String),

    /// `create_table` on a name that is already taken.
    #[error("table '{0}' already exists")]
    TableExists(String),

    /// The named table does not exist.
    #[error("table '{0}' does not exist")]
    NoSuchTable(String),

    /// A row with the same primary key already exists.
    #[error("duplicate primary key in table '{0}'")]
    DuplicateKey(String),

    /// The table definition is not valid.
    #[error("invalid schema: {0}")]
    InvalidSchema(String),

    /// A value has the wrong type for its column.
    #[error("type error: {0}")]
    TypeMismatch(String),

    /// A constraint (NOT NULL, key size, ...) was violated.
    #[error("constraint violated: {0}")]
    Constraint(String),

    /// Stored data could not be decoded.
    #[error("corrupt data: {0}")]
    Corrupt(String),

    /// The caller passed an invalid argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Result alias for the engine.
pub type Result<T> = std::result::Result<T, EngineError>;