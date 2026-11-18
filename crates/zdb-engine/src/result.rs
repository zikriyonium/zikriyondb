// SPDX-License-Identifier: BUSL-1.1
//! The result of executing a SQL statement.

use crate::value::Row;

/// What [`crate::Database::execute`] returns.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct QueryResult {
    /// Output column names (empty for statements that return no rows).
    pub columns: Vec<String>,
    /// Output rows (`SELECT` only).
    pub rows: Vec<Row>,
    /// Rows inserted, updated or deleted.
    pub rows_affected: u64,
    /// For `INSERT`: the last row's integer key (the rowid for tables
    /// without a primary key, or a single integer primary key).
    pub last_insert_id: Option<i64>,
}