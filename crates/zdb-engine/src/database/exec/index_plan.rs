// SPDX-License-Identifier: BUSL-1.1
//! Using an index to find the candidate rows of a WHERE clause.
//!
//! Only the conjuncts of the form `column = constant` are used, and only when
//! an index's columns are *all* fixed that way. The complete WHERE clause is
//! still evaluated on every candidate, so the answer is always exactly what a
//! full scan would give (and in the same primary-key order).

use std::ops::Bound;

use zdb_sql::{BinaryOp, Expr};
use zdb_storage::KvTree;

use crate::catalog::TableMeta;
use crate::error::{EngineError, Result};
use crate::rowcodec::decode_row;
use crate::schema::TableSchema;
use crate::value::{DataType, Row, Value};

use super::super::index::{index_prefix, prefix_end, IndexMeta};
use super::super::{row_pk_values, Database};
use super::{
    coerce_for_column, eval, flatten_and, is_const, point_key, rowid_from_key, truth, EvalCtx, Scope,
};

/// `column = constant` conjuncts of a WHERE clause, as (column index, value).
fn equality_constraints(schema: &TableSchema, w: &Expr, params: &[Value]) -> Vec<(usize, Value)> {
    let mut conjuncts = Vec::new();
    flatten_and(w, &mut conjuncts);
    let qualifier_ok = |t: &Option<String>| t.as_ref().is_none_or(|t| *t == schema.name);
    let mut out = Vec::new();
    for c in conjuncts {
        let Expr::Binary { op: BinaryOp::Eq, left, right } = c else {
            continue;
        };
        let (name, val) = match (&**left, &**right) {
            (Expr::Column { table, name }, v) if is_const(v) && qualifier_ok(table) => (name, v),
            (v, Expr::Column { table, name }) if is_const(v) && qualifier_ok(table) => (name, v),
            _ => continue,
        };
        let Some(ci) = schema.column_index(name) else {
            continue;
        };
        let ctx = EvalCtx { scope: None, row: &[], params, aggs: None };
        let Ok(v) = eval(val, &ctx) else {
            continue;
        };
        if v.is_null() {
            continue; // `= NULL` is never true
        }
        if let Ok(v) = coerce_for_column(v, schema.columns[ci].data_type, name) {
            out.push((ci, v));
        }
    }
    out
}

impl Database {
    /// Rows (with primary keys) that satisfy `where_clause`: through an index
    /// when one fits, otherwise by the ordinary scan.
    pub(super) fn source_rows(
        &self,
        meta: &TableMeta,
        alias: Option<&str>,
        where_clause: Option<&Expr>,
        params: &[Value],
        max_rows: Option<usize>,
    ) -> Result<Vec<(Vec<Value>, Row)>> {
        if let Some(w) = where_clause {
            if max_rows != Some(0) {
                if let Some(rows) = self.rows_through_index(meta, alias, w, params, max_rows)? {
                    return Ok(rows);
                }
            }
        }
        self.source_rows_scan(meta, alias, where_clause, params, max_rows)
    }

    #[allow(clippy::type_complexity)]
    fn rows_through_index(
        &self,
        meta: &TableMeta,
        alias: Option<&str>,
        w: &Expr,
        params: &[Value],
        max_rows: Option<usize>,
    ) -> Result<Option<Vec<(Vec<Value>, Row)>>> {
        let schema = &meta.schema;
        if point_key(schema, w, params)?.is_some() {
            return Ok(None); // the primary key is the best index
        }
        let indexes = self.catalog.indexes_of(&self.store, &schema.name)?;
        if indexes.is_empty() {
            return Ok(None);
        }
        let eq = equality_constraints(schema, w, params);
        if eq.is_empty() {
            return Ok(None);
        }

        // The best index: all columns fixed; UNIQUE first, then the most columns.
        let mut best: Option<(&IndexMeta, Vec<Value>)> = None;
        for ix in &indexes {
            let mut values = Vec::with_capacity(ix.columns.len());
            for cname in &ix.columns {
                let found = schema
                    .column_index(cname)
                    .and_then(|ci| eq.iter().find(|(i, _)| *i == ci));
                match found {
                    Some((_, v)) => values.push(v.clone()),
                    None => break,
                }
            }
            if values.len() != ix.columns.len() {
                continue;
            }
            let better = best.as_ref().is_none_or(|(b, _)| {
                (ix.unique, ix.columns.len()) > (b.unique, b.columns.len())
            });
            if better {
                best = Some((ix, values));
            }
        }
        let Some((ix, values)) = best else {
            return Ok(None);
        };

        let types: Vec<DataType> = ix
            .columns
            .iter()
            .map(|c| {
                schema
                    .column_index(c)
                    .map(|ci| schema.columns[ci].data_type)
                    .ok_or_else(|| EngineError::Corrupt(format!("index '{}' refers to a missing column", ix.name)))
            })
            .collect::<Result<_>>()?;
        let Ok((prefix, _)) = index_prefix(&types, &values) else {
            return Ok(None); // e.g. a value too long to be in any index
        };
        let end = prefix_end(&prefix);
        let upper = match &end {
            Some(e) => Bound::Excluded(e.as_slice()),
            None => Bound::Unbounded,
        };

        let scope = Scope { table: &schema.name, alias, columns: &schema.columns };
        let tree = KvTree::open(meta.root);
        let mut out = Vec::new();
        for item in KvTree::open(ix.root).range(&self.store, Bound::Included(prefix.as_slice()), upper)? {
            let (_, pk_key) = item?;
            let Some(bytes) = tree.get(&self.store, &pk_key)? else {
                return Err(EngineError::Corrupt(format!(
                    "index '{}' points to a missing row",
                    ix.name
                )));
            };
            let row = decode_row(schema, &bytes)?;
            let ctx = EvalCtx { scope: Some(&scope), row: &row, params, aggs: None };
            if truth(&eval(w, &ctx)?)? != Some(true) {
                continue;
            }
            let pk = if schema.has_rowid() {
                vec![Value::Int(rowid_from_key(&pk_key)?)]
            } else {
                row_pk_values(schema, &row)
            };
            out.push((pk, row));
            if max_rows.is_some_and(|m| out.len() >= m) {
                break;
            }
        }
        Ok(Some(out))
    }
}
