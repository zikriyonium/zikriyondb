// SPDX-License-Identifier: BUSL-1.1
//! SQL execution: [`Database::execute`].

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::ops::Bound;

use zdb_sql::{
    BinaryOp, CreateTable, Delete, Expr, Insert, Literal, Select, SelectItem, SqlType, Statement,
    Update,
};
use zdb_storage::KvTree;

use crate::catalog::TableMeta;
use crate::error::{EngineError, Result};
use crate::eval::{
    collect_aggregates, contains_aggregate, display_name, eval, is_const, literal_value, truth,
    AggLookup, EvalCtx, Scope,
};
use crate::keycodec::encode_key;
use crate::ops::{coerce_for_column, group_key, sql_err, total_cmp};
use crate::result::QueryResult;
use crate::rowcodec::decode_row;
use crate::schema::{Column, TableSchema};
use crate::value::{DataType, Row, Value};

use super::{key_types, row_pk_values, Database};

const SIGN: u64 = 0x8000_0000_0000_0000;
mod index_plan;
mod join;

impl Database {
        /// Run one SQL statement with bound parameters (`?` and `$n`).
    ///
    /// Without `BEGIN`, a write statement is atomic and durable on its own
    /// and is rolled back automatically if it fails. After a failure inside
    /// an explicit transaction, issue `ROLLBACK`.
    ///
    /// The number of supplied parameters must match the statement exactly.
    pub fn execute(&mut self, sql: &str, params: &[Value]) -> Result<QueryResult> {
        let parsed = zdb_sql::parse(sql)?;
        self.execute_parsed(parsed.statement, parsed.param_count, params)
    }

    /// Run an already parsed (and possibly rewritten) statement.
    /// `param_count` is the number of parameters the statement uses.
    pub fn execute_parsed(
        &mut self,
        statement: Statement,
        param_count: usize,
        params: &[Value],
    ) -> Result<QueryResult> {
        if param_count != params.len() {
            return sql_err(format!(
                "the statement uses {} parameter(s) but {} were supplied",
                param_count,
                params.len()
            ));
        }
        match statement {
            Statement::Begin => {
                self.begin()?;
                Ok(QueryResult::default())
            }
            Statement::Commit => {
                self.commit()?;
                Ok(QueryResult::default())
            }
            Statement::Rollback => {
                self.rollback();
                Ok(QueryResult::default())
            }
            Statement::Select(sel) => self.exec_select(&sel, params),
            other => self.with_txn(|db| db.exec_write(other, params)),
        }
    }
  
    fn exec_write(&mut self, stmt: Statement, params: &[Value]) -> Result<QueryResult> {
        match stmt {
            Statement::CreateTable(ct) => self.exec_create_table(&ct),
            Statement::DropTable { name, if_exists } => {
                if if_exists && self.catalog.get(&self.store, &name)?.is_none() {
                    return Ok(QueryResult::default());
                }
                self.drop_table(&name)?;
                Ok(QueryResult::default())
            }
            Statement::CreateIndex(ci) => self.exec_create_index(&ci),
            Statement::DropIndex { name, if_exists } => self.exec_drop_index(&name, if_exists),
            Statement::Insert(i) => self.exec_insert(&i, params),
            Statement::Update(u) => self.exec_update(&u, params),
            Statement::Delete(d) => self.exec_delete(&d, params),
            Statement::Select(_) | Statement::Begin | Statement::Commit | Statement::Rollback => {
                sql_err("internal error: unexpected statement kind")
            }
        }
    }

    // ---- DDL ----------------------------------------------------------------

    fn exec_create_table(&mut self, ct: &CreateTable) -> Result<QueryResult> {
        if ct.if_not_exists && self.catalog.get(&self.store, &ct.name)?.is_some() {
            return Ok(QueryResult::default());
        }
        let mut columns = Vec::with_capacity(ct.columns.len());
        for c in &ct.columns {
            let data_type = data_type(c.data_type);
            let default = match &c.default {
                Some(lit) => {
                    let v = literal_value(lit);
                    if v.is_null() {
                        None
                    } else {
                        Some(coerce_for_column(v, data_type, &c.name)?)
                    }
                }
                None => None,
            };
            columns.push(Column {
                name: c.name.clone(),
                data_type,
                nullable: !c.not_null && !ct.primary_key.contains(&c.name),
                default,
                auto_increment: c.autoincrement,
                default_now: c.default_now,
            });
        }
        let schema = TableSchema {
            name: ct.name.clone(),
            columns,
            primary_key: ct.primary_key.clone(),
        };
        self.create_table(schema)?;
        for c in ct.columns.iter().filter(|c| c.unique) {
            let index_name = format!("{}_{}_key", ct.name, c.name);
            self.create_index_inner(&ct.name, &index_name, &[c.name.as_str()], true)?;
        }
        Ok(QueryResult::default())
    }

    // ---- INSERT ---------------------------------------------------------------

    fn exec_insert(&mut self, ins: &Insert, params: &[Value]) -> Result<QueryResult> {
        let meta = self.load_meta(&ins.table)?;
        let schema = &meta.schema;

        let targets: Vec<usize> = match &ins.columns {
            None => (0..schema.columns.len()).collect(),
            Some(names) => {
                let mut v = Vec::with_capacity(names.len());
                for n in names {
                    let Some(i) = schema.column_index(n) else {
                        return sql_err(format!("table '{}' has no column '{n}'", schema.name));
                    };
                    if v.contains(&i) {
                        return sql_err(format!("column '{n}' is listed twice"));
                    }
                    v.push(i);
                }
                v
            }
        };

        let ctx = EvalCtx {
            scope: None,
            row: &[],
            params,
            aggs: None,
        };
        let mut count = 0u64;
        let mut last_id = None;
        for exprs in &ins.rows {
            if exprs.len() != targets.len() {
                return sql_err(format!(
                    "expected {} value(s) per row but found {}",
                    targets.len(),
                    exprs.len()
                ));
            }
            let now = now_micros();
            let mut row: Row = schema
                .columns
                .iter()
                .map(|c| {
                    if c.default_now {
                        Value::DateTime(now)
                    } else {
                        c.default.clone().unwrap_or(Value::Null)
                    }
                })
                .collect();
            for (&ci, e) in targets.iter().zip(exprs) {
                let col = &schema.columns[ci];
                row[ci] = coerce_for_column(eval(e, &ctx)?, col.data_type, &col.name)?;
            }
            let pk = self.insert(&ins.table, row)?;
            if let [Value::Int(id)] = pk.as_slice() {
                last_id = Some(*id);
            }
            count += 1;
        }
        Ok(QueryResult {
            rows_affected: count,
            last_insert_id: last_id,
            ..QueryResult::default()
        })
    }

    // ---- UPDATE / DELETE --------------------------------------------------------

    fn exec_update(&mut self, u: &Update, params: &[Value]) -> Result<QueryResult> {
        let meta = self.load_meta(&u.table)?;
        let schema = meta.schema.clone();

        let mut targets = Vec::with_capacity(u.assignments.len());
        for (name, _) in &u.assignments {
            let Some(i) = schema.column_index(name) else {
                return sql_err(format!("table '{}' has no column '{name}'", schema.name));
            };
            if targets.contains(&i) {
                return sql_err(format!("column '{name}' is assigned twice"));
            }
            targets.push(i);
        }

        // Collect first, then write: the scan never sees its own changes.
        let rows = self.source_rows(&meta, None, u.where_clause.as_ref(), params, None)?;
        let scope = Scope {
            table: &schema.name,
            alias: None,
            columns: &schema.columns,
        };
        let mut changed = 0u64;
        for (pk, row) in rows {
            let ctx = EvalCtx {
                scope: Some(&scope),
                row: &row,
                params,
                aggs: None,
            };
            let mut new_row = row.clone();
            for (&ci, (_, e)) in targets.iter().zip(&u.assignments) {
                let col = &schema.columns[ci];
                new_row[ci] = coerce_for_column(eval(e, &ctx)?, col.data_type, &col.name)?;
            }
            self.update(&u.table, &pk, new_row)?;
            changed += 1;
        }
        Ok(QueryResult {
            rows_affected: changed,
            ..QueryResult::default()
        })
    }

    fn exec_delete(&mut self, d: &Delete, params: &[Value]) -> Result<QueryResult> {
        let meta = self.load_meta(&d.table)?;
        let rows = self.source_rows(&meta, None, d.where_clause.as_ref(), params, None)?;
        let mut removed = 0u64;
        for (pk, _) in rows {
            if self.delete(&d.table, &pk)? {
                removed += 1;
            }
        }
        Ok(QueryResult {
            rows_affected: removed,
            ..QueryResult::default()
        })
    }

    // ---- row source ---------------------------------------------------------------

    /// Rows (with primary keys) that satisfy `where_clause`. Uses a point
    /// lookup when the WHERE pins the whole primary key by equality, and
    /// stops early after `max_rows` matches.
    fn source_rows_scan(
        &self,
        meta: &TableMeta,
        alias: Option<&str>,
        where_clause: Option<&Expr>,
        params: &[Value],
        max_rows: Option<usize>,
    ) -> Result<Vec<(Vec<Value>, Row)>> {
        let mut out = Vec::new();
        if max_rows == Some(0) {
            return Ok(out);
        }
        let schema = &meta.schema;
        let scope = Scope {
            table: &schema.name,
            alias,
            columns: &schema.columns,
        };
        let keep = |row: &Row| -> Result<bool> {
            match where_clause {
                None => Ok(true),
                Some(w) => {
                    let ctx = EvalCtx {
                        scope: Some(&scope),
                        row,
                        params,
                        aggs: None,
                    };
                    Ok(truth(&eval(w, &ctx)?)? == Some(true))
                }
            }
        };
        let tree = KvTree::open(meta.root);

        if let Some(w) = where_clause {
            if let Some(pk) = point_key(schema, w, params)? {
                // A key that cannot be encoded cannot match any stored row.
                let Ok(key) = encode_key(&key_types(schema), &pk) else {
                    return Ok(out);
                };
                if let Some(bytes) = tree.get(&self.store, &key)? {
                    let row = decode_row(schema, &bytes)?;
                    if keep(&row)? {
                        out.push((pk, row));
                    }
                }
                return Ok(out);
            }
        }

        for item in tree.range(&self.store, Bound::Unbounded, Bound::Unbounded)? {
            let (key, bytes) = item?;
            let row = decode_row(schema, &bytes)?;
            if !keep(&row)? {
                continue;
            }
            let pk = if schema.has_rowid() {
                vec![Value::Int(rowid_from_key(&key)?)]
            } else {
                row_pk_values(schema, &row)
            };
            out.push((pk, row));
            if max_rows.is_some_and(|m| out.len() >= m) {
                break;
            }
        }
        Ok(out)
    }

    // ---- SELECT ---------------------------------------------------------------------

    fn exec_select(&self, sel: &Select, params: &[Value]) -> Result<QueryResult> {
        if !sel.joins.is_empty() {
            return self.exec_join(sel, params);
        }
        let limit = sel
            .limit
            .as_ref()
            .map(|e| eval_count(e, params, "LIMIT"))
            .transpose()?;
        let offset = sel
            .offset
            .as_ref()
            .map(|e| eval_count(e, params, "OFFSET"))
            .transpose()?
            .unwrap_or(0);

        let needs_all = sel.distinct
            || !sel.order_by.is_empty()
            || !sel.group_by.is_empty()
            || sel.having.is_some()
            || select_has_aggregate(sel);
        let max_rows = if needs_all {
            None
        } else {
            limit.map(|l| l.saturating_add(offset))
        };

        match &sel.from {
            None => {
                let mut rows: Vec<Row> = vec![Vec::new()];
                if let Some(w) = &sel.where_clause {
                    let ctx = EvalCtx {
                        scope: None,
                        row: &[],
                        params,
                        aggs: None,
                    };
                    if truth(&eval(w, &ctx)?)? != Some(true) {
                        rows.clear();
                    }
                }
                run_select(sel, None, rows, params, limit, offset)
            }
            Some(t) => {
                let meta = self.load_meta(&t.name)?;
                let scope = Scope {
                    table: &meta.schema.name,
                    alias: t.alias.as_deref(),
                    columns: &meta.schema.columns,
                };
                let rows: Vec<Row> = self
                    .source_rows(
                        &meta,
                        t.alias.as_deref(),
                        sel.where_clause.as_ref(),
                        params,
                        max_rows,
                    )?
                    .into_iter()
                    .map(|(_, r)| r)
                    .collect();
                run_select(sel, Some(&scope), rows, params, limit, offset)
            }
        }
    }
}
fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}
fn data_type(t: SqlType) -> DataType {
    match t {
        SqlType::Int => DataType::Int,
        SqlType::Real => DataType::Real,
        SqlType::Text => DataType::Text,
        SqlType::Bool => DataType::Bool,
        SqlType::DateTime => DataType::DateTime,
        SqlType::Json => DataType::Json,
        SqlType::Blob => DataType::Blob,
    }
}

fn rowid_from_key(key: &[u8]) -> Result<i64> {
    let arr = <[u8; 8]>::try_from(key)
        .map_err(|_| EngineError::Corrupt("rowid key has the wrong length".into()))?;
    Ok((u64::from_be_bytes(arr) ^ SIGN) as i64)
}

fn eval_count(e: &Expr, params: &[Value], what: &str) -> Result<usize> {
    let ctx = EvalCtx {
        scope: None,
        row: &[],
        params,
        aggs: None,
    };
    let v = coerce_for_column(eval(e, &ctx)?, DataType::Int, what)?;
    match v {
        Value::Int(n) if n >= 0 => Ok(n as usize),
        _ => sql_err(format!("{what} must be a non-negative integer")),
    }
}

fn select_has_aggregate(sel: &Select) -> bool {
    sel.projection
        .iter()
        .any(|i| matches!(i, SelectItem::Expr { expr, .. } if contains_aggregate(expr)))
        || sel.order_by.iter().any(|o| contains_aggregate(&o.expr))
}

fn flatten_and<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        op: BinaryOp::And,
        left,
        right,
    } = e
    {
        flatten_and(left, out);
        flatten_and(right, out);
    } else {
        out.push(e);
    }
}

/// If `where_clause` is a conjunction that fixes every primary-key column
/// to a constant (`id = 5 AND ...`), return that key.
fn point_key(schema: &TableSchema, w: &Expr, params: &[Value]) -> Result<Option<Vec<Value>>> {
    let pk = schema.pk_indexes();
    if pk.is_empty() {
        return Ok(None);
    }
    let mut conjuncts = Vec::new();
    flatten_and(w, &mut conjuncts);
  
    let qualifier_ok = |t: &Option<String>| t.as_ref().is_none_or(|t| *t == schema.name);
    let mut found: Vec<Option<Value>> = vec![None; pk.len()];
    for c in conjuncts {
        let Expr::Binary {
            op: BinaryOp::Eq,
            left,
            right,
        } = c
        else {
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
        let Some(slot) = pk.iter().position(|&p| p == ci) else {
            continue;
        };
        let ctx = EvalCtx {
            scope: None,
            row: &[],
            params,
            aggs: None,
        };
        let v = eval(val, &ctx)?;
        if v.is_null() {
            return Ok(None);
        }
        match coerce_for_column(v, schema.columns[ci].data_type, name) {
            Ok(v) => found[slot] = Some(v),
            Err(_) => return Ok(None),
        }
    }
    Ok(found.into_iter().collect())
}

// ---- the SELECT pipeline -----------------------------------------------------------

struct OutCol {
    name: String,
    expr: Expr,
}

enum OrderSrc<'a> {
    Out(usize),
    Expr(&'a Expr),
}

fn expand_projection(items: &[SelectItem], scope: Option<&Scope<'_>>) -> Result<Vec<OutCol>> {
    let mut out = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                let Some(s) = scope else {
                    return sql_err("SELECT * requires a FROM clause");
                };
                for c in s.columns {
                    out.push(OutCol {
                        name: c.name.clone(),
                        expr: Expr::Column {
                            table: None,
                            name: c.name.clone(),
                        },
                    });
                }
            }
            SelectItem::QualifiedWildcard(t) => {
                let Some(s) = scope else {
                    return sql_err(format!("{t}.* requires a FROM clause"));
                };
                if !s.matches(t) {
                    return sql_err(format!("unknown table or alias '{t}'"));
                }
                for c in s.columns {
                    out.push(OutCol {
                        name: c.name.clone(),
                        expr: Expr::Column {
                            table: None,
                            name: c.name.clone(),
                        },
                    });
                }
            }
            SelectItem::Expr { expr, alias } => out.push(OutCol {
                name: alias.clone().unwrap_or_else(|| display_name(expr)),
                expr: expr.clone(),
            }),
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AggKind {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

struct AggSpec {
    kind: AggKind,
    arg: Option<Expr>,
    distinct: bool,
    name: String,
}

impl AggSpec {
    fn from_expr(e: &Expr) -> Result<AggSpec> {
        let Expr::Function {
            name,
            args,
            star,
            distinct,
        } = e
        else {
            return sql_err("internal error: not an aggregate call");
        };
        let kind = match name.as_str() {
            "COUNT" => AggKind::Count,
            "SUM" => AggKind::Sum,
            "AVG" => AggKind::Avg,
            "MIN" => AggKind::Min,
            "MAX" => AggKind::Max,
            _ => return sql_err(format!("unknown aggregate {name}()")),
        };
        let arg = if *star {
            if kind != AggKind::Count || *distinct {
                return sql_err(format!("{name}(*) is not valid"));
            }
            None
        } else {
            if args.len() != 1 {
                return sql_err(format!("{name}() takes exactly one argument"));
            }
            Some(args[0].clone())
        };
        if arg.as_ref().is_some_and(contains_aggregate) {
            return sql_err("aggregate functions cannot be nested");
        }
        Ok(AggSpec {
            kind,
            arg,
            distinct: *distinct,
            name: name.clone(),
        })
    }
}

struct AggState {
    n: i64,
    int_sum: i64,
    real_sum: f64,
    saw_real: bool,
    best: Option<Value>,
    seen: Option<HashSet<Vec<u8>>>,
}

impl AggState {
    fn new(spec: &AggSpec) -> AggState {
        AggState {
            n: 0,
            int_sum: 0,
            real_sum: 0.0,
            saw_real: false,
            best: None,
            seen: spec.distinct.then(HashSet::new),
        }
    }

    fn update(&mut self, spec: &AggSpec, ctx: &EvalCtx<'_>) -> Result<()> {
        let Some(arg) = &spec.arg else {
            self.n += 1; // COUNT(*)
            return Ok(());
        };
        let v = eval(arg, ctx)?;
        if v.is_null() {
            return Ok(());
        }
        if let Some(seen) = &mut self.seen {
            if !seen.insert(group_key(std::slice::from_ref(&v))) {
                return Ok(());
            }
        }
        self.n += 1;
        match spec.kind {
            AggKind::Count => {}
            AggKind::Sum | AggKind::Avg => match v {
                Value::Int(i) => match self.int_sum.checked_add(i) {
                    Some(s) => self.int_sum = s,
                    None => return sql_err("integer overflow in SUM/AVG"),
                },
                Value::Real(f) => {
                    self.real_sum += f;
                    self.saw_real = true;
                }
                other => {
                    return sql_err(format!(
                        "{}() expects numbers, got {}",
                        spec.name,
                        other.type_name()
                    ))
                }
            },
            AggKind::Min => {
                if self
                    .best
                    .as_ref()
                    .is_none_or(|b| total_cmp(&v, b) == Ordering::Less)
                {
                    self.best = Some(v);
                }
            }
            AggKind::Max => {
                if self
                    .best
                    .as_ref()
                    .is_none_or(|b| total_cmp(&v, b) == Ordering::Greater)
                {
                    self.best = Some(v);
                }
            }
        }
        Ok(())
    }

    fn finish(self, spec: &AggSpec) -> Value {
        match spec.kind {
            AggKind::Count => Value::Int(self.n),
            AggKind::Sum => {
                if self.n == 0 {
                    Value::Null
                } else if self.saw_real {
                    Value::Real(self.real_sum + self.int_sum as f64)
                } else {
                    Value::Int(self.int_sum)
                }
            }
            AggKind::Avg => {
                if self.n == 0 {
                    Value::Null
                } else {
                    Value::Real((self.real_sum + self.int_sum as f64) / self.n as f64)
                }
            }
            AggKind::Min | AggKind::Max => self.best.unwrap_or(Value::Null),
        }
    }
}

struct Group {
    first: Row,
    states: Vec<AggState>,
}

fn order_keys(
    order: &[(OrderSrc<'_>, bool)],
    out: &Row,
    ctx: &EvalCtx<'_>,
) -> Result<Vec<Value>> {
    order
        .iter()
        .map(|(src, _)| match src {
            OrderSrc::Out(i) => Ok(out[*i].clone()),
            OrderSrc::Expr(e) => eval(e, ctx),
        })
        .collect()
}

/// Projection, grouping, DISTINCT, ORDER BY and LIMIT/OFFSET over rows that
/// already passed the WHERE filter.
fn run_select(
    sel: &Select,
    scope: Option<&Scope<'_>>,
    rows: Vec<Row>,
    params: &[Value],
    limit: Option<usize>,
    offset: usize,
) -> Result<QueryResult> {
    let cols = expand_projection(&sel.projection, scope)?;
    let names: Vec<String> = cols.iter().map(|c| c.name.clone()).collect();

    let mut order: Vec<(OrderSrc<'_>, bool)> = Vec::new();
    for ob in &sel.order_by {
        let src = match &ob.expr {
            Expr::Literal(Literal::Int(n)) => {
                if *n < 1 || (*n as usize) > cols.len() {
                    return sql_err(format!("ORDER BY position {n} is out of range"));
                }
                OrderSrc::Out(*n as usize - 1)
            }
            Expr::Column { table: None, name } => match names.iter().position(|x| x == name) {
                Some(i) => OrderSrc::Out(i),
                None => OrderSrc::Expr(&ob.expr),
            },
            e => OrderSrc::Expr(e),
        };
        order.push((src, ob.desc));
    }

    let aggregated = !sel.group_by.is_empty()
        || sel.having.is_some()
        || cols.iter().any(|c| contains_aggregate(&c.expr))
        || order
            .iter()
            .any(|(s, _)| matches!(s, OrderSrc::Expr(e) if contains_aggregate(e)));

    let mut keyed: Vec<(Row, Vec<Value>)> = Vec::new();

    if !aggregated {
        for row in &rows {
            let ctx = EvalCtx {
                scope,
                row,
                params,
                aggs: None,
            };
            let out: Row = cols
                .iter()
                .map(|c| eval(&c.expr, &ctx))
                .collect::<Result<_>>()?;
            let keys = order_keys(&order, &out, &ctx)?;
            keyed.push((out, keys));
        }
    } else {
        let mut agg_exprs: Vec<Expr> = Vec::new();
        for c in &cols {
            collect_aggregates(&c.expr, &mut agg_exprs)?;
        }
        if let Some(h) = &sel.having {
            collect_aggregates(h, &mut agg_exprs)?;
        }
        for (src, _) in &order {
            if let OrderSrc::Expr(e) = src {
                collect_aggregates(e, &mut agg_exprs)?;
            }
        }
        let specs: Vec<AggSpec> = agg_exprs
            .iter()
            .map(AggSpec::from_expr)
            .collect::<Result<_>>()?;

        let ncols = scope.map_or(0, |s| s.columns.len());
        let mut index: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut groups: Vec<Group> = Vec::new();
        for row in &rows {
            let ctx = EvalCtx {
                scope,
                row,
                params,
                aggs: None,
            };
            let key_vals = sel
                .group_by
                .iter()
                .map(|g| eval(g, &ctx))
                .collect::<Result<Vec<_>>>()?;
            let key = group_key(&key_vals);
            let gi = match index.get(&key) {
                Some(&i) => i,
                None => {
                    groups.push(Group {
                        first: row.clone(),
                        states: specs.iter().map(AggState::new).collect(),
                    });
                    index.insert(key, groups.len() - 1);
                    groups.len() - 1
                }
            };
            for (spec, state) in specs.iter().zip(groups[gi].states.iter_mut()) {
                state.update(spec, &ctx)?;
            }
        }
        if groups.is_empty() && sel.group_by.is_empty() {
            groups.push(Group {
                first: vec![Value::Null; ncols],
                states: specs.iter().map(AggState::new).collect(),
            });
        }

        for g in groups {
            let values: Vec<Value> = g
                .states
                .into_iter()
                .zip(&specs)
                .map(|(s, spec)| s.finish(spec))
                .collect();
            let lookup = AggLookup {
                exprs: &agg_exprs,
                values: &values,
            };
            let ctx = EvalCtx {
                scope,
                row: &g.first,
                params,
                aggs: Some(&lookup),
            };
            if let Some(h) = &sel.having {
                if truth(&eval(h, &ctx)?)? != Some(true) {
                    continue;
                }
            }
            let out: Row = cols
                .iter()
                .map(|c| eval(&c.expr, &ctx))
                .collect::<Result<_>>()?;
            let keys = order_keys(&order, &out, &ctx)?;
            keyed.push((out, keys));
        }
    }

    if sel.distinct {
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        keyed.retain(|(out, _)| seen.insert(group_key(out)));
    }

    if !order.is_empty() {
        let desc: Vec<bool> = order.iter().map(|(_, d)| *d).collect();
        keyed.sort_by(|a, b| {
            for (i, d) in desc.iter().enumerate() {
                let mut o = total_cmp(&a.1[i], &b.1[i]);
                if *d {
                    o = o.reverse();
                }
                if o != Ordering::Equal {
                    return o;
                }
            }
            Ordering::Equal
        });
    }

    let out_rows: Vec<Row> = keyed
        .into_iter()
        .map(|(r, _)| r)
        .skip(offset)
        .take(limit.unwrap_or(usize::MAX))
        .collect();
    Ok(QueryResult {
        columns: names,
        rows: out_rows,
        ..QueryResult::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn new_db() -> (tempfile::TempDir, PathBuf, Database) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sql.zdb");
        let db = Database::create(&p).unwrap();
        (d, p, db)
    }

    fn run(db: &mut Database, sql: &str) -> QueryResult {
        db.execute(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    fn cell(v: &Value) -> String {
        match v {
            Value::Null => "NULL".into(),
            Value::Int(i) => i.to_string(),
            Value::Real(f) => f.to_string(),
            Value::Text(s) | Value::Json(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::DateTime(t) => format!("@{t}"),
            Value::Blob(b) => format!("blob{}", b.len()),
        }
    }

    fn show(r: &QueryResult) -> Vec<String> {
        r.rows
            .iter()
            .map(|row| row.iter().map(cell).collect::<Vec<_>>().join("|"))
            .collect()
    }

    fn q(db: &mut Database, sql: &str) -> Vec<String> {
        show(&run(db, sql))
    }

    fn err(db: &mut Database, sql: &str, params: &[Value]) -> String {
        db.execute(sql, params).unwrap_err().to_string()
    }

    fn seeded() -> (tempfile::TempDir, PathBuf, Database) {
        let (d, p, mut db) = new_db();
        run(
            &mut db,
            "CREATE TABLE users (id INT PRIMARY KEY, name TEXT NOT NULL, age INT, city TEXT)",
        );
        run(
            &mut db,
            "INSERT INTO users VALUES (1,'Arman',30,'Ballia'), (2,'Bilal',25,'Delhi'), \
             (3,'Chand',35,'Ballia'), (4,'Danish',NULL,'Mumbai'), (5,'Esha',28,NULL)",
        );
        (d, p, db)
    }

    #[test]
    fn select_basics() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT id, name FROM users ORDER BY id"),
            ["1|Arman", "2|Bilal", "3|Chand", "4|Danish", "5|Esha"]
        );
        assert_eq!(
            run(&mut db, "SELECT id, name FROM users").columns,
            ["id", "name"]
        );

        let r = db
            .execute("SELECT * FROM users WHERE id = ?", &[Value::Int(3)])
            .unwrap();
        assert_eq!(show(&r), ["3|Chand|35|Ballia"]);
        let r = db
            .execute("SELECT * FROM users WHERE id = ?", &[Value::from("3")])
            .unwrap();
        assert_eq!(show(&r), ["3|Chand|35|Ballia"]);
        assert!(q(&mut db, "SELECT * FROM users WHERE id = 99").is_empty());

        assert_eq!(
            q(&mut db, "SELECT name FROM users ORDER BY age DESC"),
            ["Chand", "Arman", "Esha", "Bilal", "Danish"]
        );
        assert_eq!(
            q(&mut db, "SELECT id FROM users ORDER BY id LIMIT 2 OFFSET 1"),
            ["2", "3"]
        );
        assert_eq!(q(&mut db, "SELECT id FROM users LIMIT 2"), ["1", "2"]);
        assert_eq!(q(&mut db, "SELECT id FROM users LIMIT 0"), Vec::<String>::new());

        let r = run(
            &mut db,
            "SELECT name || '-' || city AS tag FROM users WHERE id = 1",
        );
        assert_eq!(show(&r), ["Arman-Ballia"]);
        assert_eq!(r.columns, ["tag"]);
        assert_eq!(q(&mut db, "SELECT age + 1 FROM users WHERE id = 4"), ["NULL"]);

        assert_eq!(
            q(&mut db, "SELECT id AS k FROM users WHERE id < 3 ORDER BY k DESC"),
            ["2", "1"]
        );
        assert_eq!(q(&mut db, "SELECT id FROM users ORDER BY 1 DESC LIMIT 1"), ["5"]);
        assert_eq!(q(&mut db, "SELECT u.name FROM users u WHERE u.id = 2"), ["Bilal"]);
        assert_eq!(q(&mut db, "SELECT users.* FROM users WHERE id = 2"), ["2|Bilal|25|Delhi"]);
    }

    #[test]
    fn where_clause_semantics() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT id FROM users WHERE age > 26 ORDER BY id"),
            ["1", "3", "5"]
        );
        assert_eq!(q(&mut db, "SELECT id FROM users WHERE age IS NULL"), ["4"]);
        assert_eq!(
            q(
                &mut db,
                "SELECT id FROM users WHERE city IS NOT NULL AND age BETWEEN 26 AND 31 ORDER BY id"
            ),
            ["1"]
        );
        assert_eq!(
            q(&mut db, "SELECT id FROM users WHERE city IN ('Ballia','Delhi') ORDER BY id"),
            ["1", "2", "3"]
        );
        assert!(q(&mut db, "SELECT id FROM users WHERE city NOT IN ('Ballia', NULL)").is_empty());
        assert_eq!(q(&mut db, "SELECT id FROM users WHERE name LIKE 'a%'"), ["1"]);
        assert_eq!(q(&mut db, "SELECT id FROM users WHERE name LIKE '_ilal'"), ["2"]);
        assert_eq!(
            q(&mut db, "SELECT id FROM users WHERE NOT (age > 26) ORDER BY id"),
            ["2"]
        );
        assert!(q(&mut db, "SELECT id FROM users WHERE NULL = NULL").is_empty());
        assert_eq!(q(&mut db, "SELECT NULL IS NULL"), ["true"]);
        assert_eq!(
            q(
                &mut db,
                "SELECT id FROM users WHERE age > 26 OR city = 'Mumbai' ORDER BY id"
            ),
            ["1", "3", "4", "5"]
        );
    }

    #[test]
    fn primary_key_point_lookups() {
        let (_d, _p, mut db) = seeded();
        assert!(q(&mut db, "SELECT id FROM users WHERE id = 1 AND age > 100").is_empty());
        assert_eq!(q(&mut db, "SELECT id FROM users WHERE 2 = id"), ["2"]);

        run(
            &mut db,
            "CREATE TABLE orders (u TEXT, n INT, amt REAL, PRIMARY KEY (u, n))",
        );
        run(
            &mut db,
            "INSERT INTO orders VALUES ('a',1,1.5), ('a',2,2.5), ('b',1,3.5)",
        );
        assert_eq!(
            q(&mut db, "SELECT amt FROM orders WHERE u = 'a' AND n = 2"),
            ["2.5"]
        );
        let r = db
            .execute(
                "SELECT amt FROM orders WHERE n = ? AND u = ?",
                &[Value::Int(1), Value::from("b")],
            )
            .unwrap();
        assert_eq!(show(&r), ["3.5"]);
        assert!(q(&mut db, "SELECT amt FROM orders WHERE u = 'a' AND n = 2 AND amt > 10").is_empty());
        assert_eq!(
            q(&mut db, "SELECT amt FROM orders WHERE u = 'a' ORDER BY n"),
            ["1.5", "2.5"]
        );
        assert!(q(&mut db, "SELECT amt FROM orders WHERE u = 'zz' AND n = 1").is_empty());
    }

    #[test]
    fn insert_forms_and_coercion() {
        let (_d, _p, mut db) = seeded();
        run(&mut db, "CREATE TABLE t (a INT PRIMARY KEY, b TEXT DEFAULT 'x', c REAL)");
        run(&mut db, "INSERT INTO t (a, c) VALUES (1, 2)");
        assert_eq!(q(&mut db, "SELECT a, b, c FROM t"), ["1|x|2"]);

        run(&mut db, "CREATE TABLE logs (msg TEXT)");
        let r = run(&mut db, "INSERT INTO logs VALUES ('a'), ('b')");
        assert_eq!((r.rows_affected, r.last_insert_id), (2, Some(2)));
        let r = run(&mut db, "INSERT INTO logs VALUES ('c')");
        assert_eq!(r.last_insert_id, Some(3));

        run(&mut db, "CREATE TABLE n (v INT)");
        run(&mut db, "INSERT INTO n VALUES ('42')");
        assert_eq!(run(&mut db, "SELECT v FROM n").rows[0][0], Value::Int(42));

        assert!(err(&mut db, "INSERT INTO users (id, nope) VALUES (9, 1)", &[]).contains("no column"));
        assert!(err(&mut db, "INSERT INTO users VALUES (9)", &[]).contains("value(s)"));
        assert!(matches!(
            db.execute("INSERT INTO users (id, name) VALUES (9, NULL)", &[]),
            Err(EngineError::Constraint(_))
        ));
        assert!(matches!(
            db.execute("INSERT INTO users VALUES (1,'dup',1,'x')", &[]),
            Err(EngineError::DuplicateKey(_))
        ));
        assert!(matches!(
            db.execute("INSERT INTO users VALUES ('abc','n',1,'c')", &[]),
            Err(EngineError::TypeMismatch(_))
        ));

        // A failing multi-row insert changes nothing.
        assert!(db
            .execute("INSERT INTO users VALUES (20,'a',1,'x'), (1,'dup',1,'x')", &[])
            .is_err());
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["5"]);

        run(&mut db, "CREATE TABLE docs (id INT PRIMARY KEY, body JSON)");
        run(&mut db, "INSERT INTO docs VALUES (1, '{\"a\":1}')");
        assert!(matches!(
            db.execute("INSERT INTO docs VALUES (2, '{')", &[]),
            Err(EngineError::TypeMismatch(_))
        ));
    }

    #[test]
    fn update_and_delete() {
        let (_d, _p, mut db) = seeded();
        let r = run(&mut db, "UPDATE users SET age = age + 1 WHERE city = 'Ballia'");
        assert_eq!(r.rows_affected, 2);
        assert_eq!(
            q(&mut db, "SELECT age FROM users WHERE id IN (1, 3) ORDER BY id"),
            ["31", "36"]
        );

        let r = db
            .execute(
                "UPDATE users SET name = UPPER(name) WHERE id = ?",
                &[Value::Int(2)],
            )
            .unwrap();
        assert_eq!(r.rows_affected, 1);
        assert_eq!(q(&mut db, "SELECT name FROM users WHERE id = 2"), ["BILAL"]);

        assert_eq!(run(&mut db, "UPDATE users SET id = 10 WHERE id = 5").rows_affected, 1);
        assert_eq!(q(&mut db, "SELECT name FROM users WHERE id = 10"), ["Esha"]);
        assert!(q(&mut db, "SELECT name FROM users WHERE id = 5").is_empty());

        assert!(matches!(
            db.execute("UPDATE users SET id = 2 WHERE id = 1", &[]),
            Err(EngineError::DuplicateKey(_))
        ));
        assert_eq!(q(&mut db, "SELECT name FROM users WHERE id = 1"), ["Arman"]);
        assert_eq!(run(&mut db, "UPDATE users SET age = 0 WHERE id = 999").rows_affected, 0);

        assert_eq!(run(&mut db, "DELETE FROM users WHERE age IS NULL").rows_affected, 1);
        let r = db
            .execute("DELETE FROM users WHERE id = ?", &[Value::Int(10)])
            .unwrap();
        assert_eq!(r.rows_affected, 1);
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["3"]);
        assert_eq!(run(&mut db, "DELETE FROM users").rows_affected, 3);
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["0"]);
    }

    #[test]
    fn tables_without_a_primary_key() {
        let (_d, _p, mut db) = new_db();
        run(&mut db, "CREATE TABLE logs (msg TEXT)");
        run(&mut db, "INSERT INTO logs VALUES ('a'), ('b'), ('c')");
        assert_eq!(
            run(&mut db, "UPDATE logs SET msg = msg || '!' WHERE msg <> 'b'").rows_affected,
            2
        );
        assert_eq!(q(&mut db, "SELECT msg FROM logs"), ["a!", "b", "c!"]);
        assert_eq!(run(&mut db, "DELETE FROM logs WHERE msg = 'b'").rows_affected, 1);
        assert_eq!(q(&mut db, "SELECT msg FROM logs"), ["a!", "c!"]);
    }

    #[test]
    fn aggregates_and_grouping() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(
                &mut db,
                "SELECT COUNT(*), COUNT(age), SUM(age), AVG(age), MIN(age), MAX(age) FROM users"
            ),
            ["5|4|118|29.5|25|35"]
        );
        assert_eq!(
            q(
                &mut db,
                "SELECT city, COUNT(*) AS n FROM users GROUP BY city ORDER BY n DESC, city"
            ),
            ["Ballia|2", "NULL|1", "Delhi|1", "Mumbai|1"]
        );
        assert_eq!(
            q(
                &mut db,
                "SELECT city, COUNT(*) FROM users GROUP BY city HAVING COUNT(*) > 1"
            ),
            ["Ballia|2"]
        );
        assert!(q(&mut db, "SELECT COUNT(*) FROM users GROUP BY city HAVING COUNT(*) > 5").is_empty());
        assert_eq!(
            q(&mut db, "SELECT city, SUM(age) FROM users GROUP BY city ORDER BY 2 DESC"),
            ["Ballia|65", "NULL|28", "Delhi|25", "Mumbai|NULL"]
        );
        assert_eq!(q(&mut db, "SELECT COUNT(DISTINCT city) FROM users"), ["3"]);
        assert_eq!(
            q(&mut db, "SELECT DISTINCT city FROM users ORDER BY city"),
            ["NULL", "Ballia", "Delhi", "Mumbai"]
        );
        assert_eq!(q(&mut db, "SELECT SUM(age) / COUNT(age) FROM users"), ["29"]);
        assert_eq!(q(&mut db, "SELECT MIN(name), MAX(name) FROM users"), ["Arman|Esha"]);

        run(&mut db, "CREATE TABLE e (x INT)");
        assert_eq!(q(&mut db, "SELECT COUNT(*), SUM(x), MAX(x) FROM e"), ["0|NULL|NULL"]);
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users WHERE id > 100"), ["0"]);

        assert!(err(&mut db, "SELECT id FROM users WHERE COUNT(*) > 1", &[]).contains("not allowed here"));
        assert!(err(&mut db, "SELECT SUM(COUNT(*)) FROM users", &[]).contains("nested"));
    }

    #[test]
    fn scalar_functions_and_dates() {
        let (_d, _p, mut db) = new_db();
        assert_eq!(
            q(
                &mut db,
                "SELECT LOWER('ABC'), UPPER('abc'), LENGTH('héllo'), COALESCE(NULL, NULL, 3), \
                 SUBSTR('abcdef', 2, 3), ROUND(2.567, 2), ABS(-4), 1 + 2 * 3, 7 / 2, 7 % 4, 'a' || 1"
            ),
            ["abc|ABC|5|3|bcd|2.57|4|7|3|3|a1"]
        );
        assert_eq!(
            q(&mut db, "SELECT NULLIF(1, 1), IFNULL(NULL, 'd'), TRIM('  x  ')"),
            ["NULL|d|x"]
        );
        let r = run(&mut db, "SELECT NOW()");
        assert!(matches!(r.rows[0][0], Value::DateTime(t) if t > 1_600_000_000_000_000));

        run(&mut db, "CREATE TABLE ev (t DATETIME)");
        run(&mut db, "INSERT INTO ev VALUES (1000)");
        assert_eq!(
            q(&mut db, "SELECT t + 5, t - t FROM ev WHERE t > 500"),
            ["@1005|0"]
        );
    }

    #[test]
    fn transactions_through_sql() {
        let (_d, p, mut db) = seeded();
        run(&mut db, "BEGIN");
        run(&mut db, "INSERT INTO users VALUES (6,'F',1,'x')");
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["6"]);
        run(&mut db, "ROLLBACK");
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["5"]);

        run(&mut db, "BEGIN");
        run(&mut db, "INSERT INTO users VALUES (7,'G',1,'x')");
        assert!(db.execute("BEGIN", &[]).is_err());
        run(&mut db, "COMMIT");
        assert!(db.execute("COMMIT", &[]).is_err());
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["6"]);

        drop(db);
        let mut db = Database::open(&p).unwrap();
        assert_eq!(q(&mut db, "SELECT COUNT(*) FROM users"), ["6"]);
    }

    #[test]
    fn ddl_statements() {
        let (_d, p, mut db) = seeded();
        run(&mut db, "CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY)");
        assert!(matches!(
            db.execute("CREATE TABLE users (id INT PRIMARY KEY)", &[]),
            Err(EngineError::TableExists(_))
        ));
        run(&mut db, "DROP TABLE IF EXISTS nope");
        assert!(matches!(
            db.execute("DROP TABLE nope", &[]),
            Err(EngineError::NoSuchTable(_))
        ));
        run(&mut db, "CREATE TABLE tmp (a INT)");
        run(&mut db, "DROP TABLE tmp");
        assert!(matches!(
            db.execute("SELECT * FROM tmp", &[]),
            Err(EngineError::NoSuchTable(_))
        ));

        drop(db);
        let mut db = Database::open(&p).unwrap();
        assert_eq!(q(&mut db, "SELECT name FROM users WHERE id = 1"), ["Arman"]);
    }

    #[test]
    fn errors_are_clear() {
        let (_d, _p, mut db) = seeded();
        assert!(err(&mut db, "SELECT id FROM users WHERE id = ?", &[]).contains("parameter"));
        assert!(err(&mut db, "SELECT 1", &[Value::Int(1)]).contains("parameter"));
        assert!(matches!(
            db.execute("SELEC 1", &[]),
            Err(EngineError::Parse(_))
        ));
        assert!(matches!(
            db.execute("SELECT * FROM nope", &[]),
            Err(EngineError::NoSuchTable(_))
        ));
        assert!(err(&mut db, "SELECT nope FROM users", &[]).contains("unknown column"));
        assert!(err(&mut db, "SELECT u.id FROM users", &[]).contains("unknown table"));
        assert!(err(&mut db, "SELECT 1/0", &[]).contains("division by zero"));
        assert!(err(&mut db, "SELECT *", &[]).contains("FROM"));
        assert!(err(&mut db, "SELECT id FROM users ORDER BY 9", &[]).contains("out of range"));
        assert!(err(&mut db, "SELECT FOO(1)", &[]).contains("unknown function"));
        assert!(err(&mut db, "SELECT 'a' + 1", &[]).contains("not a number"));
        // `name = 5` me Text vs Int compare hota hai.
// Ab ye "unknown" (NULL) return karta hai, error nahi.
// Isliye 0 rows milti hain (koi match nahi).
let r = db.execute("SELECT age FROM users WHERE name = 5", &[]).unwrap();
assert!(r.rows.is_empty(), "text vs int compares to unknown, no rows");
        assert!(err(&mut db, "SELECT id FROM users LIMIT -1", &[]).contains("non-negative"));
    }

    #[test]
fn statements_without_from() {
    let (_d, _p, mut db) = new_db();
    assert_eq!(q(&mut db, "SELECT 1 + 1, 'hi'"), ["2|hi"]);
    assert!(q(&mut db, "SELECT 1 WHERE 1 = 2").is_empty());
    assert_eq!(q(&mut db, "SELECT COUNT(*)"), ["1"]);
    
    // Params wala test yahan direct likh diya hai
    let r = db
        .execute("SELECT ?, ?", &[Value::Int(1), Value::from("x")])
        .unwrap();
    assert_eq!(show(&r), ["1|x"]);
}
}