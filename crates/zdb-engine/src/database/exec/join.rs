// SPDX-License-Identifier: BUSL-1.1
//! JOIN execution (`INNER JOIN` and `LEFT JOIN`).
//!
//! The joined rows are built first (a hash join when the ON clause has
//! equalities between columns of the same type, otherwise a nested loop).
//! The rest of the query (WHERE, GROUP BY, HAVING, DISTINCT, ORDER BY, LIMIT)
//! then runs through the same pipeline as single-table queries. To make that
//! possible, every column reference is rewritten to a synthetic column
//! `c<N>` that points into the combined row, and every output column gets
//! an explicit name.

use std::collections::HashMap;

use zdb_sql::{BinaryOp, Expr, JoinKind, OrderBy, Select, SelectItem};

use crate::error::{EngineError, Result};
use crate::eval::{display_name, eval, truth, EvalCtx, Scope};
use crate::ops::{group_key, sql_err};
use crate::result::QueryResult;
use crate::schema::Column;
use crate::value::{DataType, Row, Value};

use super::{eval_count, run_select};
use crate::database::Database;

/// Refuse joins that would produce more rows than this (protects memory).
const MAX_JOIN_ROWS: usize = 2_000_000;

fn check_size(n: usize) -> Result<()> {
    if n >= MAX_JOIN_ROWS {
        sql_err("the join produces too many rows; add a more selective ON or WHERE condition")
    } else {
        Ok(())
    }
}

/// One table taking part in the join and where its columns start in the
/// combined row.
struct Binding {
    name: String,
    alias: Option<String>,
    offset: usize,
    columns: Vec<String>,
    types: Vec<DataType>,
}

impl Binding {
    fn matches(&self, qualifier: &str) -> bool {
        self.name == qualifier || self.alias.as_deref() == Some(qualifier)
    }

    fn id(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
}

/// Index into the combined row for `table.name` (or an unqualified `name`).
fn resolve(bindings: &[Binding], table: &Option<String>, name: &str) -> Result<usize> {
    match table {
        Some(t) => {
            let mut found = bindings.iter().filter(|b| b.matches(t));
            let Some(b) = found.next() else {
                return sql_err(format!("unknown table or alias '{t}'"));
            };
            if found.next().is_some() {
                return sql_err(format!("table or alias '{t}' is ambiguous"));
            }
            match b.columns.iter().position(|c| c == name) {
                Some(i) => Ok(b.offset + i),
                None => sql_err(format!("table '{t}' has no column '{name}'")),
            }
        }
        None => {
            let mut hit = None;
            for b in bindings {
                if let Some(i) = b.columns.iter().position(|c| c == name) {
                    if hit.is_some() {
                        return sql_err(format!(
                            "column '{name}' is ambiguous; write it as table.column"
                        ));
                    }
                    hit = Some(b.offset + i);
                }
            }
            hit.ok_or_else(|| EngineError::Sql(format!("unknown column '{name}'")))
        }
    }
}

/// Rebuild `e` with every column reference replaced by `c<index>`.
fn map_expr(
    e: &Expr,
    f: &mut dyn FnMut(&Option<String>, &str) -> Result<usize>,
) -> Result<Expr> {
    Ok(match e {
        Expr::Literal(_) | Expr::Param(_) => e.clone(),
        Expr::Column { table, name } => Expr::Column {
            table: None,
            name: format!("c{}", f(table, name)?),
        },
        Expr::Unary { op, expr } => Expr::Unary {
            op: *op,
            expr: Box::new(map_expr(expr, f)?),
        },
        Expr::Binary { op, left, right } => Expr::Binary {
            op: *op,
            left: Box::new(map_expr(left, f)?),
            right: Box::new(map_expr(right, f)?),
        },
        Expr::IsNull { expr, negated } => Expr::IsNull {
            expr: Box::new(map_expr(expr, f)?),
            negated: *negated,
        },
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let mut mapped = Vec::with_capacity(list.len());
            for x in list {
                mapped.push(map_expr(x, f)?);
            }
            Expr::InList {
                expr: Box::new(map_expr(expr, f)?),
                list: mapped,
                negated: *negated,
            }
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => Expr::Between {
            expr: Box::new(map_expr(expr, f)?),
            low: Box::new(map_expr(low, f)?),
            high: Box::new(map_expr(high, f)?),
            negated: *negated,
        },
        Expr::Like {
            expr,
            pattern,
            negated,
        } => Expr::Like {
            expr: Box::new(map_expr(expr, f)?),
            pattern: Box::new(map_expr(pattern, f)?),
            negated: *negated,
        },
        Expr::Function {
            name,
            args,
            star,
            distinct,
        } => {
            let mut mapped = Vec::with_capacity(args.len());
            for a in args {
                mapped.push(map_expr(a, f)?);
            }
            Expr::Function {
                name: name.clone(),
                args: mapped,
                star: *star,
                distinct: *distinct,
            }
        }
    })
}

/// `c7` gives `Some(7)`.
fn col_index(e: &Expr) -> Option<usize> {
    match e {
        Expr::Column { table: None, name } => name.strip_prefix('c')?.parse().ok(),
        _ => None,
    }
}

fn conjuncts(e: Expr, out: &mut Vec<Expr>) {
    match e {
        Expr::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => {
            conjuncts(*left, out);
            conjuncts(*right, out);
        }
        other => out.push(other),
    }
}

fn and_all(parts: Vec<Expr>) -> Option<Expr> {
    parts.into_iter().reduce(|a, b| Expr::Binary {
        op: BinaryOp::And,
        left: Box::new(a),
        right: Box::new(b),
    })
}

/// An ON clause split into hashable equalities and the rest.
struct EquiPlan {
    /// `(column in the left rows, column in the right rows)`
    pairs: Vec<(usize, usize)>,
    residual: Option<Expr>,
}

fn plan(on: Expr, left_width: usize, types: &[DataType]) -> EquiPlan {
    let mut parts = Vec::new();
    conjuncts(on, &mut parts);
    let mut pairs = Vec::new();
    let mut rest = Vec::new();
    for p in parts {
        let pair = match &p {
            Expr::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } => match (col_index(left), col_index(right)) {
                (Some(a), Some(b)) if a < left_width && b >= left_width && types[a] == types[b] => {
                    Some((a, b - left_width))
                }
                (Some(a), Some(b)) if b < left_width && a >= left_width && types[a] == types[b] => {
                    Some((b, a - left_width))
                }
                _ => None,
            },
            _ => None,
        };
        match pair {
            Some(pp) => pairs.push(pp),
            None => rest.push(p),
        }
    }
    EquiPlan {
        pairs,
        residual: and_all(rest),
    }
}

fn join_rows(
    left: Vec<Row>,
    right: &[Row],
    right_width: usize,
    kind: JoinKind,
    ep: &EquiPlan,
    scope: &Scope<'_>,
    params: &[Value],
) -> Result<Vec<Row>> {
    let mut out: Vec<Row> = Vec::new();
    let accept = |combined: &Row| -> Result<bool> {
        match &ep.residual {
            None => Ok(true),
            Some(r) => {
                let ctx = EvalCtx {
                    scope: Some(scope),
                    row: combined,
                    params,
                    aggs: None,
                };
                Ok(truth(&eval(r, &ctx)?)? == Some(true))
            }
        }
    };
    let null_right: Vec<Value> = vec![Value::Null; right_width];

    if !ep.pairs.is_empty() {
        // Hash join: index the right side by its key columns.
        let mut table: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (i, r) in right.iter().enumerate() {
            let key: Vec<Value> = ep.pairs.iter().map(|&(_, rc)| r[rc].clone()).collect();
            if key.iter().any(Value::is_null) {
                continue; // NULL never equals anything
            }
            table.entry(group_key(&key)).or_default().push(i);
        }
        for l in left {
            let key: Vec<Value> = ep.pairs.iter().map(|&(lc, _)| l[lc].clone()).collect();
            let mut matched = false;
            if !key.iter().any(Value::is_null) {
                if let Some(candidates) = table.get(&group_key(&key)) {
                    for &ri in candidates {
                        let mut combined = l.clone();
                        combined.extend_from_slice(&right[ri]);
                        if accept(&combined)? {
                            matched = true;
                            check_size(out.len())?;
                            out.push(combined);
                        }
                    }
                }
            }
            if !matched && kind == JoinKind::Left {
                let mut padded = l;
                padded.extend(null_right.iter().cloned());
                out.push(padded);
            }
        }
    } else {
        // Nested loop: every pair is tested against the ON clause.
        let mut buf: Row = Vec::new();
        for l in left {
            let mut matched = false;
            for r in right {
                buf.clear();
                buf.extend_from_slice(&l);
                buf.extend_from_slice(r);
                if accept(&buf)? {
                    matched = true;
                    check_size(out.len())?;
                    out.push(buf.clone());
                }
            }
            if !matched && kind == JoinKind::Left {
                let mut padded = l;
                padded.extend(null_right.iter().cloned());
                out.push(padded);
            }
        }
    }
    Ok(out)
}

fn named_column(index: usize, name: &str) -> SelectItem {
    SelectItem::Expr {
        expr: Expr::Column {
            table: None,
            name: format!("c{index}"),
        },
        alias: Some(name.to_string()),
    }
}

impl Database {
    /// Run a SELECT that has one or more JOINs.
    pub(super) fn exec_join(&self, sel: &Select, params: &[Value]) -> Result<QueryResult> {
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

        let Some(first) = &sel.from else {
            return sql_err("a JOIN needs a FROM table");
        };
        let mut refs = vec![first];
        refs.extend(sel.joins.iter().map(|j| &j.table));

        let mut metas = Vec::with_capacity(refs.len());
        let mut bindings: Vec<Binding> = Vec::with_capacity(refs.len());
        let mut total = 0usize;
        for t in &refs {
            let meta = self.load_meta(&t.name)?;
            bindings.push(Binding {
                name: t.name.clone(),
                alias: t.alias.clone(),
                offset: total,
                columns: meta.schema.columns.iter().map(|c| c.name.clone()).collect(),
                types: meta.schema.columns.iter().map(|c| c.data_type).collect(),
            });
            total += meta.schema.columns.len();
            metas.push(meta);
        }
        for (i, b) in bindings.iter().enumerate() {
            if bindings[..i].iter().any(|o| o.id() == b.id()) {
                return sql_err(format!(
                    "table or alias '{}' is used twice; give one of them an alias",
                    b.id()
                ));
            }
        }

        let all_types: Vec<DataType> = bindings.iter().flat_map(|b| b.types.iter().copied()).collect();
        let synth: Vec<Column> = all_types
            .iter()
            .enumerate()
            .map(|(i, t)| Column {
                name: format!("c{i}"),
                data_type: *t,
                nullable: true,
                default: None,
                auto_increment: false,
                default_now: false,
            })
            .collect();
        let scope = Scope {
            table: "join",
            alias: None,
            columns: &synth,
        };

        let load = |idx: usize| -> Result<Vec<Row>> {
            Ok(self
                .source_rows(&metas[idx], None, None, params, None)?
                .into_iter()
                .map(|(_, row)| row)
                .collect())
        };

        // Build the joined rows, one JOIN at a time.
        let mut rows: Vec<Row> = load(0)?;
        let mut left_width = bindings[0].columns.len();
        for (k, join) in sel.joins.iter().enumerate() {
            let right_idx = k + 1;
            let right_rows = load(right_idx)?;
            let right_width = bindings[right_idx].columns.len();
            let visible = &bindings[..=right_idx];
            let on = map_expr(&join.on, &mut |t, n| resolve(visible, t, n))?;
            let ep = plan(on, left_width, &all_types);
            rows = join_rows(rows, &right_rows, right_width, join.kind, &ep, &scope, params)?;
            left_width += right_width;
        }

        let mut resolver = |t: &Option<String>, n: &str| resolve(&bindings, t, n);

        // WHERE runs on the joined rows.
        if let Some(w) = &sel.where_clause {
            let w2 = map_expr(w, &mut resolver)?;
            let mut kept = Vec::with_capacity(rows.len());
            for row in rows {
                let keep = {
                    let ctx = EvalCtx {
                        scope: Some(&scope),
                        row: &row,
                        params,
                        aggs: None,
                    };
                    truth(&eval(&w2, &ctx)?)? == Some(true)
                };
                if keep {
                    kept.push(row);
                }
            }
            rows = kept;
        }

        // Projection: every output column gets an explicit name.
        let mut items: Vec<SelectItem> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        for item in &sel.projection {
            match item {
                SelectItem::Wildcard => {
                    for b in &bindings {
                        for (i, c) in b.columns.iter().enumerate() {
                            items.push(named_column(b.offset + i, c));
                            names.push(c.clone());
                        }
                    }
                }
                SelectItem::QualifiedWildcard(q) => {
                    let mut found = bindings.iter().filter(|b| b.matches(q));
                    let Some(b) = found.next() else {
                        return sql_err(format!("unknown table or alias '{q}'"));
                    };
                    if found.next().is_some() {
                        return sql_err(format!("table or alias '{q}' is ambiguous"));
                    }
                    for (i, c) in b.columns.iter().enumerate() {
                        items.push(named_column(b.offset + i, c));
                        names.push(c.clone());
                    }
                }
                SelectItem::Expr { expr, alias } => {
                    let name = alias.clone().unwrap_or_else(|| display_name(expr));
                    let rewritten = map_expr(expr, &mut resolver)?;
                    items.push(SelectItem::Expr {
                        expr: rewritten,
                        alias: Some(name.clone()),
                    });
                    names.push(name);
                }
            }
        }

        let mut group_by = Vec::with_capacity(sel.group_by.len());
        for g in &sel.group_by {
            group_by.push(map_expr(g, &mut resolver)?);
        }
        let having = match &sel.having {
            Some(h) => Some(map_expr(h, &mut resolver)?),
            None => None,
        };
        let mut order_by = Vec::with_capacity(sel.order_by.len());
        for o in &sel.order_by {
            // A bare name that is an output name stays as it is, so the
            // ORDER BY can refer to aliases like in single-table queries.
            let is_output_name = matches!(
                &o.expr,
                Expr::Column { table: None, name } if names.iter().any(|n| n == name)
            );
            let expr = if is_output_name {
                o.expr.clone()
            } else {
                map_expr(&o.expr, &mut resolver)?
            };
            order_by.push(OrderBy { expr, desc: o.desc });
        }

        let rewritten = Select {
            distinct: sel.distinct,
            projection: items,
            from: None,
            joins: Vec::new(),
            where_clause: None,
            group_by,
            having,
            order_by,
            limit: None,
            offset: None,
        };
        run_select(&rewritten, Some(&scope), rows, params, limit, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn q(db: &mut Database, sql: &str) -> Vec<String> {
        db.execute(sql, &[])
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
            .rows
            .iter()
            .map(|r| r.iter().map(cell).collect::<Vec<_>>().join("|"))
            .collect()
    }

    fn err(db: &mut Database, sql: &str) -> String {
        db.execute(sql, &[]).unwrap_err().to_string()
    }

    fn seeded() -> (tempfile::TempDir, PathBuf, Database) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("j.zdb");
        let mut db = Database::create(&p).unwrap();
        for sql in [
            "CREATE TABLE users (id INT PRIMARY KEY, name TEXT NOT NULL)",
            "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT, item TEXT NOT NULL, qty INT NOT NULL)",
            "INSERT INTO users VALUES (1,'Arman'), (2,'Bilal'), (3,'Chand')",
            "INSERT INTO orders VALUES (10,1,'pen',2), (11,1,'ink',1), (12,2,'pad',5), (13,NULL,'ghost',9), (14,99,'orphan',1)",
        ] {
            db.execute(sql, &[]).unwrap();
        }
        (d, p, db)
    }

    #[test]
    fn inner_join_drops_unmatched_rows() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT u.name, o.item FROM users u JOIN orders o ON o.user_id = u.id ORDER BY o.id"),
            ["Arman|pen", "Arman|ink", "Bilal|pad"]
        );
        assert_eq!(
            q(&mut db, "SELECT COUNT(*) FROM users u INNER JOIN orders o ON u.id = o.user_id"),
            ["3"]
        );
    }

    #[test]
    fn left_join_keeps_unmatched_left_rows() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT u.name, o.item FROM users u LEFT JOIN orders o ON o.user_id = u.id ORDER BY u.id, o.id"),
            ["Arman|pen", "Arman|ink", "Bilal|pad", "Chand|NULL"]
        );
        // anti-join: users without orders
        assert_eq!(
            q(&mut db, "SELECT u.name FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE o.id IS NULL"),
            ["Chand"]
        );
    }

    #[test]
    fn aggregates_over_joins() {
        let (_d, _p, mut db) = seeded();
        let r = db
            .execute(
                "SELECT u.name, COUNT(o.id) AS n, SUM(o.qty) FROM users u LEFT JOIN orders o \
                 ON o.user_id = u.id GROUP BY u.name ORDER BY u.name",
                &[],
            )
            .unwrap();
        assert_eq!(r.columns, ["name", "n", "SUM(qty)"]);
        let rows: Vec<String> = r
            .rows
            .iter()
            .map(|row| row.iter().map(cell).collect::<Vec<_>>().join("|"))
            .collect();
        assert_eq!(rows, ["Arman|2|3", "Bilal|1|5", "Chand|0|NULL"]);

        assert_eq!(
            q(&mut db, "SELECT u.name FROM users u JOIN orders o ON o.user_id = u.id GROUP BY u.name HAVING COUNT(*) > 1"),
            ["Arman"]
        );
    }

    #[test]
    fn wildcards_keep_column_names_and_order() {
        let (_d, _p, mut db) = seeded();
        let r = db
            .execute("SELECT * FROM users u JOIN orders o ON o.user_id = u.id WHERE o.id = 12", &[])
            .unwrap();
        assert_eq!(r.columns, ["id", "name", "id", "user_id", "item", "qty"]);
        assert_eq!(cell(&r.rows[0][1]), "Bilal");
        assert_eq!(
            q(&mut db, "SELECT o.* FROM users u JOIN orders o ON o.user_id = u.id WHERE u.id = 2"),
            ["12|2|pad|5"]
        );
        assert_eq!(
            q(&mut db, "SELECT u.* FROM users u JOIN orders o ON o.user_id = u.id WHERE o.id = 12"),
            ["2|Bilal"]
        );
    }

    #[test]
    fn name_problems_are_reported_clearly() {
        let (_d, _p, mut db) = seeded();
        let from = "FROM users u JOIN orders o ON o.user_id = u.id";
        assert!(err(&mut db, &format!("SELECT id {from}")).contains("ambiguous"));
        assert!(err(&mut db, &format!("SELECT u.nope {from}")).contains("no column"));
        assert!(err(&mut db, &format!("SELECT x.id {from}")).contains("unknown table"));
        assert!(err(&mut db, &format!("SELECT nope {from}")).contains("unknown column"));
        assert!(err(&mut db, &format!("SELECT z.* {from}")).contains("unknown table"));
        assert!(err(&mut db, "SELECT * FROM users JOIN users ON 1 = 1").contains("used twice"));
        assert!(matches!(
            db.execute("SELECT * FROM users u JOIN nope n ON 1 = 1", &[]),
            Err(EngineError::NoSuchTable(_))
        ));
        assert!(err(&mut db, "SELECT * FROM users u JOIN orders o ON u.bogus = o.id").contains("no column"));
    }

    #[test]
    fn self_joins_need_aliases_and_use_a_nested_loop() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT a.name, b.name FROM users a JOIN users b ON a.id < b.id ORDER BY a.id, b.id"),
            ["Arman|Bilal", "Arman|Chand", "Bilal|Chand"]
        );
    }

    #[test]
    fn on_clauses_may_mix_equality_and_other_conditions() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT u.name, o.item FROM users u JOIN orders o ON o.user_id = u.id AND o.qty > 1 ORDER BY o.id"),
            ["Arman|pen", "Bilal|pad"]
        );
        // a LEFT JOIN keeps the left row when only the residual fails
        assert_eq!(
            q(&mut db, "SELECT u.name, o.item FROM users u LEFT JOIN orders o ON o.user_id = u.id AND o.qty > 4 ORDER BY u.id"),
            ["Arman|NULL", "Bilal|pad", "Chand|NULL"]
        );
    }

    #[test]
    fn equality_across_different_types_still_works() {
        let (_d, _p, mut db) = seeded();
        db.execute("CREATE TABLE tags (user_ref TEXT, tag TEXT)", &[]).unwrap();
        db.execute("INSERT INTO tags VALUES ('1','a'), ('2','b'), ('x','c')", &[]).unwrap();
        assert_eq!(
            q(&mut db, "SELECT u.name, t.tag FROM users u JOIN tags t ON t.user_ref = u.id ORDER BY u.id"),
            ["Arman|a", "Bilal|b"]
        );
    }

    #[test]
    fn three_way_joins() {
        let (_d, _p, mut db) = seeded();
        db.execute("CREATE TABLE notes (order_id INT, note TEXT)", &[]).unwrap();
        db.execute("INSERT INTO notes VALUES (10,'gift'), (12,'urgent'), (99,'lost')", &[]).unwrap();
        assert_eq!(
            q(&mut db, "SELECT u.name, o.item, n.note FROM users u JOIN orders o ON o.user_id = u.id \
                        JOIN notes n ON n.order_id = o.id ORDER BY o.id"),
            ["Arman|pen|gift", "Bilal|pad|urgent"]
        );
        assert_eq!(
            q(&mut db, "SELECT u.name, o.item, n.note FROM users u JOIN orders o ON o.user_id = u.id \
                        LEFT JOIN notes n ON n.order_id = o.id ORDER BY o.id"),
            ["Arman|pen|gift", "Arman|ink|NULL", "Bilal|pad|urgent"]
        );
    }

    #[test]
    fn distinct_order_limit_aliases_and_parameters() {
        let (_d, _p, mut db) = seeded();
        assert_eq!(
            q(&mut db, "SELECT DISTINCT u.name FROM users u JOIN orders o ON o.user_id = u.id ORDER BY u.name"),
            ["Arman", "Bilal"]
        );
        assert_eq!(
            q(&mut db, "SELECT o.item FROM users u JOIN orders o ON o.user_id = u.id ORDER BY o.id LIMIT 2 OFFSET 1"),
            ["ink", "pad"]
        );
        assert_eq!(
            q(&mut db, "SELECT u.name AS who, o.item FROM users u JOIN orders o ON o.user_id = u.id ORDER BY who DESC, o.id"),
            ["Bilal|pad", "Arman|pen", "Arman|ink"]
        );
        assert_eq!(
            q(&mut db, "SELECT o.item FROM users u JOIN orders o ON o.user_id = u.id ORDER BY 1"),
            ["ink", "pad", "pen"]
        );
        let r = db
            .execute(
                "SELECT o.item FROM users u JOIN orders o ON o.user_id = u.id WHERE u.name = ? ORDER BY o.id",
                &[Value::from("Arman")],
            )
            .unwrap();
        assert_eq!(r.rows.len(), 2);
        assert_eq!(cell(&r.rows[0][0]), "pen");
    }

    #[test]
    fn hash_join_and_nested_loop_agree_on_random_data() {
        let (_d, _p, mut db) = seeded();
        db.execute("CREATE TABLE a (id INT PRIMARY KEY, k INT)", &[]).unwrap();
        db.execute("CREATE TABLE b (id INT PRIMARY KEY, k INT)", &[]).unwrap();
        let mut rng = Rng(0xABCD_EF01_2345_6789);
        let (mut ak, mut bk) = (Vec::new(), Vec::new());
        db.begin().unwrap();
        for i in 0..250i64 {
            let ka = (rng.next() % 40) as i64;
            let kb = (rng.next() % 40) as i64;
            db.insert("a", vec![Value::Int(i), Value::Int(ka)]).unwrap();
            db.insert("b", vec![Value::Int(i), Value::Int(kb)]).unwrap();
            ak.push(ka);
            bk.push(kb);
        }
        db.commit().unwrap();
        let expected: usize = ak.iter().map(|x| bk.iter().filter(|y| *y == x).count()).sum();

        let hash = q(&mut db, "SELECT COUNT(*) FROM a JOIN b ON a.k = b.k");
        let nested = q(&mut db, "SELECT COUNT(*) FROM a JOIN b ON a.k + 0 = b.k");
        assert_eq!(hash, [expected.to_string()]);
        assert_eq!(nested, hash, "both strategies must give the same answer");

        let left_hash = q(&mut db, "SELECT COUNT(*) FROM a LEFT JOIN b ON a.k = b.k AND b.id < 100");
        let left_nested = q(&mut db, "SELECT COUNT(*) FROM a LEFT JOIN b ON a.k + 0 = b.k AND b.id < 100");
        assert_eq!(left_hash, left_nested);
    }

    #[test]
    fn a_runaway_join_is_stopped() {
        let (_d, _p, mut db) = seeded();
        db.execute("CREATE TABLE big (id INT PRIMARY KEY)", &[]).unwrap();
        db.begin().unwrap();
        for i in 0..1500i64 {
            db.insert("big", vec![Value::Int(i)]).unwrap();
        }
        db.commit().unwrap();
        // 1500 x 1500 = 2.25 million combinations, over the 2 million limit
        let e = err(&mut db, "SELECT COUNT(*) FROM big x JOIN big y ON 1 = 1");
        assert!(e.contains("too many rows"), "{e}");
    }
}