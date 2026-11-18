// SPDX-License-Identifier: BUSL-1.1
//! Expression evaluation with SQL three-valued logic.

use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use zdb_sql::{BinaryOp, Expr, Literal, UnaryOp};

use crate::error::{EngineError, Result};
use crate::ops::{arith, compare, concat, like_match, sql_err, to_text};
use crate::schema::Column;
use crate::value::Value;

/// The table (and alias) an expression's column names resolve against.
pub(crate) struct Scope<'a> {
    pub table: &'a str,
    pub alias: Option<&'a str>,
    pub columns: &'a [Column],
}

impl Scope<'_> {
    pub(crate) fn matches(&self, qualifier: &str) -> bool {
        qualifier == self.table || self.alias == Some(qualifier)
    }
}

/// Precomputed aggregate values, looked up by the aggregate call expression.
pub(crate) struct AggLookup<'a> {
    pub exprs: &'a [Expr],
    pub values: &'a [Value],
}

impl AggLookup<'_> {
    fn lookup(&self, e: &Expr) -> Option<&Value> {
        let i = self.exprs.iter().position(|x| x == e)?;
        self.values.get(i)
    }
}

/// Everything an expression can see while it is evaluated.
pub(crate) struct EvalCtx<'a> {
    pub scope: Option<&'a Scope<'a>>,
    pub row: &'a [Value],
    pub params: &'a [Value],
    pub aggs: Option<&'a AggLookup<'a>>,
}

pub(crate) fn literal_value(l: &Literal) -> Value {
    match l {
        Literal::Null => Value::Null,
        Literal::Int(i) => Value::Int(*i),
        Literal::Real(f) => Value::Real(*f),
        Literal::Text(s) => Value::Text(s.clone()),
        Literal::Bool(b) => Value::Bool(*b),
        Literal::Blob(b) => Value::Blob(b.clone()),
    }
}

/// SQL truth value of a condition: `None` is "unknown" (NULL).
pub(crate) fn truth(v: &Value) -> Result<Option<bool>> {
    match v {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        Value::Int(i) => Ok(Some(*i != 0)),
        Value::Real(f) => Ok(Some(*f != 0.0)),
        other => sql_err(format!(
            "a condition must be boolean, got {}",
            other.type_name()
        )),
    }
}

fn tri(b: Option<bool>) -> Value {
    b.map_or(Value::Null, Value::Bool)
}

fn negate(v: Value) -> Result<Value> {
    match v {
        Value::Null => Ok(Value::Null),
        Value::Int(i) => match i.checked_neg() {
            Some(n) => Ok(Value::Int(n)),
            None => sql_err("integer overflow"),
        },
        Value::Real(f) => Ok(Value::Real(-f)),
        other => sql_err(format!("cannot negate {}", other.type_name())),
    }
}

fn resolve_column(scope: Option<&Scope<'_>>, table: &Option<String>, name: &str) -> Result<usize> {
    let Some(s) = scope else {
        return sql_err(format!("column '{name}' cannot be used here (no table)"));
    };
    if let Some(t) = table {
        if !s.matches(t) {
            return sql_err(format!("unknown table or alias '{t}'"));
        }
    }
    match s.columns.iter().position(|c| c.name == name) {
        Some(i) => Ok(i),
        None => sql_err(format!("unknown column '{name}'")),
    }
}

pub(crate) fn is_aggregate_name(name: &str) -> bool {
    matches!(name, "COUNT" | "SUM" | "AVG" | "MIN" | "MAX")
}

/// Direct sub-expressions.
pub(crate) fn children(e: &Expr) -> Vec<&Expr> {
    match e {
        Expr::Literal(_) | Expr::Column { .. } | Expr::Param(_) => Vec::new(),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } => vec![&**expr],
        Expr::Binary { left, right, .. } => vec![&**left, &**right],
        Expr::InList { expr, list, .. } => {
            let mut v = vec![&**expr];
            v.extend(list.iter());
            v
        }
        Expr::Between {
            expr, low, high, ..
        } => vec![&**expr, &**low, &**high],
        Expr::Like { expr, pattern, .. } => vec![&**expr, &**pattern],
        Expr::Function { args, .. } => args.iter().collect(),
    }
}

pub(crate) fn contains_aggregate(e: &Expr) -> bool {
    if let Expr::Function { name, .. } = e {
        if is_aggregate_name(name) {
            return true;
        }
    }
    children(e).into_iter().any(contains_aggregate)
}

/// Gather every distinct aggregate call in `e` into `out`.
pub(crate) fn collect_aggregates(e: &Expr, out: &mut Vec<Expr>) -> Result<()> {
    if let Expr::Function { name, args, .. } = e {
        if is_aggregate_name(name) {
            if args.iter().any(contains_aggregate) {
                return sql_err("aggregate functions cannot be nested");
            }
            if !out.contains(e) {
                out.push(e.clone());
            }
            return Ok(());
        }
    }
    for c in children(e) {
        collect_aggregates(c, out)?;
    }
    Ok(())
}

/// `true` if the expression needs no row (no columns, no aggregates).
pub(crate) fn is_const(e: &Expr) -> bool {
    match e {
        Expr::Column { .. } => false,
        Expr::Function { name, .. } if is_aggregate_name(name) => false,
        _ => children(e).into_iter().all(is_const),
    }
}

/// A readable default column name for an unnamed select item.
pub(crate) fn display_name(e: &Expr) -> String {
    match e {
        Expr::Column { name, .. } => name.clone(),
        Expr::Function {
            name,
            args,
            star,
            distinct,
        } => {
            if *star {
                format!("{name}(*)")
            } else {
                let d = if *distinct { "DISTINCT " } else { "" };
                let a: Vec<String> = args.iter().map(display_name).collect();
                format!("{name}({d}{})", a.join(", "))
            }
        }
        Expr::Literal(Literal::Int(i)) => i.to_string(),
        Expr::Literal(Literal::Real(f)) => f.to_string(),
        Expr::Literal(Literal::Text(s)) => format!("'{s}'"),
        Expr::Literal(Literal::Bool(b)) => b.to_string().to_uppercase(),
        Expr::Literal(Literal::Null) => "NULL".to_string(),
        _ => "?column?".to_string(),
    }
}

/// Evaluate an expression.
pub(crate) fn eval(e: &Expr, ctx: &EvalCtx<'_>) -> Result<Value> {
    Ok(match e {
        Expr::Literal(l) => literal_value(l),
        Expr::Column { table, name } => {
            let i = resolve_column(ctx.scope, table, name)?;
            match ctx.row.get(i) {
                Some(v) => v.clone(),
                None => return sql_err("internal error: row is shorter than its schema"),
            }
        }
        Expr::Param(n) => match n.checked_sub(1).and_then(|i| ctx.params.get(i)) {
            Some(v) => v.clone(),
            None => return sql_err(format!("parameter {n} was not supplied")),
        },
        Expr::Unary { op, expr } => {
            let v = eval(expr, ctx)?;
            match op {
                UnaryOp::Neg => negate(v)?,
                UnaryOp::Not => tri(truth(&v)?.map(|b| !b)),
            }
        }
        Expr::Binary { op, left, right } => eval_binary(*op, left, right, ctx)?,
        Expr::IsNull { expr, negated } => Value::Bool(eval(expr, ctx)?.is_null() != *negated),
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let v = eval(expr, ctx)?;
            if v.is_null() {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for item in list {
                let x = eval(item, ctx)?;
                match compare(&v, &x)? {
                    Some(Ordering::Equal) => return Ok(Value::Bool(!*negated)),
                    Some(_) => {}
                    None => saw_null = true,
                }
            }
            if saw_null {
                Value::Null
            } else {
                Value::Bool(*negated)
            }
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let v = eval(expr, ctx)?;
            let lo = eval(low, ctx)?;
            let hi = eval(high, ctx)?;
            let ge = compare(&v, &lo)?.map(|o| o != Ordering::Less);
            let le = compare(&v, &hi)?.map(|o| o != Ordering::Greater);
            let both = match (ge, le) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            };
            tri(both.map(|b| b != *negated))
        }
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            let v = eval(expr, ctx)?;
            let p = eval(pattern, ctx)?;
            if v.is_null() || p.is_null() {
                Value::Null
            } else {
                let (Some(t), Some(pt)) = (to_text(&v), to_text(&p)) else {
                    return sql_err("LIKE needs text operands");
                };
                Value::Bool(like_match(&t, &pt) != *negated)
            }
        }
        Expr::Function {
            name, args, star, ..
        } => {
            if is_aggregate_name(name) {
                match ctx.aggs {
                    Some(a) => match a.lookup(e) {
                        Some(v) => v.clone(),
                        None => return sql_err("internal error: aggregate was not computed"),
                    },
                    None => {
                        return sql_err(format!(
                            "aggregate function {name}() is not allowed here"
                        ))
                    }
                }
            } else {
                if *star {
                    return sql_err(format!("{name}(*) is not valid"));
                }
                let vals = args
                    .iter()
                    .map(|a| eval(a, ctx))
                    .collect::<Result<Vec<_>>>()?;
                call_scalar(name, vals)?
            }
        }
    })
}

fn eval_binary(op: BinaryOp, left: &Expr, right: &Expr, ctx: &EvalCtx<'_>) -> Result<Value> {
    match op {
        BinaryOp::And => {
            let l = truth(&eval(left, ctx)?)?;
            if l == Some(false) {
                return Ok(Value::Bool(false));
            }
            let r = truth(&eval(right, ctx)?)?;
            Ok(tri(match (l, r) {
                (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            }))
        }
        BinaryOp::Or => {
            let l = truth(&eval(left, ctx)?)?;
            if l == Some(true) {
                return Ok(Value::Bool(true));
            }
            let r = truth(&eval(right, ctx)?)?;
            Ok(tri(match (l, r) {
                (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            }))
        }
        _ => {
            let l = eval(left, ctx)?;
            let r = eval(right, ctx)?;
            match op {
                BinaryOp::Eq
                | BinaryOp::Ne
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => {
                    let ord = compare(&l, &r)?;
                    Ok(tri(ord.map(|o| match op {
                        BinaryOp::Eq => o == Ordering::Equal,
                        BinaryOp::Ne => o != Ordering::Equal,
                        BinaryOp::Lt => o == Ordering::Less,
                        BinaryOp::Le => o != Ordering::Greater,
                        BinaryOp::Gt => o == Ordering::Greater,
                        _ => o != Ordering::Less,
                    })))
                }
                BinaryOp::Concat => concat(&l, &r),
                _ => arith(op, &l, &r),
            }
        }
    }
}

fn arg_count(name: &str, args: &[Value], min: usize, max: usize) -> Result<()> {
    if args.len() < min || args.len() > max {
        let want = if min == max {
            min.to_string()
        } else {
            format!("{min} to {max}")
        };
        return sql_err(format!(
            "{name}() takes {want} argument(s), got {}",
            args.len()
        ));
    }
    Ok(())
}

fn int_arg(v: &Value, name: &str) -> Result<i64> {
    match v {
        Value::Int(i) => Ok(*i),
        other => sql_err(format!(
            "{name}() expects an integer, got {}",
            other.type_name()
        )),
    }
}

fn text_arg(v: &Value, name: &str) -> Result<String> {
    match to_text(v) {
        Some(s) => Ok(s),
        None => sql_err(format!("{name}() expects text, got {}", v.type_name())),
    }
}

fn now_micros() -> Result<i64> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| EngineError::Sql("the system clock is before 1970".into()))?;
    i64::try_from(d.as_micros()).map_err(|_| EngineError::Sql("the clock is out of range".into()))
}

/// Built-in scalar functions (names arrive upper-cased from the parser).
fn call_scalar(name: &str, args: Vec<Value>) -> Result<Value> {
    match name {
        "LOWER" | "UPPER" | "TRIM" => {
            arg_count(name, &args, 1, 1)?;
            if args[0].is_null() {
                return Ok(Value::Null);
            }
            let s = text_arg(&args[0], name)?;
            Ok(Value::Text(match name {
                "LOWER" => s.to_lowercase(),
                "UPPER" => s.to_uppercase(),
                _ => s.trim().to_string(),
            }))
        }
        "LENGTH" => {
            arg_count(name, &args, 1, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Blob(b) => Ok(Value::Int(b.len() as i64)),
                other => Ok(Value::Int(text_arg(other, name)?.chars().count() as i64)),
            }
        }
        "ABS" => {
            arg_count(name, &args, 1, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => match i.checked_abs() {
                    Some(a) => Ok(Value::Int(a)),
                    None => sql_err("integer overflow"),
                },
                Value::Real(f) => Ok(Value::Real(f.abs())),
                other => sql_err(format!("ABS() expects a number, got {}", other.type_name())),
            }
        }
        "ROUND" => {
            arg_count(name, &args, 1, 2)?;
            if args[0].is_null() {
                return Ok(Value::Null);
            }
            let digits = if args.len() == 2 {
                int_arg(&args[1], name)?.clamp(0, 15) as i32
            } else {
                0
            };
            match &args[0] {
                Value::Int(i) => Ok(Value::Int(*i)),
                Value::Real(f) => {
                    let m = 10f64.powi(digits);
                    Ok(Value::Real((f * m).round() / m))
                }
                other => sql_err(format!(
                    "ROUND() expects a number, got {}",
                    other.type_name()
                )),
            }
        }
        "COALESCE" => {
            if args.is_empty() {
                return sql_err("COALESCE() needs at least one argument");
            }
            Ok(args
                .into_iter()
                .find(|v| !v.is_null())
                .unwrap_or(Value::Null))
        }
        "IFNULL" => {
            arg_count(name, &args, 2, 2)?;
            Ok(if args[0].is_null() {
                args[1].clone()
            } else {
                args[0].clone()
            })
        }
        "NULLIF" => {
            arg_count(name, &args, 2, 2)?;
            if compare(&args[0], &args[1])? == Some(Ordering::Equal) {
                Ok(Value::Null)
            } else {
                Ok(args[0].clone())
            }
        }
        "SUBSTR" | "SUBSTRING" => {
            arg_count(name, &args, 2, 3)?;
            if args.iter().any(Value::is_null) {
                return Ok(Value::Null);
            }
            let s = text_arg(&args[0], name)?;
            let start = int_arg(&args[1], name)?;
            let begin = if start >= 1 { (start - 1) as usize } else { 0 };
            let len = if args.len() == 3 {
                int_arg(&args[2], name)?.max(0) as usize
            } else {
                usize::MAX
            };
            Ok(Value::Text(s.chars().skip(begin).take(len).collect()))
        }
        "NOW" => {
            arg_count(name, &args, 0, 0)?;
            Ok(Value::DateTime(now_micros()?))
        }
        _ => sql_err(format!("unknown function {name}()")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(e: &str, params: &[Value]) -> Result<Value> {
        let p = zdb_sql::parse(&format!("SELECT {e}")).unwrap();
        let zdb_sql::Statement::Select(s) = p.statement else {
            panic!("not a select")
        };
        let zdb_sql::SelectItem::Expr { expr, .. } = &s.projection[0] else {
            panic!("not an expression")
        };
        eval(
            expr,
            &EvalCtx {
                scope: None,
                row: &[],
                params,
                aggs: None,
            },
        )
    }

    fn v(e: &str) -> Value {
        ev(e, &[]).unwrap()
    }

    #[test]
    fn three_valued_logic() {
        assert_eq!(v("NULL AND FALSE"), Value::Bool(false));
        assert_eq!(v("NULL AND TRUE"), Value::Null);
        assert_eq!(v("NULL OR TRUE"), Value::Bool(true));
        assert_eq!(v("NULL OR FALSE"), Value::Null);
        assert_eq!(v("NOT NULL"), Value::Null);
        assert_eq!(v("NOT FALSE"), Value::Bool(true));
        assert_eq!(v("NULL = NULL"), Value::Null);
        assert_eq!(v("NULL IS NULL"), Value::Bool(true));
        assert_eq!(v("1 IS NULL"), Value::Bool(false));
    }

    #[test]
    fn in_between_like() {
        assert_eq!(v("1 IN (1, NULL)"), Value::Bool(true));
        assert_eq!(v("2 IN (1, NULL)"), Value::Null);
        assert_eq!(v("2 NOT IN (1, 3)"), Value::Bool(true));
        assert_eq!(v("2 NOT IN (1, NULL)"), Value::Null);
        assert_eq!(v("NULL IN (1)"), Value::Null);
        assert_eq!(v("5 BETWEEN 1 AND 10"), Value::Bool(true));
        assert_eq!(v("5 NOT BETWEEN 1 AND 10"), Value::Bool(false));
        assert_eq!(v("NULL BETWEEN 1 AND 2"), Value::Null);
        assert_eq!(v("15 BETWEEN NULL AND 10"), Value::Bool(false));
        assert_eq!(v("'abc' LIKE 'A%'"), Value::Bool(true));
        assert_eq!(v("'abc' NOT LIKE 'A%'"), Value::Bool(false));
        assert_eq!(v("NULL LIKE 'a'"), Value::Null);
    }

    #[test]
    fn arithmetic_and_comparison() {
        assert_eq!(v("1 + 2 * 3"), Value::Int(7));
        assert_eq!(v("-(-3)"), Value::Int(3));
        assert_eq!(v("1 = 1.0"), Value::Bool(true));
        assert_eq!(v("'a' < 'b'"), Value::Bool(true));
        assert_eq!(v("'x' || 'y'"), Value::from("xy"));
        assert!(ev("1 / 0", &[]).is_err());
        assert_eq!(v("'a' < 1"), Value::Null);
    }

    #[test]
    fn parameters() {
        assert_eq!(ev("? + ?", &[Value::Int(2), Value::Int(3)]).unwrap(), Value::Int(5));
        assert_eq!(ev("$2", &[Value::Int(1), Value::from("b")]).unwrap(), Value::from("b"));
        assert!(ev("?", &[]).is_err());
    }

    #[test]
    fn aggregates_and_unknown_functions_are_rejected_here() {
        let e = ev("COUNT(*)", &[]).unwrap_err().to_string();
        assert!(e.contains("not allowed here"), "{e}");
        let e = ev("NOPE(1)", &[]).unwrap_err().to_string();
        assert!(e.contains("unknown function"), "{e}");
        assert!(ev("LOWER()", &[]).is_err());
        assert!(ev("nope", &[]).is_err());
    }

    #[test]
    fn expression_helpers() {
        let parse = |s: &str| -> Expr {
            let p = zdb_sql::parse(&format!("SELECT {s}")).unwrap();
            let zdb_sql::Statement::Select(sel) = p.statement else {
                panic!()
            };
            match sel.projection.into_iter().next() {
                Some(zdb_sql::SelectItem::Expr { expr, .. }) => expr,
                _ => panic!(),
            }
        };
        assert!(contains_aggregate(&parse("SUM(a) + 1")));
        assert!(!contains_aggregate(&parse("a + 1")));
        assert!(is_const(&parse("1 + ? * 2")));
        assert!(is_const(&parse("NOW()")));
        assert!(!is_const(&parse("a + 1")));
        let mut out = Vec::new();
        collect_aggregates(&parse("COUNT(*) + COUNT(*) + SUM(x)"), &mut out).unwrap();
        assert_eq!(out.len(), 2);
        assert!(collect_aggregates(&parse("SUM(COUNT(*))"), &mut Vec::new()).is_err());
        assert_eq!(display_name(&parse("COUNT(*)")), "COUNT(*)");
        assert_eq!(display_name(&parse("SUM(price)")), "SUM(price)");
        assert_eq!(display_name(&parse("a + 1")), "?column?");
    }
}