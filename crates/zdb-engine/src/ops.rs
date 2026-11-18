// SPDX-License-Identifier: BUSL-1.1
//! Value-level SQL operations: comparison, arithmetic, LIKE, coercion and
//! grouping keys.

use std::cmp::Ordering;

use zdb_sql::BinaryOp;

use crate::error::{EngineError, Result};
use crate::value::{DataType, Value};

pub(crate) fn sql_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(EngineError::Sql(msg.into()))
}

/// Parse text as a number (`"42"` becomes `Int`, `"1.5"` becomes `Real`).
pub(crate) fn parse_numeric(s: &str) -> Option<Value> {
    let t = s.trim();
    if let Ok(i) = t.parse::<i64>() {
        return Some(Value::Int(i));
    }
    match t.parse::<f64>() {
        Ok(f) if f.is_finite() => Some(Value::Real(f)),
        _ => None,
    }
}

/// Text form of a value, if it has one.
pub(crate) fn to_text(v: &Value) -> Option<String> {
    match v {
        Value::Text(s) | Value::Json(s) => Some(s.clone()),
        Value::Int(i) | Value::DateTime(i) => Some(i.to_string()),
        Value::Real(f) => Some(f.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null | Value::Blob(_) => None,
    }
}

/// SQL comparison: `None` means "unknown" (a NULL was involved).
/// Numbers compare across `Int`/`Real`; numeric text is compared as a number
/// against numbers; non-numeric text is never equal to a number (it does not
/// cause an error, because joins may hit mismatched types).
pub(crate) fn compare(a: &Value, b: &Value) -> Result<Option<Ordering>> {
    Ok(match (a, b) {
        (Value::Null, _) | (_, Value::Null) => None,
        (Value::Int(x), Value::Int(y)) => Some(x.cmp(y)),
        (Value::Int(x), Value::Real(y)) => (*x as f64).partial_cmp(y),
        (Value::Real(x), Value::Int(y)) => x.partial_cmp(&(*y as f64)),
        (Value::Real(x), Value::Real(y)) => x.partial_cmp(y),
        (Value::Text(x), Value::Text(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        (Value::DateTime(x), Value::DateTime(y))
        | (Value::DateTime(x), Value::Int(y))
        | (Value::Int(x), Value::DateTime(y)) => Some(x.cmp(y)),
        (Value::Json(x), Value::Json(y))
        | (Value::Text(x), Value::Json(y))
        | (Value::Json(x), Value::Text(y)) => Some(x.cmp(y)),
        (Value::Blob(x), Value::Blob(y)) => Some(x.cmp(y)),
        (Value::Int(_) | Value::Real(_), Value::Text(t)) => match parse_numeric(t) {
            Some(n) => return compare(a, &n),
            None => return Ok(None),
        },
        (Value::Text(t), Value::Int(_) | Value::Real(_)) => match parse_numeric(t) {
            Some(n) => return compare(&n, b),
            None => return Ok(None),
        },
        _ => return cannot_compare(a, b),
    })
}

fn cannot_compare<T>(a: &Value, b: &Value) -> Result<T> {
    sql_err(format!(
        "cannot compare {} with {}",
        a.type_name(),
        b.type_name()
    ))
}

fn rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Int(_) | Value::Real(_) => 2,
        Value::DateTime(_) => 3,
        Value::Text(_) => 4,
        Value::Json(_) => 5,
        Value::Blob(_) => 6,
    }
}

/// A total order over all values (for ORDER BY, MIN and MAX):
/// NULL first, then by type, then by value.
pub(crate) fn total_cmp(a: &Value, b: &Value) -> Ordering {
    let (ra, rb) = (rank(a), rank(b));
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Int(x), Value::Real(y)) => (*x as f64).partial_cmp(y).unwrap_or(Ordering::Equal),
        (Value::Real(x), Value::Int(y)) => x.partial_cmp(&(*y as f64)).unwrap_or(Ordering::Equal),
        (Value::Real(x), Value::Real(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (Value::DateTime(x), Value::DateTime(y)) => x.cmp(y),
        (Value::Text(x), Value::Text(y)) => x.cmp(y),
        (Value::Json(x), Value::Json(y)) => x.cmp(y),
        (Value::Blob(x), Value::Blob(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

enum Num {
    I(i64),
    F(f64),
}

impl Num {
    fn as_f64(&self) -> f64 {
        match self {
            Num::I(i) => *i as f64,
            Num::F(f) => *f,
        }
    }
}

fn numeric(v: &Value) -> Result<Num> {
    match v {
        Value::Int(i) => Ok(Num::I(*i)),
        Value::Real(f) => Ok(Num::F(*f)),
        Value::Text(t) => match parse_numeric(t) {
            Some(Value::Int(i)) => Ok(Num::I(i)),
            Some(Value::Real(f)) => Ok(Num::F(f)),
            _ => sql_err(format!("'{t}' is not a number")),
        },
        other => sql_err(format!("cannot use {} in arithmetic", other.type_name())),
    }
}

fn overflow<T>() -> Result<T> {
    sql_err("integer overflow")
}

fn int_op(op: BinaryOp, x: i64, y: i64) -> Result<Value> {
    let r = match op {
        BinaryOp::Add => x.checked_add(y),
        BinaryOp::Sub => x.checked_sub(y),
        BinaryOp::Mul => x.checked_mul(y),
        BinaryOp::Div => {
            if y == 0 {
                return sql_err("division by zero");
            }
            x.checked_div(y)
        }
        BinaryOp::Mod => {
            if y == 0 {
                return sql_err("division by zero");
            }
            x.checked_rem(y)
        }
        _ => return sql_err("not an arithmetic operator"),
    };
    match r {
        Some(v) => Ok(Value::Int(v)),
        None => overflow(),
    }
}

fn real_op(op: BinaryOp, x: f64, y: f64) -> Result<Value> {
    let r = match op {
        BinaryOp::Add => x + y,
        BinaryOp::Sub => x - y,
        BinaryOp::Mul => x * y,
        BinaryOp::Div => {
            if y == 0.0 {
                return sql_err("division by zero");
            }
            x / y
        }
        BinaryOp::Mod => {
            if y == 0.0 {
                return sql_err("division by zero");
            }
            x % y
        }
        _ => return sql_err("not an arithmetic operator"),
    };
    if r.is_finite() {
        Ok(Value::Real(r))
    } else {
        sql_err("numeric overflow")
    }
}

/// `+ - * / %` with NULL propagation, checked integer maths, and
/// date/time arithmetic (`DATETIME ± INT`, `DATETIME - DATETIME`).
pub(crate) fn arith(op: BinaryOp, a: &Value, b: &Value) -> Result<Value> {
    if a.is_null() || b.is_null() {
        return Ok(Value::Null);
    }
    match (op, a, b) {
        (BinaryOp::Add, Value::DateTime(t), Value::Int(d))
        | (BinaryOp::Add, Value::Int(d), Value::DateTime(t)) => {
            return match t.checked_add(*d) {
                Some(v) => Ok(Value::DateTime(v)),
                None => overflow(),
            };
        }
        (BinaryOp::Sub, Value::DateTime(t), Value::Int(d)) => {
            return match t.checked_sub(*d) {
                Some(v) => Ok(Value::DateTime(v)),
                None => overflow(),
            };
        }
        (BinaryOp::Sub, Value::DateTime(x), Value::DateTime(y)) => {
            return match x.checked_sub(*y) {
                Some(v) => Ok(Value::Int(v)),
                None => overflow(),
            };
        }
        _ => {}
    }
    match (numeric(a)?, numeric(b)?) {
        (Num::I(x), Num::I(y)) => int_op(op, x, y),
        (x, y) => real_op(op, x.as_f64(), y.as_f64()),
    }
}

/// `||` with NULL propagation.
pub(crate) fn concat(a: &Value, b: &Value) -> Result<Value> {
    if a.is_null() || b.is_null() {
        return Ok(Value::Null);
    }
    match (to_text(a), to_text(b)) {
        (Some(x), Some(y)) => Ok(Value::Text(x + &y)),
        _ => sql_err(format!(
            "cannot concatenate {} and {}",
            a.type_name(),
            b.type_name()
        )),
    }
}

/// SQL `LIKE`: `%` matches any run, `_` any single character; ASCII
/// case-insensitive. Runs in O(text * pattern) with no exponential blow-up.
pub(crate) fn like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '%' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '_' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            ti += 1;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A byte string that is equal for values that are equal in GROUP BY /
/// DISTINCT (so `1` and `1.0` group together; NULLs group together).
pub(crate) fn group_key(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in values {
        match v {
            Value::Null => out.push(0),
            Value::Bool(b) => {
                out.push(1);
                out.push(u8::from(*b));
            }
            Value::Int(i) => {
                out.push(2);
                out.extend_from_slice(&i.to_be_bytes());
            }
            Value::Real(f) => {
                if f.fract() == 0.0 && f.abs() < 9.0e18 {
                    out.push(2);
                    out.extend_from_slice(&(*f as i64).to_be_bytes());
                } else {
                    out.push(3);
                    out.extend_from_slice(&f.to_bits().to_be_bytes());
                }
            }
            Value::Text(s) => {
                out.push(4);
                push_bytes(&mut out, s.as_bytes());
            }
            Value::DateTime(t) => {
                out.push(5);
                out.extend_from_slice(&t.to_be_bytes());
            }
            Value::Json(s) => {
                out.push(6);
                push_bytes(&mut out, s.as_bytes());
            }
            Value::Blob(b) => {
                out.push(7);
                push_bytes(&mut out, b);
            }
        }
    }
    out
}

/// Convert `value` to the column's type when that is lossless and
/// unambiguous (`42` into a REAL column, `'42'` into an INT column, JSON
/// text into a JSON column, numbers into a TEXT column, ...).
pub(crate) fn coerce_for_column(value: Value, ty: DataType, col: &str) -> Result<Value> {
    if value.is_null() || value.data_type() == Some(ty) {
        return Ok(value);
    }
    let mismatch = |v: &Value| {
        EngineError::TypeMismatch(format!(
            "column '{col}' expects {}, got {}",
            ty.name(),
            v.type_name()
        ))
    };
    Ok(match (&value, ty) {
        (Value::Int(i), DataType::Real) => Value::Real(*i as f64),
        (Value::Int(i), DataType::DateTime) => Value::DateTime(*i),
        (Value::Int(0), DataType::Bool) => Value::Bool(false),
        (Value::Int(1), DataType::Bool) => Value::Bool(true),
        (Value::Real(f), DataType::Int) if f.fract() == 0.0 && f.abs() < 9.0e18 => {
            Value::Int(*f as i64)
        }
        (Value::Text(s), DataType::Int) => match s.trim().parse::<i64>() {
            Ok(i) => Value::Int(i),
            Err(_) => return Err(mismatch(&value)),
        },
        (Value::Text(s), DataType::Real) => match s.trim().parse::<f64>() {
            Ok(f) if f.is_finite() => Value::Real(f),
            _ => return Err(mismatch(&value)),
        },
        (Value::Text(s), DataType::Bool) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Value::Bool(true),
            "false" | "0" => Value::Bool(false),
            _ => return Err(mismatch(&value)),
        },
        (Value::Text(s), DataType::Json) => Value::Json(s.clone()),
        (
            Value::Int(_)
            | Value::Real(_)
            | Value::Bool(_)
            | Value::DateTime(_)
            | Value::Json(_),
            DataType::Text,
        ) => match to_text(&value) {
            Some(s) => Value::Text(s),
            None => return Err(mismatch(&value)),
        },
        _ => return Err(mismatch(&value)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_rules() -> Result<()> {
        assert_eq!(compare(&Value::Int(1), &Value::Int(2))?, Some(Ordering::Less));
        assert_eq!(compare(&Value::Int(2), &Value::Real(2.0))?, Some(Ordering::Equal));
        assert_eq!(compare(&Value::Null, &Value::Int(1))?, None);
        assert_eq!(
            compare(&Value::from("10"), &Value::Int(9))?,
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare(&Value::DateTime(5), &Value::Int(5))?,
            Some(Ordering::Equal)
        );
        assert!(compare(&Value::from("abc"), &Value::Int(1)).is_ok());
        assert_eq!(compare(&Value::from("abc"), &Value::Int(1))?, None);
        assert!(compare(&Value::Bool(true), &Value::Int(1)).is_err());
        Ok(())
    }

    #[test]
    fn arithmetic_rules() -> Result<()> {
        use BinaryOp::*;
        assert_eq!(arith(Add, &Value::Int(2), &Value::Int(3))?, Value::Int(5));
        assert_eq!(arith(Div, &Value::Int(7), &Value::Int(2))?, Value::Int(3));
        assert_eq!(arith(Div, &Value::Int(7), &Value::Real(2.0))?, Value::Real(3.5));
        assert_eq!(arith(Add, &Value::Null, &Value::Int(1))?, Value::Null);
        assert_eq!(arith(Add, &Value::from("5"), &Value::Int(1))?, Value::Int(6));
        assert_eq!(
            arith(Sub, &Value::DateTime(10), &Value::DateTime(4))?,
            Value::Int(6)
        );
        assert_eq!(
            arith(Add, &Value::Int(2), &Value::DateTime(10))?,
            Value::DateTime(12)
        );
        assert!(arith(Div, &Value::Int(1), &Value::Int(0)).is_err());
        assert!(arith(Div, &Value::Real(1.0), &Value::Real(0.0)).is_err());
        assert!(arith(Add, &Value::Int(i64::MAX), &Value::Int(1)).is_err());
        assert!(arith(Div, &Value::Int(i64::MIN), &Value::Int(-1)).is_err());
        assert!(arith(Add, &Value::Bool(true), &Value::Int(1)).is_err());
        assert!(arith(Add, &Value::from("abc"), &Value::Int(1)).is_err());
        Ok(())
    }

    #[test]
    fn like_patterns() {
        assert!(like_match("Arman", "a%"));
        assert!(like_match("Bilal", "_ilal"));
        assert!(like_match("abc", "a_c"));
        assert!(like_match("abc", "%b%"));
        assert!(like_match("abc", "a%c%"));
        assert!(like_match("ABC", "abc"));
        assert!(like_match("", "%"));
        assert!(like_match("abc", "%%%"));
        assert!(!like_match("abc", "%x"));
        assert!(!like_match("", "_"));
        assert!(!like_match("abc", "ab"));
        assert!(!like_match("ab", "abc"));
        // No exponential blow-up on adversarial patterns.
        let text = "a".repeat(5000);
        assert!(!like_match(&text, "%a%a%a%a%a%a%a%a%b"));
    }

    #[test]
    fn total_order_is_consistent() {
        let ordered = [
            Value::Null,
            Value::Bool(false),
            Value::Bool(true),
            Value::Int(-1),
            Value::Real(0.5),
            Value::Int(1),
            Value::DateTime(0),
            Value::from("a"),
            Value::from("b"),
            Value::Json("{}".into()),
            Value::Blob(vec![0]),
        ];
        for w in ordered.windows(2) {
            assert_eq!(total_cmp(&w[0], &w[1]), Ordering::Less, "{:?} < {:?}", w[0], w[1]);
        }
    }

    #[test]
    fn group_keys() {
        assert_eq!(group_key(&[Value::Int(1)]), group_key(&[Value::Real(1.0)]));
        assert_ne!(group_key(&[Value::Int(0)]), group_key(&[Value::Null]));
        assert_ne!(
            group_key(&[Value::from("a"), Value::from("bc")]),
            group_key(&[Value::from("ab"), Value::from("c")])
        );
        assert_ne!(
            group_key(&[Value::from("a")]),
            group_key(&[Value::from("a\0")])
        );
        assert_eq!(group_key(&[Value::Null]), group_key(&[Value::Null]));
    }

    #[test]
    fn column_coercion() -> Result<()> {
        let c = |v: Value, t: DataType| coerce_for_column(v, t, "c");
        assert_eq!(c(Value::Int(2), DataType::Real)?, Value::Real(2.0));
        assert_eq!(c(Value::from("42"), DataType::Int)?, Value::Int(42));
        assert_eq!(c(Value::from(" 1.5 "), DataType::Real)?, Value::Real(1.5));
        assert_eq!(c(Value::from("TRUE"), DataType::Bool)?, Value::Bool(true));
        assert_eq!(c(Value::Int(0), DataType::Bool)?, Value::Bool(false));
        assert_eq!(c(Value::Real(3.0), DataType::Int)?, Value::Int(3));
        assert_eq!(c(Value::Int(7), DataType::Text)?, Value::from("7"));
        assert_eq!(c(Value::Int(9), DataType::DateTime)?, Value::DateTime(9));
        assert_eq!(c(Value::Null, DataType::Int)?, Value::Null);
        assert!(matches!(
            c(Value::from("abc"), DataType::Int),
            Err(EngineError::TypeMismatch(_))
        ));
        assert!(c(Value::Real(3.5), DataType::Int).is_err());
        assert!(c(Value::Int(2), DataType::Bool).is_err());
        assert!(c(Value::Blob(vec![1]), DataType::Text).is_err());
        Ok(())
    }
}