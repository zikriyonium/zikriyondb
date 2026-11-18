// SPDX-License-Identifier: BUSL-1.1
//! JSON representation of database values.
//!
//! | Database value | JSON |
//! |---|---|
//! | NULL | `null` |
//! | INT, REAL | number |
//! | TEXT | string |
//! | BOOL | `true` / `false` |
//! | DATETIME | integer, microseconds since 1970-01-01 UTC |
//! | JSON | the parsed JSON value |
//! | BLOB | `{"$blob": "<base64>"}` |
//!
//! When sending parameters, arrays and objects become JSON values, and
//! `{"$blob": "<base64>"}` becomes a blob. Whole numbers beyond 2^53 lose
//! precision in JavaScript; send such values as strings (a TEXT parameter is
//! converted for INT columns).

use serde_json::{json, Value as Json};
use zdb_engine::{QueryResult, Value};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict base64 decoding (padding required, nothing after the padding).
pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return Err("base64 length must be a multiple of 4".into());
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (ci, chunk) in b.chunks(4).enumerate() {
        let last = (ci + 1) * 4 == b.len();
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err("invalid base64 padding".into());
        }
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let v = if c == b'=' {
                if i < 4 - pad {
                    return Err("invalid base64 padding".into());
                }
                0
            } else {
                b64_value(c).ok_or("invalid base64 character")?
            };
            n = (n << 6) | v;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Database value to JSON.
pub fn value_to_json(v: &Value) -> Json {
    match v {
        Value::Null => Json::Null,
        Value::Int(i) => json!(i),
        Value::Real(f) => serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number),
        Value::Text(s) => Json::String(s.clone()),
        Value::Bool(b) => Json::Bool(*b),
        Value::DateTime(t) => json!(t),
        Value::Json(s) => serde_json::from_str(s).unwrap_or_else(|_| Json::String(s.clone())),
        Value::Blob(b) => json!({ "$blob": b64_encode(b) }),
    }
}

/// JSON parameter to database value.
pub fn json_to_value(j: &Json) -> Result<Value, String> {
    match j {
        Json::Null => Ok(Value::Null),
        Json::Bool(b) => Ok(Value::Bool(*b)),
        Json::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Int(i))
            } else if n.is_u64() {
                Err("integer is too large (send it as a string)".into())
            } else {
                match n.as_f64() {
                    Some(f) if f.is_finite() => Ok(Value::Real(f)),
                    _ => Err("number is not finite".into()),
                }
            }
        }
        Json::String(s) => Ok(Value::Text(s.clone())),
        Json::Object(m) if m.len() == 1 && m.contains_key("$blob") => match m.get("$blob") {
            Some(Json::String(s)) => Ok(Value::Blob(b64_decode(s)?)),
            _ => Err("\"$blob\" must be a base64 string".into()),
        },
        Json::Object(_) | Json::Array(_) => serde_json::to_string(j)
            .map(Value::Json)
            .map_err(|e| format!("cannot encode JSON value: {e}")),
    }
}

/// A query result as the API's JSON response body.
pub fn result_to_json(r: &QueryResult) -> Json {
    let rows: Vec<Json> = r
        .rows
        .iter()
        .map(|row| Json::Array(row.iter().map(value_to_json).collect()))
        .collect();
    json!({
        "columns": r.columns,
        "rows": rows,
        "rows_affected": r.rows_affected,
        "last_insert_id": r.last_insert_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, enc) in cases {
            assert_eq!(b64_encode(plain.as_bytes()), enc);
            assert_eq!(b64_decode(enc).unwrap(), plain.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&all)).unwrap(), all);
    }

    #[test]
    fn base64_rejects_garbage() {
        for bad in ["Zg=", "Zg", "Z===", "Zm9v====", "Zm=v", "Zm9!", "=Zm9", "Zg==Zg=="] {
            assert!(b64_decode(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn values_to_json() {
        assert_eq!(value_to_json(&Value::Null), Json::Null);
        assert_eq!(value_to_json(&Value::Int(-5)), json!(-5));
        assert_eq!(value_to_json(&Value::Real(1.5)), json!(1.5));
        assert_eq!(value_to_json(&Value::Real(f64::INFINITY)), Json::Null);
        assert_eq!(value_to_json(&Value::from("hi")), json!("hi"));
        assert_eq!(value_to_json(&Value::Bool(true)), json!(true));
        assert_eq!(value_to_json(&Value::DateTime(42)), json!(42));
        assert_eq!(value_to_json(&Value::Json("{\"a\":[1]}".into())), json!({"a": [1]}));
        assert_eq!(value_to_json(&Value::Blob(vec![1, 2, 3])), json!({"$blob": "AQID"}));
    }

    #[test]
    fn json_to_values() {
        assert_eq!(json_to_value(&json!(null)).unwrap(), Value::Null);
        assert_eq!(json_to_value(&json!(7)).unwrap(), Value::Int(7));
        assert_eq!(json_to_value(&json!(7.5)).unwrap(), Value::Real(7.5));
        assert_eq!(json_to_value(&json!("x")).unwrap(), Value::from("x"));
        assert_eq!(json_to_value(&json!(false)).unwrap(), Value::Bool(false));
        assert_eq!(
            json_to_value(&json!({"$blob": "AQID"})).unwrap(),
            Value::Blob(vec![1, 2, 3])
        );
        assert_eq!(
            json_to_value(&json!({"a": 1})).unwrap(),
            Value::Json("{\"a\":1}".into())
        );
        assert_eq!(
            json_to_value(&json!([1, 2])).unwrap(),
            Value::Json("[1,2]".into())
        );
        assert!(json_to_value(&json!(u64::MAX)).is_err());
        assert!(json_to_value(&json!({"$blob": 5})).is_err());
        assert!(json_to_value(&json!({"$blob": "!!!!"})).is_err());
    }

    #[test]
    fn result_shape() {
        let r = QueryResult {
            columns: vec!["a".into(), "b".into()],
            rows: vec![vec![Value::Int(1), Value::Null]],
            rows_affected: 0,
            last_insert_id: Some(9),
        };
        assert_eq!(
            result_to_json(&r),
            json!({"columns": ["a", "b"], "rows": [[1, null]], "rows_affected": 0, "last_insert_id": 9})
        );
    }
}