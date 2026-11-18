// SPDX-License-Identifier: BUSL-1.1
//! Order-preserving ("memcomparable") primary-key encoding.
//!
//! Comparing two encoded keys byte by byte gives the same order as comparing
//! the original values column by column:
//!
//! * `Int` / `DateTime`: big-endian with the sign bit flipped
//! * `Bool`: one byte
//! * `Real`: IEEE-754 bits transformed so the byte order is numeric order
//!   (`-0.0` is normalised to `0.0`; NaN is rejected)
//! * `Text` / `Blob`: bytes with `0x00` escaped as `00 FF`, terminated by `00 01`,
//!   so one component can never bleed into the next

use zdb_storage::btree::MAX_KEY_SIZE;

use crate::error::{EngineError, Result};
use crate::value::{DataType, Value};

const SIGN: u64 = 0x8000_0000_0000_0000;

fn escape(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        out.push(b);
        if b == 0 {
            out.push(0xFF);
        }
    }
    out.push(0);
    out.push(1);
}

/// Encode a (possibly composite) key. `types` and `values` must line up.
pub fn encode_key(types: &[DataType], values: &[Value]) -> Result<Vec<u8>> {
    if types.len() != values.len() {
        return Err(EngineError::InvalidArgument(format!(
            "the key needs {} value(s), got {}",
            types.len(),
            values.len()
        )));
    }
    let mut out = Vec::new();
    for (t, v) in types.iter().zip(values) {
        match (t, v) {
            (DataType::Int, Value::Int(i)) | (DataType::DateTime, Value::DateTime(i)) => {
                out.extend_from_slice(&((*i as u64) ^ SIGN).to_be_bytes());
            }
            (DataType::Bool, Value::Bool(b)) => out.push(u8::from(*b)),
            (DataType::Real, Value::Real(f)) => {
                if f.is_nan() {
                    return Err(EngineError::Constraint("NaN cannot be a key".into()));
                }
                let f = if *f == 0.0 { 0.0 } else { *f };
                let bits = f.to_bits();
                let enc = if bits & SIGN != 0 { !bits } else { bits | SIGN };
                out.extend_from_slice(&enc.to_be_bytes());
            }
            (DataType::Text, Value::Text(s)) => escape(&mut out, s.as_bytes()),
            (DataType::Blob, Value::Blob(b)) => escape(&mut out, b),
            (_, Value::Null) => {
                return Err(EngineError::Constraint(
                    "key columns must not be NULL".into(),
                ))
            }
            (t, v) => {
                return Err(EngineError::TypeMismatch(format!(
                    "key column expects {}, got {}",
                    t.name(),
                    v.type_name()
                )))
            }
        }
    }
    if out.len() > MAX_KEY_SIZE {
        return Err(EngineError::Constraint(format!(
            "encoded key is {} bytes, the maximum is {MAX_KEY_SIZE}",
            out.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(t: DataType, v: Value) -> Vec<u8> {
        encode_key(&[t], &[v]).unwrap()
    }

    fn strictly_increasing(keys: &[Vec<u8>]) -> bool {
        keys.windows(2).all(|w| w[0] < w[1])
    }

    #[test]
    fn ints_sort_numerically() {
        let vals = [i64::MIN, -1_000_000, -256, -1, 0, 1, 2, 255, 256, i64::MAX];
        let keys: Vec<_> = vals.iter().map(|&i| k(DataType::Int, Value::Int(i))).collect();
        assert!(strictly_increasing(&keys));
        let keys: Vec<_> = vals
            .iter()
            .map(|&i| k(DataType::DateTime, Value::DateTime(i)))
            .collect();
        assert!(strictly_increasing(&keys));
    }

    #[test]
    fn reals_sort_numerically() {
        let vals = [
            f64::NEG_INFINITY,
            -1e300,
            -2.5,
            -1e-300,
            0.0,
            1e-300,
            2.5,
            1e300,
            f64::INFINITY,
        ];
        let keys: Vec<_> = vals.iter().map(|&f| k(DataType::Real, Value::Real(f))).collect();
        assert!(strictly_increasing(&keys));
    }

    #[test]
    fn negative_zero_equals_zero() {
        assert_eq!(
            k(DataType::Real, Value::Real(-0.0)),
            k(DataType::Real, Value::Real(0.0))
        );
    }

    #[test]
    fn text_with_zero_bytes_sorts_bytewise() {
        let vals = ["", "a", "a\0", "a\0b", "ab", "b"];
        let keys: Vec<_> = vals
            .iter()
            .map(|s| k(DataType::Text, Value::Text(s.to_string())))
            .collect();
        assert!(strictly_increasing(&keys));
    }

    #[test]
    fn blobs_sort_bytewise() {
        let vals: [&[u8]; 4] = [&[], &[0], &[0, 1], &[1]];
        let keys: Vec<_> = vals
            .iter()
            .map(|b| k(DataType::Blob, Value::Blob(b.to_vec())))
            .collect();
        assert!(strictly_increasing(&keys));
    }

    #[test]
    fn composite_components_do_not_bleed() {
        let t = [DataType::Text, DataType::Text];
        let a = encode_key(&t, &[Value::from("a"), Value::from("zzz")]).unwrap();
        let b = encode_key(&t, &[Value::from("ab"), Value::from("")]).unwrap();
        assert!(a < b);
    }

    #[test]
    fn bool_orders_false_before_true() {
        assert!(k(DataType::Bool, Value::Bool(false)) < k(DataType::Bool, Value::Bool(true)));
    }

    #[test]
    fn invalid_keys_are_rejected() {
        let t = [DataType::Int];
        assert!(matches!(
            encode_key(&t, &[Value::Null]),
            Err(EngineError::Constraint(_))
        ));
        assert!(matches!(
            encode_key(&[DataType::Real], &[Value::Real(f64::NAN)]),
            Err(EngineError::Constraint(_))
        ));
        assert!(matches!(
            encode_key(&t, &[Value::from("x")]),
            Err(EngineError::TypeMismatch(_))
        ));
        assert!(matches!(
            encode_key(&t, &[]),
            Err(EngineError::InvalidArgument(_))
        ));
        let long = Value::Text("x".repeat(600));
        assert!(matches!(
            encode_key(&[DataType::Text], &[long]),
            Err(EngineError::Constraint(_))
        ));
    }
}