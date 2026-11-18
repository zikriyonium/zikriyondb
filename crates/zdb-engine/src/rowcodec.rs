// SPDX-License-Identifier: BUSL-1.1
//! Compact row encoding.
//!
//! ```text
//! u16   number of columns stored in this row (little endian)
//! ..    null bitmap, ceil(n / 8) bytes, bit i set = column i is NULL
//! ..    for every non-NULL column, in order:
//!         Int / DateTime : zigzag varint
//!         Real           : 8 bytes little endian
//!         Bool           : 1 byte
//!         Text/Json/Blob : varint length + bytes
//! ```
//!
//! A row may hold fewer columns than the current schema (columns added
//! later); the missing ones read as the column default, or NULL.

use crate::error::{EngineError, Result};
use crate::schema::TableSchema;
use crate::value::{DataType, Row, Value};

fn corrupt(msg: &str) -> EngineError {
    EngineError::Corrupt(msg.to_string())
}

/// Bounds-checked sequential reader.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| corrupt("data ends unexpectedly"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u64_le(&mut self) -> Result<u64> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }

    pub(crate) fn varint(&mut self) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift == 63 && (b & 0x7F) > 1 {
                return Err(corrupt("varint overflows 64 bits"));
            }
            result |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 63 {
                return Err(corrupt("varint is too long"));
            }
        }
    }

    pub(crate) fn string(&mut self) -> Result<String> {
        let len = usize::try_from(self.varint()?).map_err(|_| corrupt("length too large"))?;
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| corrupt("text is not valid UTF-8"))
    }
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn put_string(out: &mut Vec<u8>, s: &str) {
    put_varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

pub(crate) fn zigzag(i: i64) -> u64 {
    ((i << 1) ^ (i >> 63)) as u64
}

pub(crate) fn unzigzag(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

/// Encode one non-NULL value of type `ty`.
pub(crate) fn encode_value(out: &mut Vec<u8>, v: &Value, ty: DataType) -> Result<()> {
    match (v, ty) {
        (Value::Int(i), DataType::Int) | (Value::DateTime(i), DataType::DateTime) => {
            put_varint(out, zigzag(*i));
        }
        (Value::Real(f), DataType::Real) => out.extend_from_slice(&f.to_le_bytes()),
        (Value::Bool(b), DataType::Bool) => out.push(u8::from(*b)),
        (Value::Text(s), DataType::Text) | (Value::Json(s), DataType::Json) => put_string(out, s),
        (Value::Blob(b), DataType::Blob) => {
            put_varint(out, b.len() as u64);
            out.extend_from_slice(b);
        }
        (v, t) => {
            return Err(EngineError::TypeMismatch(format!(
                "cannot encode {} as {}",
                v.type_name(),
                t.name()
            )))
        }
    }
    Ok(())
}

/// Decode one non-NULL value of type `ty`.
pub(crate) fn decode_value(r: &mut Reader<'_>, ty: DataType) -> Result<Value> {
    Ok(match ty {
        DataType::Int => Value::Int(unzigzag(r.varint()?)),
        DataType::DateTime => Value::DateTime(unzigzag(r.varint()?)),
        DataType::Real => Value::Real(f64::from_bits(r.u64_le()?)),
        DataType::Bool => match r.u8()? {
            0 => Value::Bool(false),
            1 => Value::Bool(true),
            _ => return Err(corrupt("invalid boolean byte")),
        },
        DataType::Text => Value::Text(r.string()?),
        DataType::Json => Value::Json(r.string()?),
        DataType::Blob => {
            let len = usize::try_from(r.varint()?).map_err(|_| corrupt("length too large"))?;
            Value::Blob(r.take(len)?.to_vec())
        }
    })
}

/// Encode a row. The row must already have passed
/// [`TableSchema::validate_row`] (NOT NULL is checked there, not here).
pub fn encode_row(schema: &TableSchema, row: &[Value]) -> Result<Vec<u8>> {
    let n = schema.columns.len();
    if row.len() != n {
        return Err(EngineError::InvalidArgument(
            "row length does not match the schema".into(),
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(n as u16).to_le_bytes());
    let bitmap_at = out.len();
    out.resize(bitmap_at + n.div_ceil(8), 0);
    for (i, (col, v)) in schema.columns.iter().zip(row).enumerate() {
        if v.is_null() {
            out[bitmap_at + i / 8] |= 1 << (i % 8);
        } else {
            encode_value(&mut out, v, col.data_type)?;
        }
    }
    Ok(out)
}

/// Decode a row written with [`encode_row`] under this (or an older) schema.
pub fn decode_row(schema: &TableSchema, bytes: &[u8]) -> Result<Row> {
    let mut r = Reader::new(bytes);
    let stored = usize::from(u16::from_le_bytes([r.u8()?, r.u8()?]));
    if stored > schema.columns.len() {
        return Err(corrupt("row has more columns than the schema"));
    }
    let bitmap = r.take(stored.div_ceil(8))?;
    let mut row = Vec::with_capacity(schema.columns.len());
    for (i, col) in schema.columns.iter().enumerate() {
        if i < stored {
            if (bitmap[i / 8] >> (i % 8)) & 1 == 1 {
                row.push(Value::Null);
            } else {
                row.push(decode_value(&mut r, col.data_type)?);
            }
        } else {
            row.push(col.default.clone().unwrap_or(Value::Null));
        }
    }
    if !r.is_empty() {
        return Err(corrupt("trailing bytes after the row"));
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide_schema() -> TableSchema {
        TableSchema::new("t")
            .column("i", DataType::Int)
            .column("r", DataType::Real)
            .column("s", DataType::Text)
            .column("b", DataType::Bool)
            .column("d", DataType::DateTime)
            .column("j", DataType::Json)
            .column("x", DataType::Blob)
    }

    #[test]
    fn zigzag_roundtrip() {
        for i in [0, 1, -1, 2, -2, 63, -64, i64::MAX, i64::MIN, 123_456_789] {
            assert_eq!(unzigzag(zigzag(i)), i);
        }
    }

    #[test]
    fn varint_roundtrip_and_limits() -> Result<()> {
        for v in [0u64, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            assert_eq!(Reader::new(&out).varint()?, v);
        }
        assert!(Reader::new(&[0xFF; 11]).varint().is_err());
        assert!(Reader::new(&[0x80]).varint().is_err());
        Ok(())
    }

    #[test]
    fn all_types_roundtrip() -> Result<()> {
        let s = wide_schema();
        let row = vec![
            Value::Int(-42),
            Value::Real(3.25),
            Value::from("héllo ✓"),
            Value::Bool(true),
            Value::DateTime(1_700_000_000_000_000),
            Value::Json("{\"a\":[1,2]}".into()),
            Value::Blob(vec![0, 1, 2, 255]),
        ];
        s.validate_row(&row)?;
        let bytes = encode_row(&s, &row)?;
        assert_eq!(decode_row(&s, &bytes)?, row);
        Ok(())
    }

    #[test]
    fn nulls_roundtrip() -> Result<()> {
        let s = wide_schema();
        let row = vec![
            Value::Null,
            Value::Real(0.0),
            Value::Null,
            Value::Null,
            Value::DateTime(0),
            Value::Null,
            Value::Blob(vec![]),
        ];
        let bytes = encode_row(&s, &row)?;
        assert_eq!(decode_row(&s, &bytes)?, row);
        Ok(())
    }

    #[test]
    fn many_columns_use_a_multi_byte_bitmap() -> Result<()> {
        let mut s = TableSchema::new("wide");
        for i in 0..20 {
            s = s.column(format!("c{i}"), DataType::Int);
        }
        let row: Row = (0..20)
            .map(|i| if i % 3 == 0 { Value::Null } else { Value::Int(i) })
            .collect();
        let bytes = encode_row(&s, &row)?;
        assert_eq!(decode_row(&s, &bytes)?, row);
        Ok(())
    }

    #[test]
    fn rows_written_before_a_new_column_read_the_default() -> Result<()> {
        let old = TableSchema::new("t").column("a", DataType::Int);
        let bytes = encode_row(&old, &[Value::Int(7)])?;
        let new = old
            .column("b", DataType::Text)
            .default_value(Value::from("n/a"))
            .column("c", DataType::Int);
        assert_eq!(
            decode_row(&new, &bytes)?,
            vec![Value::Int(7), Value::from("n/a"), Value::Null]
        );
        Ok(())
    }

    #[test]
    fn damaged_rows_are_reported() -> Result<()> {
        let s = wide_schema();
        let row = vec![
            Value::Int(1),
            Value::Real(1.0),
            Value::from("abc"),
            Value::Bool(false),
            Value::DateTime(5),
            Value::Json("1".into()),
            Value::Blob(vec![9]),
        ];
        let bytes = encode_row(&s, &row)?;
        assert!(decode_row(&s, &bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode_row(&s, &extra).is_err());
        assert!(decode_row(&s, &[]).is_err());
        let too_many = [200u8, 0];
        assert!(decode_row(&s, &too_many).is_err());
        Ok(())
    }
}