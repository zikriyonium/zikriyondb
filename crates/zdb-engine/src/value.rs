// SPDX-License-Identifier: BUSL-1.1
//! Data types and values.

use std::fmt;

use crate::error::{EngineError, Result};

/// A column data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataType {
    /// 64-bit signed integer.
    Int,
    /// 64-bit float (NaN is rejected so ordering stays total).
    Real,
    /// UTF-8 text.
    Text,
    /// Boolean.
    Bool,
    /// Microseconds since the Unix epoch, UTC.
    DateTime,
    /// JSON document, stored as validated text.
    Json,
    /// Raw bytes.
    Blob,
}

impl DataType {
    /// Stable on-disk tag. Never change existing values.
    pub fn tag(self) -> u8 {
        match self {
            DataType::Int => 1,
            DataType::Real => 2,
            DataType::Text => 3,
            DataType::Bool => 4,
            DataType::DateTime => 5,
            DataType::Json => 6,
            DataType::Blob => 7,
        }
    }

    /// Inverse of [`DataType::tag`].
    pub fn from_tag(tag: u8) -> Result<DataType> {
        Ok(match tag {
            1 => DataType::Int,
            2 => DataType::Real,
            3 => DataType::Text,
            4 => DataType::Bool,
            5 => DataType::DateTime,
            6 => DataType::Json,
            7 => DataType::Blob,
            other => {
                return Err(EngineError::Corrupt(format!(
                    "unknown data type tag {other}"
                )))
            }
        })
    }

    /// SQL-style name.
    pub fn name(self) -> &'static str {
        match self {
            DataType::Int => "INT",
            DataType::Real => "REAL",
            DataType::Text => "TEXT",
            DataType::Bool => "BOOL",
            DataType::DateTime => "DATETIME",
            DataType::Json => "JSON",
            DataType::Blob => "BLOB",
        }
    }

    /// Can a column of this type be part of a primary key?
    pub fn is_keyable(self) -> bool {
        !matches!(self, DataType::Json)
    }
}

impl fmt::Display for DataType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A single cell value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// SQL NULL.
    Null,
    /// Integer.
    Int(i64),
    /// Float.
    Real(f64),
    /// Text.
    Text(String),
    /// Boolean.
    Bool(bool),
    /// Microseconds since the Unix epoch, UTC.
    DateTime(i64),
    /// JSON text.
    Json(String),
    /// Bytes.
    Blob(Vec<u8>),
}

/// One table row: a value per column, in schema order.
pub type Row = Vec<Value>;

impl Value {
    /// The value's type, or `None` for NULL.
    pub fn data_type(&self) -> Option<DataType> {
        Some(match self {
            Value::Null => return None,
            Value::Int(_) => DataType::Int,
            Value::Real(_) => DataType::Real,
            Value::Text(_) => DataType::Text,
            Value::Bool(_) => DataType::Bool,
            Value::DateTime(_) => DataType::DateTime,
            Value::Json(_) => DataType::Json,
            Value::Blob(_) => DataType::Blob,
        })
    }

    /// Name of the value's type, for error messages.
    pub fn type_name(&self) -> &'static str {
        self.data_type().map_or("NULL", DataType::name)
    }

    /// `true` for NULL.
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}

impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Real(v)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.to_string())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Text(v)
    }
}