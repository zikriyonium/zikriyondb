// SPDX-License-Identifier: BUSL-1.1
//! Table schemas and row validation.

use std::collections::HashSet;

use crate::error::{EngineError, Result};
use crate::value::{DataType, Value};

/// Maximum columns per table.
pub const MAX_COLUMNS: usize = 1024;
/// Maximum length of table and column names.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum columns in a composite primary key.
pub const MAX_PRIMARY_KEY_COLUMNS: usize = 16;

/// One column definition.
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    /// Column name.
    pub name: String,
    /// Column type.
    pub data_type: DataType,
    /// May the column hold NULL?
    pub nullable: bool,
    /// Value used for rows written before this column existed.
    pub default: Option<Value>,
    /// `AUTOINCREMENT`: an omitted (or NULL) key is replaced by the next number.
    pub auto_increment: bool,
    /// `DEFAULT NOW()`: an omitted value becomes the current time.
    pub default_now: bool,
}

/// A table definition.
///
/// A table without a primary key gets a hidden, auto-incrementing `rowid`.
#[derive(Debug, Clone, PartialEq)]
pub struct TableSchema {
    /// Table name.
    pub name: String,
    /// Columns in storage order.
    pub columns: Vec<Column>,
    /// Primary-key column names (empty = hidden rowid).
    pub primary_key: Vec<String>,
}

/// Letters, digits and `_`, not starting with a digit, at most 64 chars.
pub fn is_valid_identifier(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_NAME_LEN {
        return false;
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap_or('0');
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn bad<T>(msg: impl Into<String>) -> Result<T> {
    Err(EngineError::InvalidSchema(msg.into()))
}

/// Check that `value` is acceptable for `col`.
pub(crate) fn check_value(col: &Column, value: &Value) -> Result<()> {
    match (value, col.data_type) {
        (Value::Null, _) => {
            if col.nullable {
                Ok(())
            } else {
                Err(EngineError::Constraint(format!(
                    "column '{}' must not be NULL",
                    col.name
                )))
            }
        }
        (Value::Int(_), DataType::Int)
        | (Value::Bool(_), DataType::Bool)
        | (Value::DateTime(_), DataType::DateTime)
        | (Value::Text(_), DataType::Text)
        | (Value::Blob(_), DataType::Blob) => Ok(()),
        (Value::Real(f), DataType::Real) => {
            if f.is_nan() {
                Err(EngineError::Constraint(format!(
                    "column '{}' does not accept NaN",
                    col.name
                )))
            } else {
                Ok(())
            }
        }
        (Value::Json(s), DataType::Json) => serde_json::from_str::<serde_json::Value>(s)
            .map(|_| ())
            .map_err(|e| {
                EngineError::TypeMismatch(format!(
                    "column '{}' holds invalid JSON: {e}",
                    col.name
                ))
            }),
        (v, t) => Err(EngineError::TypeMismatch(format!(
            "column '{}' expects {}, got {}",
            col.name,
            t.name(),
            v.type_name()
        ))),
    }
}

impl TableSchema {
    /// Start a schema with no columns.
    pub fn new(name: impl Into<String>) -> Self {
        TableSchema {
            name: name.into(),
            columns: Vec::new(),
            primary_key: Vec::new(),
        }
    }

    /// Add a nullable column.
    pub fn column(mut self, name: impl Into<String>, data_type: DataType) -> Self {
        self.columns.push(Column {
            name: name.into(),
            data_type,
            nullable: true,
            default: None,
            auto_increment: false,
            default_now: false,
        });
        self
    }

    /// Make the most recently added column NOT NULL.
    pub fn not_null(mut self) -> Self {
        if let Some(c) = self.columns.last_mut() {
            c.nullable = false;
        }
        self
    }

    /// Set the default of the most recently added column.
    pub fn default_value(mut self, value: Value) -> Self {
        if let Some(c) = self.columns.last_mut() {
            c.default = Some(value);
        }
        self
    }

    /// Make the most recently added column `AUTOINCREMENT`.
    pub fn auto_increment(mut self) -> Self {
        if let Some(c) = self.columns.last_mut() {
            c.auto_increment = true;
        }
        self
    }

    /// Make the most recently added column `DEFAULT NOW()`.
    pub fn default_now(mut self) -> Self {
        if let Some(c) = self.columns.last_mut() {
            c.default_now = true;
        }
        self
    }

    /// Declare the primary key (also marks those columns NOT NULL).
    pub fn primary_key(mut self, columns: &[&str]) -> Self {
        self.primary_key = columns.iter().map(|c| c.to_string()).collect();
        for name in columns {
            if let Some(i) = self.column_index(name) {
                self.columns[i].nullable = false;
            }
        }
        self
    }

    /// Index of a column by name.
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    /// Index of the `AUTOINCREMENT` column, if the table has one.
    pub fn auto_increment_index(&self) -> Option<usize> {
        self.columns.iter().position(|c| c.auto_increment)
    }

    /// `true` if the table uses a hidden rowid instead of a declared key.
    pub fn has_rowid(&self) -> bool {
        self.primary_key.is_empty()
    }

    /// Column indexes of the primary key, in key order.
    pub fn pk_indexes(&self) -> Vec<usize> {
        self.primary_key
            .iter()
            .filter_map(|n| self.column_index(n))
            .collect()
    }

    /// Check the definition is usable.
    pub fn validate(&self) -> Result<()> {
        if !is_valid_identifier(&self.name) {
            return bad(format!(
                "'{}' is not a valid table name (letters, digits, underscore; max {MAX_NAME_LEN} chars)",
                self.name
            ));
        }
        if self.columns.is_empty() || self.columns.len() > MAX_COLUMNS {
            return bad(format!("a table needs between 1 and {MAX_COLUMNS} columns"));
        }
        let mut seen = HashSet::new();
        for c in &self.columns {
            if !is_valid_identifier(&c.name) {
                return bad(format!("'{}' is not a valid column name", c.name));
            }
            if !seen.insert(c.name.as_str()) {
                return bad(format!("duplicate column '{}'", c.name));
            }
            if let Some(d) = &c.default {
                if d.is_null() {
                    return bad(format!(
                        "default of column '{}' must not be NULL (omit it instead)",
                        c.name
                    ));
                }
                check_value(c, d).map_err(|e| EngineError::InvalidSchema(e.to_string()))?;
            }
            if c.default_now && (c.data_type != DataType::DateTime || c.default.is_some()) {
                return bad(format!(
                    "column '{}': DEFAULT NOW() needs a DATETIME column and no other default",
                    c.name
                ));
            }
            if c.auto_increment && c.data_type != DataType::Int {
                return bad(format!("AUTOINCREMENT column '{}' must be INT", c.name));
            }
        }
        if self.primary_key.len() > MAX_PRIMARY_KEY_COLUMNS {
            return bad(format!(
                "a primary key can have at most {MAX_PRIMARY_KEY_COLUMNS} columns"
            ));
        }
        let mut pk_seen = HashSet::new();
        for name in &self.primary_key {
            let Some(i) = self.column_index(name) else {
                return bad(format!("primary key column '{name}' does not exist"));
            };
            let c = &self.columns[i];
            if !pk_seen.insert(i) {
                return bad(format!("primary key column '{name}' is listed twice"));
            }
            if !c.data_type.is_keyable() {
                return bad(format!(
                    "column '{name}' of type {} cannot be a primary key",
                    c.data_type
                ));
            }
            if c.nullable {
                return bad(format!("primary key column '{name}' must be NOT NULL"));
            }
        }
        if self.columns.iter().filter(|c| c.auto_increment).count() > 1 {
            return bad("a table can have only one AUTOINCREMENT column");
        }
        if let Some(ci) = self.auto_increment_index() {
            let name = &self.columns[ci].name;
            if self.primary_key.len() != 1 || &self.primary_key[0] != name {
                return bad(format!(
                    "AUTOINCREMENT column '{name}' must be the table's only PRIMARY KEY column"
                ));
            }
        }
        Ok(())
    }

    /// Check a full row against the schema (arity, types, NOT NULL, JSON, NaN).
    pub fn validate_row(&self, row: &[Value]) -> Result<()> {
        if row.len() != self.columns.len() {
            return Err(EngineError::InvalidArgument(format!(
                "table '{}' has {} columns but the row has {}",
                self.name,
                self.columns.len(),
                row.len()
            )));
        }
        for (col, v) in self.columns.iter().zip(row) {
            check_value(col, v)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid(s: TableSchema) -> bool {
        matches!(s.validate(), Err(EngineError::InvalidSchema(_)))
    }

    #[test]
    fn good_schema_validates() {
        let s = TableSchema::new("users")
            .column("id", DataType::Int)
            .column("name", DataType::Text)
            .not_null()
            .column("score", DataType::Real)
            .default_value(Value::Real(0.0))
            .primary_key(&["id"]);
        assert!(s.validate().is_ok());
        assert_eq!(s.pk_indexes(), vec![0]);
        assert!(!s.has_rowid());
    }

    #[test]
    fn bad_schemas_are_rejected() {
        assert!(invalid(TableSchema::new("1abc").column("a", DataType::Int)));
        assert!(invalid(TableSchema::new("has space").column("a", DataType::Int)));
        assert!(invalid(TableSchema::new("t")));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Int)
                .column("a", DataType::Text)
        ));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Json)
                .primary_key(&["a"])
        ));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Int)
                .primary_key(&["zzz"])
        ));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Int)
                .default_value(Value::Text("x".into()))
        ));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Int)
                .primary_key(&["a", "a"])
        ));
    }

    #[test]
    fn auto_increment_and_default_now_rules() {
        let good = TableSchema::new("t")
            .column("id", DataType::Int)
            .auto_increment()
            .primary_key(&["id"])
            .column("at", DataType::DateTime)
            .default_now();
        assert!(good.validate().is_ok());
        assert_eq!(good.auto_increment_index(), Some(0));

        assert!(invalid(
            TableSchema::new("t")
                .column("id", DataType::Text)
                .auto_increment()
                .primary_key(&["id"])
        ));
        assert!(invalid(TableSchema::new("t").column("id", DataType::Int).auto_increment()));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Int)
                .auto_increment()
                .column("b", DataType::Int)
                .primary_key(&["a", "b"])
        ));
        assert!(invalid(
            TableSchema::new("t")
                .column("a", DataType::Int)
                .auto_increment()
                .column("b", DataType::Int)
                .auto_increment()
                .primary_key(&["a"])
        ));
        assert!(invalid(TableSchema::new("t").column("n", DataType::Int).default_now()));
        assert!(invalid(
            TableSchema::new("t")
                .column("d", DataType::DateTime)
                .default_value(Value::DateTime(1))
                .default_now()
        ));
    }

    #[test]
    fn row_validation() {
        let s = TableSchema::new("t")
            .column("id", DataType::Int)
            .column("x", DataType::Real)
            .column("j", DataType::Json)
            .primary_key(&["id"]);
        let ok = vec![Value::Int(1), Value::Real(1.5), Value::Json("{\"a\":1}".into())];
        assert!(s.validate_row(&ok).is_ok());
        assert!(s.validate_row(&ok[..2]).is_err());
        let nan = vec![Value::Int(1), Value::Real(f64::NAN), Value::Null];
        assert!(matches!(s.validate_row(&nan), Err(EngineError::Constraint(_))));
        let badjson = vec![Value::Int(1), Value::Null, Value::Json("{".into())];
        assert!(matches!(
            s.validate_row(&badjson),
            Err(EngineError::TypeMismatch(_))
        ));
        let nullpk = vec![Value::Null, Value::Null, Value::Null];
        assert!(matches!(
            s.validate_row(&nullpk),
            Err(EngineError::Constraint(_))
        ));
        let wrong = vec![Value::Text("x".into()), Value::Null, Value::Null];
        assert!(matches!(
            s.validate_row(&wrong),
            Err(EngineError::TypeMismatch(_))
        ));
    }
}