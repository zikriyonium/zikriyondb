// SPDX-License-Identifier: BUSL-1.1
//! # zdb-sql
//!
//! The ZikriyonSQL front end: text in, syntax tree out. It has no
//! dependencies and never touches a database.
//!
//! ```
//! let parsed = zdb_sql::parse("SELECT name FROM users WHERE id = ?").unwrap();
//! assert_eq!(parsed.param_count, 1);
//! ```
//!
//! * [`parse`]: exactly one statement
//! * [`parse_script`]: several statements separated by `;`
//! * Keywords are case-insensitive; identifiers keep their case
//! * Parameters: `?` (numbered in order) and `$1`, `$2`, ...
//! * Every error carries a line and column

pub mod ast;
pub mod error;
mod lexer;
mod parser;

pub use ast::*;
pub use error::{ParseError, Result};
pub use parser::{parse, parse_script, Parsed};