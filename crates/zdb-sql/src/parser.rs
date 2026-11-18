// SPDX-License-Identifier: BUSL-1.1
//! Recursive-descent parser with precedence climbing for expressions.
//!
//! Binding powers, loosest to tightest:
//! `OR`(1) < `AND`(2) < `NOT`(3) < comparisons / `IS` / `IN` / `BETWEEN` /
//! `LIKE`(4) < `||`(5) < `+ -`(6) < `* / %`(7) < unary minus(8).

use crate::ast::*;
use crate::error::{ParseError, Result};
use crate::lexer::{tokenize, Spanned, Token};

const MAX_EXPR_DEPTH: usize = 128;

const NOT_BP: u8 = 3;
const CMP_BP: u8 = 4;
const CONCAT_BP: u8 = 5;
const UNARY_BP: u8 = 8;

/// Words that cannot be used as bare names (quote them with `"..."`).
const RESERVED: &[&str] = &[
    "AND", "AS", "ASC", "BEGIN", "BETWEEN", "BY", "COMMIT", "CREATE", "DEFAULT", "DELETE", "DESC",
    "DISTINCT", "DROP", "FALSE", "FROM", "GROUP", "HAVING", "IN", "INNER", "INSERT", "INTO", "IS",
    "JOIN", "LEFT", "LIKE", "LIMIT", "NOT", "NULL", "OFFSET", "ON", "OR", "ORDER", "PRIMARY",
    "ROLLBACK", "SELECT", "SET", "TABLE", "TRUE", "UNIQUE", "UPDATE", "VALUES", "WHERE",
];

fn is_reserved(text: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(text))
}

/// One parsed statement plus the number of bound parameters it expects.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    /// The statement.
    pub statement: Statement,
    /// Highest parameter index used (`?` and `$n`); the caller must supply
    /// at least this many values.
    pub param_count: usize,
}

/// Parse exactly one statement (a trailing `;` is fine).
pub fn parse(sql: &str) -> Result<Parsed> {
    let mut p = Parser::new(tokenize(sql)?);
    p.parse_one()
}

/// Parse any number of statements separated by `;`.
pub fn parse_script(sql: &str) -> Result<Vec<Parsed>> {
    let mut p = Parser::new(tokenize(sql)?);
    p.parse_all()
}

#[derive(Clone, Copy)]
enum Infix {
    Bin(BinaryOp),
    Is,
    In(bool),
    Between(bool),
    Like(bool),
}

struct Parser {
    tokens: Vec<Spanned>,
    pos: usize,
    next_param: usize,
    max_param: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Spanned>) -> Self {
        Parser {
            tokens,
            pos: 0,
            next_param: 0,
            max_param: 0,
            depth: 0,
        }
    }

    // ---- token helpers --------------------------------------------------------

    fn peek(&self) -> &Token {
        &self.tokens[self.pos].token
    }

    fn peek_at(&self, n: usize) -> &Token {
        let i = (self.pos + n).min(self.tokens.len() - 1);
        &self.tokens[i].token
    }

    fn advance(&mut self) {
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
    }

    fn error<T>(&self, msg: impl Into<String>) -> Result<T> {
        let s = &self.tokens[self.pos];
        Err(ParseError::new(msg, s.line, s.column))
    }

    fn unexpected<T>(&self, expected: &str) -> Result<T> {
        self.error(format!(
            "expected {expected}, found {}",
            self.peek().describe()
        ))
    }

    fn kw_at(&self, n: usize, kw: &str) -> bool {
        matches!(
            self.peek_at(n),
            Token::Ident { text, quoted: false } if text.eq_ignore_ascii_case(kw)
        )
    }

    fn is_kw(&self, kw: &str) -> bool {
        self.kw_at(0, kw)
    }

    fn accept_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<()> {
        if self.accept_kw(kw) {
            Ok(())
        } else {
            self.unexpected(kw)
        }
    }

    fn accept(&mut self, t: &Token) -> bool {
        if self.peek() == t {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, t: &Token, what: &str) -> Result<()> {
        if self.accept(t) {
            Ok(())
        } else {
            self.unexpected(what)
        }
    }

    fn ident(&mut self, what: &str) -> Result<String> {
        if let Token::Ident { text, quoted } = self.peek().clone() {
            if quoted || !is_reserved(&text) {
                self.advance();
                return Ok(text);
            }
        }
        self.unexpected(what)
    }

    fn at_alias(&self) -> bool {
        matches!(
            self.peek(),
            Token::Ident { text, quoted } if *quoted || !is_reserved(text)
        )
    }

    fn ident_list(&mut self, what: &str) -> Result<Vec<String>> {
        self.expect(&Token::LParen, "'('")?;
        let mut out = vec![self.ident(what)?];
        while self.accept(&Token::Comma) {
            out.push(self.ident(what)?);
        }
        self.expect(&Token::RParen, "')' or ','")?;
        Ok(out)
    }

    // ---- statements -------------------------------------------------------------

    fn parse_all(&mut self) -> Result<Vec<Parsed>> {
        let mut out = Vec::new();
        loop {
            while self.accept(&Token::Semicolon) {}
            if *self.peek() == Token::Eof {
                break;
            }
            out.push(self.one_statement()?);
            if !matches!(self.peek(), Token::Semicolon | Token::Eof) {
                return self.unexpected("';' or the end of the input");
            }
        }
        Ok(out)
    }

    fn parse_one(&mut self) -> Result<Parsed> {
        while self.accept(&Token::Semicolon) {}
        if *self.peek() == Token::Eof {
            return self.error("the SQL text is empty");
        }
        let parsed = self.one_statement()?;
        while self.accept(&Token::Semicolon) {}
        if *self.peek() != Token::Eof {
            return self.error(format!(
                "expected the end of the input, found {} (use parse_script for several statements)",
                self.peek().describe()
            ));
        }
        Ok(parsed)
    }

    fn one_statement(&mut self) -> Result<Parsed> {
        self.next_param = 0;
        self.max_param = 0;
        let statement = self.statement()?;
        Ok(Parsed {
            statement,
            param_count: self.max_param,
        })
    }

    fn statement(&mut self) -> Result<Statement> {
        if self.is_kw("SELECT") {
            Ok(Statement::Select(self.select()?))
        } else if self.is_kw("INSERT") {
            Ok(Statement::Insert(self.insert()?))
        } else if self.is_kw("UPDATE") {
            Ok(Statement::Update(self.update()?))
        } else if self.is_kw("DELETE") {
            Ok(Statement::Delete(self.delete()?))
        } else if self.is_kw("CREATE") {
            self.create()
        } else if self.is_kw("DROP") {
            self.drop_stmt()
        } else if self.accept_kw("BEGIN") {
            self.transaction_word();
            Ok(Statement::Begin)
        } else if self.accept_kw("COMMIT") {
            self.transaction_word();
            Ok(Statement::Commit)
        } else if self.accept_kw("ROLLBACK") {
            self.transaction_word();
            Ok(Statement::Rollback)
        } else {
            self.unexpected(
                "a statement (SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, BEGIN, COMMIT or ROLLBACK)",
            )
        }
    }

    fn transaction_word(&mut self) {
        if !self.accept_kw("TRANSACTION") {
            self.accept_kw("WORK");
        }
    }

    fn if_not_exists(&mut self) -> Result<bool> {
        if self.accept_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn if_exists(&mut self) -> Result<bool> {
        if self.accept_kw("IF") {
            self.expect_kw("EXISTS")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn create(&mut self) -> Result<Statement> {
        self.expect_kw("CREATE")?;
        let unique = self.accept_kw("UNIQUE");
        if self.accept_kw("INDEX") {
            let if_not_exists = self.if_not_exists()?;
            let name = self.ident("an index name")?;
            self.expect_kw("ON")?;
            let table = self.ident("a table name")?;
            let columns = self.ident_list("a column name")?;
            return Ok(Statement::CreateIndex(CreateIndex {
                name,
                table,
                columns,
                unique,
                if_not_exists,
            }));
        }
        if unique {
            return self.unexpected("INDEX");
        }
        self.expect_kw("TABLE")?;
        let if_not_exists = self.if_not_exists()?;
        let name = self.ident("a table name")?;
        self.expect(&Token::LParen, "'('")?;

        let mut columns: Vec<ColumnDef> = Vec::new();
        let mut table_pk: Option<Vec<String>> = None;
        loop {
            if self.is_kw("PRIMARY") && self.kw_at(1, "KEY") {
                self.advance();
                self.advance();
                if table_pk.is_some() {
                    return self.error("the table has more than one PRIMARY KEY clause");
                }
                table_pk = Some(self.ident_list("a column name")?);
            } else {
                columns.push(self.column_def()?);
            }
            if self.accept(&Token::Comma) {
                continue;
            }
            self.expect(&Token::RParen, "')' or ','")?;
            break;
        }

        let col_pks: Vec<String> = columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        let primary_key = match (col_pks.len(), table_pk) {
            (0, None) => Vec::new(),
            (0, Some(cols)) => cols,
            (1, None) => col_pks,
            (1, Some(_)) => {
                return self.error("PRIMARY KEY is declared on a column and on the table")
            }
            (_, _) => {
                return self.error(
                    "more than one column is marked PRIMARY KEY; use PRIMARY KEY (a, b) for a composite key",
                )
            }
        };
              for c in &columns {
            if c.autoincrement {
                if c.data_type != SqlType::Int {
                    return self.error(format!("AUTOINCREMENT column '{}' must be an INT", c.name));
                }
                if primary_key.len() != 1 || primary_key[0] != c.name {
                    return self.error(format!(
                        "AUTOINCREMENT column '{}' must be the table's only PRIMARY KEY column",
                        c.name
                    ));
                }
            }
            if c.default_now && c.data_type != SqlType::DateTime {
                return self.error(format!(
                    "DEFAULT NOW() needs a DATETIME column, but '{}' is not one",
                    c.name
                ));
            }
        }
        if columns.is_empty() {
            return self.error("a table needs at least one column");
        }
        Ok(Statement::CreateTable(CreateTable {
            name,
            if_not_exists,
            columns,
            primary_key,
        }))
    }

      fn column_def(&mut self) -> Result<ColumnDef> {
        let name = self.ident("a column name")?;
        let data_type = self.sql_type()?;
        let mut def = ColumnDef {
            name,
            data_type,
            not_null: false,
            primary_key: false,
            default: None,
            autoincrement: false,
            default_now: false,
            unique: false,
        };
        loop {
            if self.accept_kw("NOT") {
                self.expect_kw("NULL")?;
                def.not_null = true;
            } else if self.accept_kw("NULL") {
                // explicitly nullable: nothing to record
            } else if self.is_kw("PRIMARY") {
                self.advance();
                self.expect_kw("KEY")?;
                def.primary_key = true;
            } else if self.accept_kw("AUTOINCREMENT") || self.accept_kw("AUTO_INCREMENT") {
                def.autoincrement = true;
            } else if self.accept_kw("UNIQUE") {
                def.unique = true;
            } else if self.accept_kw("DEFAULT") {
                if def.default.is_some() || def.default_now {
                    return self.error("a column can have only one DEFAULT");
                }
                if self.accept_kw("CURRENT_TIMESTAMP") {
                    def.default_now = true;
                } else if self.is_kw("NOW") && *self.peek_at(1) == Token::LParen {
                    self.advance();
                    self.advance();
                    self.expect(&Token::RParen, "')'")?;
                    def.default_now = true;
                } else {
                    let neg = self.accept(&Token::Minus);
                    if !neg {
                        self.accept(&Token::Plus);
                    }
                    match self.literal_opt(neg)? {
                        Some(l) => def.default = Some(l),
                        None => return self.unexpected("a literal default value"),
                    }
                }
            } else {
                break;
            }
        }
        Ok(def)
    }

    fn sql_type(&mut self) -> Result<SqlType> {
        let Token::Ident { text: name, .. } = self.peek().clone() else {
            return self.unexpected("a data type");
        };
        let t = match name.to_ascii_uppercase().as_str() {
            "INT" | "INTEGER" | "BIGINT" | "SMALLINT" | "TINYINT" => SqlType::Int,
            "REAL" | "FLOAT" | "DOUBLE" => SqlType::Real,
            "TEXT" | "VARCHAR" | "CHAR" | "STRING" => SqlType::Text,
            "BOOL" | "BOOLEAN" => SqlType::Bool,
            "DATETIME" | "TIMESTAMP" => SqlType::DateTime,
            "JSON" => SqlType::Json,
            "BLOB" | "BYTES" => SqlType::Blob,
            _ => return self.error(format!("unknown data type '{name}'")),
        };
        self.advance();
        if name.eq_ignore_ascii_case("DOUBLE") {
            self.accept_kw("PRECISION");
        }
        if self.accept(&Token::LParen) {
            loop {
                if !matches!(self.peek(), Token::Integer(_)) {
                    return self.unexpected("a number");
                }
                self.advance();
                if !self.accept(&Token::Comma) {
                    break;
                }
            }
            self.expect(&Token::RParen, "')'")?;
        }
        Ok(t)
    }

    fn drop_stmt(&mut self) -> Result<Statement> {
        self.expect_kw("DROP")?;
        if self.accept_kw("TABLE") {
            let if_exists = self.if_exists()?;
            let name = self.ident("a table name")?;
            Ok(Statement::DropTable { name, if_exists })
        } else if self.accept_kw("INDEX") {
            let if_exists = self.if_exists()?;
            let name = self.ident("an index name")?;
            Ok(Statement::DropIndex { name, if_exists })
        } else {
            self.unexpected("TABLE or INDEX")
        }
    }

    fn insert(&mut self) -> Result<Insert> {
        self.expect_kw("INSERT")?;
        self.expect_kw("INTO")?;
        let table = self.ident("a table name")?;
        let columns = if *self.peek() == Token::LParen {
            Some(self.ident_list("a column name")?)
        } else {
            None
        };
        self.expect_kw("VALUES")?;
        let mut rows: Vec<Vec<Expr>> = Vec::new();
        loop {
            self.expect(&Token::LParen, "'('")?;
            let mut row = vec![self.expr(0)?];
            while self.accept(&Token::Comma) {
                row.push(self.expr(0)?);
            }
            self.expect(&Token::RParen, "')' or ','")?;
            let want = columns.as_ref().map_or_else(|| rows.first().map(Vec::len), |c| Some(c.len()));
            if let Some(n) = want {
                if row.len() != n {
                    return self.error(format!(
                        "every VALUES row must have {n} value(s), this one has {}",
                        row.len()
                    ));
                }
            }
            rows.push(row);
            if !self.accept(&Token::Comma) {
                break;
            }
        }
        Ok(Insert {
            table,
            columns,
            rows,
        })
    }

    fn update(&mut self) -> Result<Update> {
        self.expect_kw("UPDATE")?;
        let table = self.ident("a table name")?;
        self.expect_kw("SET")?;
        let mut assignments = Vec::new();
        loop {
            let col = self.ident("a column name")?;
            self.expect(&Token::Eq, "'='")?;
            assignments.push((col, self.expr(0)?));
            if !self.accept(&Token::Comma) {
                break;
            }
        }
        let where_clause = self.where_clause()?;
        Ok(Update {
            table,
            assignments,
            where_clause,
        })
    }

    fn delete(&mut self) -> Result<Delete> {
        self.expect_kw("DELETE")?;
        self.expect_kw("FROM")?;
        let table = self.ident("a table name")?;
        let where_clause = self.where_clause()?;
        Ok(Delete {
            table,
            where_clause,
        })
    }

    fn where_clause(&mut self) -> Result<Option<Expr>> {
        if self.accept_kw("WHERE") {
            Ok(Some(self.expr(0)?))
        } else {
            Ok(None)
        }
    }

    fn table_ref(&mut self) -> Result<TableRef> {
        let name = self.ident("a table name")?;
        let alias = if self.accept_kw("AS") || self.at_alias() {
    Some(self.ident("an alias")?)
} else {
    None
};
        Ok(TableRef { name, alias })
    }

    fn select(&mut self) -> Result<Select> {
        self.expect_kw("SELECT")?;
        let distinct = self.accept_kw("DISTINCT");

        let mut projection = vec![self.select_item()?];
        while self.accept(&Token::Comma) {
            projection.push(self.select_item()?);
        }

        let mut from = None;
        let mut joins = Vec::new();
        if self.accept_kw("FROM") {
            from = Some(self.table_ref()?);
            loop {
                let kind = if self.is_kw("JOIN") {
                    self.advance();
                    JoinKind::Inner
                } else if self.is_kw("INNER") && self.kw_at(1, "JOIN") {
                    self.advance();
                    self.advance();
                    JoinKind::Inner
                } else if self.is_kw("LEFT") {
                    self.advance();
                    self.accept_kw("OUTER");
                    self.expect_kw("JOIN")?;
                    JoinKind::Left
                } else {
                    break;
                };
                let table = self.table_ref()?;
                self.expect_kw("ON")?;
                let on = self.expr(0)?;
                joins.push(Join { kind, table, on });
            }
        }

        let where_clause = self.where_clause()?;

        let mut group_by = Vec::new();
        if self.accept_kw("GROUP") {
            self.expect_kw("BY")?;
            group_by.push(self.expr(0)?);
            while self.accept(&Token::Comma) {
                group_by.push(self.expr(0)?);
            }
        }
        let having = if self.accept_kw("HAVING") {
            Some(self.expr(0)?)
        } else {
            None
        };

        let mut order_by = Vec::new();
        if self.accept_kw("ORDER") {
            self.expect_kw("BY")?;
            loop {
                let expr = self.expr(0)?;
                let desc = if self.accept_kw("DESC") {
                    true
                } else {
                    self.accept_kw("ASC");
                    false
                };
                order_by.push(OrderBy { expr, desc });
                if !self.accept(&Token::Comma) {
                    break;
                }
            }
        }

        let mut limit = None;
        let mut offset = None;
        if self.accept_kw("LIMIT") {
            limit = Some(self.expr(0)?);
            if self.accept_kw("OFFSET") {
                offset = Some(self.expr(0)?);
            }
        }

        Ok(Select {
            distinct,
            projection,
            from,
            joins,
            where_clause,
            group_by,
            having,
            order_by,
            limit,
            offset,
        })
    }

    fn select_item(&mut self) -> Result<SelectItem> {
        if self.accept(&Token::Star) {
            return Ok(SelectItem::Wildcard);
        }
        if matches!(self.peek(), Token::Ident { text, quoted } if *quoted || !is_reserved(text))
            && *self.peek_at(1) == Token::Dot
            && *self.peek_at(2) == Token::Star
        {
            let table = self.ident("a table name")?;
            self.advance();
            self.advance();
            return Ok(SelectItem::QualifiedWildcard(table));
        }
        let expr = self.expr(0)?;
        let alias = if self.accept_kw("AS") || self.at_alias() {
    Some(self.ident("an alias")?)
} else {
    None
};
        Ok(SelectItem::Expr { expr, alias })
    }

    // ---- expressions ------------------------------------------------------------

    fn expr(&mut self, min_bp: u8) -> Result<Expr> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return self.error("the expression is nested too deeply");
        }
        let result = self.expr_inner(min_bp);
        self.depth -= 1;
        result
    }

    fn infix_op(&self) -> Option<(u8, Infix)> {
        Some(match self.peek() {
            Token::Eq => (CMP_BP, Infix::Bin(BinaryOp::Eq)),
            Token::Ne => (CMP_BP, Infix::Bin(BinaryOp::Ne)),
            Token::Lt => (CMP_BP, Infix::Bin(BinaryOp::Lt)),
            Token::Le => (CMP_BP, Infix::Bin(BinaryOp::Le)),
            Token::Gt => (CMP_BP, Infix::Bin(BinaryOp::Gt)),
            Token::Ge => (CMP_BP, Infix::Bin(BinaryOp::Ge)),
            Token::Concat => (CONCAT_BP, Infix::Bin(BinaryOp::Concat)),
            Token::Plus => (6, Infix::Bin(BinaryOp::Add)),
            Token::Minus => (6, Infix::Bin(BinaryOp::Sub)),
            Token::Star => (7, Infix::Bin(BinaryOp::Mul)),
            Token::Slash => (7, Infix::Bin(BinaryOp::Div)),
            Token::Percent => (7, Infix::Bin(BinaryOp::Mod)),
            Token::Ident {
                text,
                quoted: false,
            } => match text.to_ascii_uppercase().as_str() {
                "OR" => (1, Infix::Bin(BinaryOp::Or)),
                "AND" => (2, Infix::Bin(BinaryOp::And)),
                "IS" => (CMP_BP, Infix::Is),
                "IN" => (CMP_BP, Infix::In(false)),
                "BETWEEN" => (CMP_BP, Infix::Between(false)),
                "LIKE" => (CMP_BP, Infix::Like(false)),
                "NOT" if self.kw_at(1, "IN") => (CMP_BP, Infix::In(true)),
                "NOT" if self.kw_at(1, "BETWEEN") => (CMP_BP, Infix::Between(true)),
                "NOT" if self.kw_at(1, "LIKE") => (CMP_BP, Infix::Like(true)),
                _ => return None,
            },
            _ => return None,
        })
    }

    fn expr_inner(&mut self, min_bp: u8) -> Result<Expr> {
        let mut left = self.prefix()?;
        while let Some((bp, kind)) = self.infix_op() {
            if bp < min_bp {
                break;
            }
            match kind {
                Infix::Bin(op) => {
                    self.advance();
                    let right = self.expr(bp + 1)?;
                    left = Expr::Binary {
                        op,
                        left: Box::new(left),
                        right: Box::new(right),
                    };
                }
                Infix::Is => {
                    self.advance();
                    let negated = self.accept_kw("NOT");
                    self.expect_kw("NULL")?;
                    left = Expr::IsNull {
                        expr: Box::new(left),
                        negated,
                    };
                }
                Infix::In(negated) => {
                    self.advance();
                    if negated {
                        self.advance();
                    }
                    self.expect(&Token::LParen, "'('")?;
                    let mut list = vec![self.expr(0)?];
                    while self.accept(&Token::Comma) {
                        list.push(self.expr(0)?);
                    }
                    self.expect(&Token::RParen, "')' or ','")?;
                    left = Expr::InList {
                        expr: Box::new(left),
                        list,
                        negated,
                    };
                }
                Infix::Between(negated) => {
                    self.advance();
                    if negated {
                        self.advance();
                    }
                    let low = self.expr(CONCAT_BP)?;
                    self.expect_kw("AND")?;
                    let high = self.expr(CONCAT_BP)?;
                    left = Expr::Between {
                        expr: Box::new(left),
                        low: Box::new(low),
                        high: Box::new(high),
                        negated,
                    };
                }
                Infix::Like(negated) => {
                    self.advance();
                    if negated {
                        self.advance();
                    }
                    let pattern = self.expr(CONCAT_BP)?;
                    left = Expr::Like {
                        expr: Box::new(left),
                        pattern: Box::new(pattern),
                        negated,
                    };
                }
            }
        }
        Ok(left)
    }

    fn signed_integer(&self, n: u64, neg: bool) -> Result<i64> {
        if neg {
            if n <= (i64::MAX as u64) + 1 {
                Ok((-(n as i128)) as i64)
            } else {
                self.error("integer literal is out of range")
            }
        } else if n <= i64::MAX as u64 {
            Ok(n as i64)
        } else {
            self.error("integer literal is out of range")
        }
    }

    /// If the next token is a literal, consume and return it.
    /// `neg` applies a leading minus to numbers.
    fn literal_opt(&mut self, neg: bool) -> Result<Option<Literal>> {
        let lit = match self.peek().clone() {
            Token::Integer(n) => Literal::Int(self.signed_integer(n, neg)?),
            Token::Float(f) => Literal::Real(if neg { -f } else { f }),
            Token::Str(s) if !neg => Literal::Text(s),
            Token::Blob(b) if !neg => Literal::Blob(b),
            Token::Ident {
                text,
                quoted: false,
            } if !neg => match text.to_ascii_uppercase().as_str() {
                "NULL" => Literal::Null,
                "TRUE" => Literal::Bool(true),
                "FALSE" => Literal::Bool(false),
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };
        self.advance();
        Ok(Some(lit))
    }

    fn prefix(&mut self) -> Result<Expr> {
        match self.peek().clone() {
            Token::Minus => {
                self.advance();
                if matches!(self.peek(), Token::Integer(_) | Token::Float(_)) {
                    if let Some(lit) = self.literal_opt(true)? {
                        return Ok(Expr::Literal(lit));
                    }
                }
                let e = self.expr(UNARY_BP)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(e),
                })
            }
            Token::Plus => {
                self.advance();
                self.expr(UNARY_BP)
            }
            Token::Integer(_) | Token::Float(_) | Token::Str(_) | Token::Blob(_) => {
                match self.literal_opt(false)? {
                    Some(lit) => Ok(Expr::Literal(lit)),
                    None => self.unexpected("an expression"),
                }
            }
            Token::Param(p) => {
                self.advance();
                let idx = match p {
                    None => {
                        self.next_param += 1;
                        self.next_param
                    }
                    Some(n) => n,
                };
                self.max_param = self.max_param.max(idx);
                Ok(Expr::Param(idx))
            }
            Token::LParen => {
                self.advance();
                let e = self.expr(0)?;
                self.expect(&Token::RParen, "')'")?;
                Ok(e)
            }
            Token::Ident { text, quoted } => {
                if !quoted {
                    if text.eq_ignore_ascii_case("NOT") {
                        self.advance();
                        let e = self.expr(NOT_BP)?;
                        return Ok(Expr::Unary {
                            op: UnaryOp::Not,
                            expr: Box::new(e),
                        });
                    }
                    if let Some(lit) = self.literal_opt(false)? {
                        return Ok(Expr::Literal(lit));
                    }
                    if is_reserved(&text) {
                        return self.unexpected("an expression");
                    }
                }
                self.advance();
                if !quoted && *self.peek() == Token::LParen {
                    return self.function_call(text);
                }
                if self.accept(&Token::Dot) {
                    let name = self.ident("a column name")?;
                    return Ok(Expr::Column {
                        table: Some(text),
                        name,
                    });
                }
                Ok(Expr::Column {
                    table: None,
                    name: text,
                })
            }
            _ => self.unexpected("an expression"),
        }
    }

    fn function_call(&mut self, name: String) -> Result<Expr> {
        self.advance(); // '('
        let name = name.to_ascii_uppercase();
        if self.accept(&Token::Star) {
            self.expect(&Token::RParen, "')'")?;
            return Ok(Expr::Function {
                name,
                args: Vec::new(),
                star: true,
                distinct: false,
            });
        }
        let distinct = self.accept_kw("DISTINCT");
        let mut args = Vec::new();
        if !self.accept(&Token::RParen) {
            loop {
                args.push(self.expr(0)?);
                if self.accept(&Token::Comma) {
                    continue;
                }
                self.expect(&Token::RParen, "')' or ','")?;
                break;
            }
        }
        Ok(Expr::Function {
            name,
            args,
            star: false,
            distinct,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(l: &Literal) -> String {
        match l {
            Literal::Null => "null".into(),
            Literal::Int(i) => i.to_string(),
            Literal::Real(f) => format!("{f}"),
            Literal::Text(s) => format!("'{s}'"),
            Literal::Bool(b) => b.to_string(),
            Literal::Blob(b) => format!("x{}", b.len()),
        }
    }

    fn sx(e: &Expr) -> String {
        let many = |v: &[Expr]| v.iter().map(sx).collect::<Vec<_>>().join(" ");
        match e {
            Expr::Literal(l) => lit(l),
            Expr::Column { table, name } => match table {
                Some(t) => format!("{t}.{name}"),
                None => name.clone(),
            },
            Expr::Param(n) => format!("?{n}"),
            Expr::Unary { op, expr } => {
                let o = if *op == UnaryOp::Neg { "neg" } else { "not" };
                format!("({o} {})", sx(expr))
            }
            Expr::Binary { op, left, right } => {
                format!("({} {} {})", op.symbol(), sx(left), sx(right))
            }
            Expr::IsNull { expr, negated } => {
                let o = if *negated { "is-not-null" } else { "is-null" };
                format!("({o} {})", sx(expr))
            }
            Expr::InList {
                expr,
                list,
                negated,
            } => {
                let o = if *negated { "not-in" } else { "in" };
                format!("({o} {} {})", sx(expr), many(list))
            }
            Expr::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let o = if *negated { "not-between" } else { "between" };
                format!("({o} {} {} {})", sx(expr), sx(low), sx(high))
            }
            Expr::Like {
                expr,
                pattern,
                negated,
            } => {
                let o = if *negated { "not-like" } else { "like" };
                format!("({o} {} {})", sx(expr), sx(pattern))
            }
            Expr::Function {
                name,
                args,
                star,
                distinct,
            } => {
                if *star {
                    format!("{name}(*)")
                } else {
                    let d = if *distinct { "distinct " } else { "" };
                    format!("{name}({d}{})", many(args))
                }
            }
        }
    }

    fn stmt(sql: &str) -> Statement {
        parse(sql).unwrap().statement
    }

    fn select(sql: &str) -> Select {
        match stmt(sql) {
            Statement::Select(s) => s,
            other => panic!("not a SELECT: {other:?}"),
        }
    }

    fn ex(sql: &str) -> String {
        let s = select(&format!("SELECT {sql}"));
        match &s.projection[0] {
            SelectItem::Expr { expr, .. } => sx(expr),
            other => panic!("unexpected item {other:?}"),
        }
    }

    fn fails(sql: &str) -> ParseError {
        parse(sql).unwrap_err()
    }

    #[test]
    fn arithmetic_precedence() {
        assert_eq!(ex("1 + 2 * 3"), "(+ 1 (* 2 3))");
        assert_eq!(ex("1 * 2 + 3"), "(+ (* 1 2) 3)");
        assert_eq!(ex("1 - 2 - 3"), "(- (- 1 2) 3)");
        assert_eq!(ex("(1 + 2) * 3"), "(* (+ 1 2) 3)");
        assert_eq!(ex("10 % 3 / 2"), "(/ (% 10 3) 2)");
    }

    #[test]
    fn logical_precedence() {
        assert_eq!(ex("a OR b AND c"), "(OR a (AND b c))");
        assert_eq!(ex("a and b or c"), "(OR (AND a b) c)");
        assert_eq!(ex("NOT a = b"), "(not (= a b))");
        assert_eq!(ex("NOT a AND b"), "(AND (not a) b)");
        assert_eq!(ex("a AND NOT b = c"), "(AND a (not (= b c)))");
    }

    #[test]
    fn unary_and_concat() {
        assert_eq!(ex("-a * b"), "(* (neg a) b)");
        assert_eq!(ex("a || b || c"), "(|| (|| a b) c)");
        assert_eq!(ex("a || b = c"), "(= (|| a b) c)");
        assert_eq!(ex("2 - -3"), "(- 2 -3)");
    }

    #[test]
    fn comparison_forms() {
        assert_eq!(ex("a != b"), "(!= a b)");
        assert_eq!(ex("a <> b"), "(!= a b)");
        assert_eq!(ex("a >= 1 AND a < 5"), "(AND (>= a 1) (< a 5))");
        assert_eq!(ex("a IS NULL AND b IS NOT NULL"), "(AND (is-null a) (is-not-null b))");
        assert_eq!(ex("a IN (1, 2, 3) OR b NOT IN (4)"), "(OR (in a 1 2 3) (not-in b 4))");
        assert_eq!(ex("name NOT LIKE 'a%'"), "(not-like name 'a%')");
        assert_eq!(ex("n LIKE 'a' || '%'"), "(like n (|| 'a' '%'))");
    }

    #[test]
    fn between_does_not_swallow_and() {
        assert_eq!(ex("x BETWEEN 1 AND 2 AND y"), "(AND (between x 1 2) y)");
        assert_eq!(
            ex("x NOT BETWEEN a + 1 AND b * 2"),
            "(not-between x (+ a 1) (* b 2))"
        );
    }

    #[test]
    fn literals() {
        assert_eq!(ex("-5"), "-5");
        assert_eq!(ex("-9223372036854775808"), "-9223372036854775808");
        assert_eq!(ex("9223372036854775807"), "9223372036854775807");
        assert!(fails("SELECT 9223372036854775808").message.contains("out of range"));
        assert_eq!(ex("1.5e3"), "1500");
        assert_eq!(ex(".5"), "0.5");
        assert_eq!(ex("TRUE"), "true");
        assert_eq!(ex("null"), "null");
        assert_eq!(ex("'it''s'"), "'it's'");
        assert_eq!(ex("x'0a0b'"), "x2");
        assert_eq!(ex("1 -- trailing\n + 2"), "(+ 1 2)");
    }

    #[test]
    fn names_and_quoting() {
        assert_eq!(ex("t.col = 1"), "(= t.col 1)");
        assert_eq!(ex("\"select\" + 1"), "(+ select 1)");
        assert_eq!(ex("MyCol"), "MyCol");
        assert!(parse("SELECT from FROM t").is_err());
    }

    #[test]
    fn parameters_are_numbered() {
        let p = parse("SELECT 1 WHERE a = ? AND b = $3 AND c = ?").unwrap();
        assert_eq!(p.param_count, 3);
        let s = match p.statement {
            Statement::Select(s) => s,
            _ => unreachable!(),
        };
        assert_eq!(sx(&s.where_clause.unwrap()), "(AND (AND (= a ?1) (= b ?3)) (= c ?2))");
        assert_eq!(parse("SELECT 1").unwrap().param_count, 0);
    }

    #[test]
    fn functions() {
        assert_eq!(ex("COUNT(*)"), "COUNT(*)");
        assert_eq!(ex("count(DISTINCT x)"), "COUNT(distinct x)");
        assert_eq!(ex("max(a, 1+2)"), "MAX(a (+ 1 2))");
        assert_eq!(ex("now()"), "NOW()");
    }

    #[test]
    fn create_table_full() {
        let s = stmt(
            "CREATE TABLE IF NOT EXISTS users (\
                id INTEGER PRIMARY KEY, \
                name VARCHAR(255) NOT NULL DEFAULT 'anon', \
                score DOUBLE PRECISION DEFAULT -1.5, \
                active BOOL DEFAULT TRUE, \
                born TIMESTAMP, doc JSON, pic BLOB)",
        );
        let Statement::CreateTable(c) = s else {
            panic!("not CREATE TABLE")
        };
        assert!(c.if_not_exists);
        assert_eq!(c.name, "users");
        assert_eq!(c.columns.len(), 7);
        assert_eq!(c.primary_key, vec!["id".to_string()]);
        assert_eq!(c.columns[0].data_type, SqlType::Int);
        assert!(c.columns[0].primary_key);
        assert!(c.columns[1].not_null);
        assert_eq!(c.columns[1].default, Some(Literal::Text("anon".into())));
        assert_eq!(c.columns[2].data_type, SqlType::Real);
        assert_eq!(c.columns[2].default, Some(Literal::Real(-1.5)));
        assert_eq!(c.columns[3].default, Some(Literal::Bool(true)));
        assert_eq!(c.columns[4].data_type, SqlType::DateTime);
        assert_eq!(c.columns[5].data_type, SqlType::Json);
        assert_eq!(c.columns[6].data_type, SqlType::Blob);
    }

    #[test]
    fn create_table_key_forms() {
        let Statement::CreateTable(c) =
            stmt("CREATE TABLE e (u TEXT, ts DATETIME, k TEXT, PRIMARY KEY (u, ts))")
        else {
            panic!()
        };
        assert_eq!(c.primary_key, vec!["u".to_string(), "ts".to_string()]);

        let Statement::CreateTable(c) = stmt("CREATE TABLE logs (msg TEXT)") else {
            panic!()
        };
        assert!(c.primary_key.is_empty());

        assert!(fails("CREATE TABLE t (a INT PRIMARY KEY, PRIMARY KEY (a))")
            .message
            .contains("column and on the table"));
        assert!(fails("CREATE TABLE t (a INT PRIMARY KEY, b INT PRIMARY KEY)")
            .message
            .contains("composite"));
        assert!(fails("CREATE TABLE t (a INT,)").message.contains("expected"));
        assert!(fails("CREATE TABLE t (a FANCY)").message.contains("unknown data type"));
        assert!(fails("CREATE TABLE t ()").message.contains("expected"));
        assert!(fails("CREATE TABLE t (a INT").message.contains("expected"));
    }

    #[test]
    fn index_and_drop_statements() {
        assert_eq!(
            stmt("CREATE UNIQUE INDEX IF NOT EXISTS ix ON t (a, b)"),
            Statement::CreateIndex(CreateIndex {
                name: "ix".into(),
                table: "t".into(),
                columns: vec!["a".into(), "b".into()],
                unique: true,
                if_not_exists: true,
            })
        );
        assert_eq!(
            stmt("DROP TABLE IF EXISTS t"),
            Statement::DropTable {
                name: "t".into(),
                if_exists: true
            }
        );
        assert_eq!(
            stmt("drop index ix"),
            Statement::DropIndex {
                name: "ix".into(),
                if_exists: false
            }
        );
        assert!(parse("CREATE UNIQUE TABLE t (a INT)").is_err());
    }

    #[test]
    fn insert_forms() {
        let p = parse("INSERT INTO t (a, b) VALUES (1, 'x'), (?, $2)").unwrap();
        assert_eq!(p.param_count, 2);
        let Statement::Insert(i) = p.statement else {
            panic!()
        };
        assert_eq!(i.table, "t");
        assert_eq!(i.columns, Some(vec!["a".to_string(), "b".to_string()]));
        assert_eq!(i.rows.len(), 2);

        let Statement::Insert(i) = stmt("INSERT INTO t VALUES (1, 2, 3)") else {
            panic!()
        };
        assert!(i.columns.is_none());

        assert!(fails("INSERT INTO t (a, b) VALUES (1)").message.contains("2 value"));
        assert!(fails("INSERT INTO t VALUES (1, 2), (3)").message.contains("2 value"));
        assert!(parse("INSERT INTO t VALUES ()").is_err());
        assert!(parse("INSERT INTO t").is_err());
    }

    #[test]
    fn select_full() {
        let s = select(
            "SELECT DISTINCT u.id, COUNT(*) AS n, name nm \
             FROM users u \
             LEFT OUTER JOIN orders AS o ON o.uid = u.id \
             INNER JOIN x ON x.a = o.a \
             WHERE u.age >= 18 GROUP BY u.id HAVING COUNT(*) > 1 \
             ORDER BY n DESC, u.id LIMIT 10 OFFSET 5",
        );
        assert!(s.distinct);
        assert_eq!(s.projection.len(), 3);
        assert!(matches!(&s.projection[1], SelectItem::Expr { alias: Some(a), .. } if a == "n"));
        assert!(matches!(&s.projection[2], SelectItem::Expr { alias: Some(a), .. } if a == "nm"));
        let from = s.from.unwrap();
        assert_eq!((from.name.as_str(), from.alias.as_deref()), ("users", Some("u")));
        assert_eq!(s.joins.len(), 2);
        assert_eq!(s.joins[0].kind, JoinKind::Left);
        assert_eq!(s.joins[0].table.alias.as_deref(), Some("o"));
        assert_eq!(s.joins[1].kind, JoinKind::Inner);
        assert!(s.where_clause.is_some());
        assert_eq!(s.group_by.len(), 1);
        assert!(s.having.is_some());
        assert_eq!(s.order_by.len(), 2);
        assert!(s.order_by[0].desc && !s.order_by[1].desc);
        assert_eq!(s.limit, Some(Expr::Literal(Literal::Int(10))));
        assert_eq!(s.offset, Some(Expr::Literal(Literal::Int(5))));
    }

    #[test]
    fn select_small_forms() {
        let s = select("SELECT 1");
        assert!(s.from.is_none());
        let s = select("SELECT t.*, * FROM t");
        assert_eq!(
            s.projection,
            vec![SelectItem::QualifiedWildcard("t".into()), SelectItem::Wildcard]
        );
        let s = select("select a from t where a > ? limit ?");
        assert_eq!(parse("select a from t where a > ? limit ?").unwrap().param_count, 2);
        assert!(s.limit.is_some());
        assert!(parse("SELECT * FROM").is_err());
        assert!(parse("SELECT a b c FROM t").is_err());
        assert!(parse("SELECT").is_err());
    }

    #[test]
    fn update_and_delete() {
        let Statement::Update(u) = stmt("UPDATE t SET a = a + 1, b = 'x' WHERE id = ?") else {
            panic!()
        };
        assert_eq!(u.table, "t");
        assert_eq!(u.assignments.len(), 2);
        assert_eq!(u.assignments[0].0, "a");
        assert!(u.where_clause.is_some());

        let Statement::Delete(d) = stmt("DELETE FROM t") else {
            panic!()
        };
        assert!(d.where_clause.is_none());
        assert!(parse("DELETE t").is_err());
        assert!(parse("UPDATE t SET").is_err());
    }

    #[test]
    fn transaction_statements() {
        assert_eq!(stmt("BEGIN"), Statement::Begin);
        assert_eq!(stmt("begin transaction"), Statement::Begin);
        assert_eq!(stmt("COMMIT"), Statement::Commit);
        assert_eq!(stmt("COMMIT WORK;"), Statement::Commit);
        assert_eq!(stmt("ROLLBACK"), Statement::Rollback);
    }

    #[test]
    fn scripts() {
        let all = parse_script("BEGIN; INSERT INTO t VALUES (1);; COMMIT;").unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].param_count, 0);

        let all = parse_script("SELECT ?; SELECT ?, ?").unwrap();
        assert_eq!(
            all.iter().map(|p| p.param_count).collect::<Vec<_>>(),
            vec![1, 2]
        );

        assert!(parse_script("").unwrap().is_empty());
        assert!(parse("BEGIN; COMMIT").is_err());
        assert!(parse("").is_err());
        assert!(parse(";;").is_err());
        assert!(parse("SELECT 1;").is_ok());
        assert!(parse_script("SELECT 1 SELECT 2").is_err());
    }

    #[test]
    fn errors_carry_positions() {
        let e = fails("SELECT FROM t");
        assert_eq!((e.line, e.column), (1, 8));
        assert!(e.message.contains("expected an expression"));

        let e = fails("SELECT 1\nFROM\n");
        assert_eq!((e.line, e.column), (3, 1));

        let e = fails("SELEC 1");
        assert_eq!((e.line, e.column), (1, 1));
        assert!(e.to_string().contains("line 1, column 1"));
    }

    #[test]
    fn deep_nesting_is_rejected_not_crashed() {
        let parens = format!("SELECT {}1{}", "(".repeat(500), ")".repeat(500));
        assert!(fails(&parens).message.contains("nested too deeply"));

        let minuses = format!("SELECT {}1", "- ".repeat(500));
        assert!(fails(&minuses).message.contains("nested too deeply"));

        let nots = format!("SELECT {}a", "NOT ".repeat(500));
        assert!(fails(&nots).message.contains("nested too deeply"));

        // Reasonable nesting still works.
        let ok = format!("SELECT {}1{}", "(".repeat(50), ")".repeat(50));
        assert!(parse(&ok).is_ok());
    }
}