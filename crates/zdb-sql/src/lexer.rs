// SPDX-License-Identifier: BUSL-1.1
//! SQL tokenizer: text to tokens with line/column positions.

use crate::error::{ParseError, Result};

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Token {
    Ident { text: String, quoted: bool },
    Integer(u64),
    Float(f64),
    Str(String),
    Blob(Vec<u8>),
    /// `?` is `None`, `$n` is `Some(n)`.
    Param(Option<usize>),
    LParen,
    RParen,
    Comma,
    Semicolon,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Concat,
    Eof,
}

impl Token {
    /// Human-readable description for error messages.
    pub(crate) fn describe(&self) -> String {
        match self {
            Token::Ident { text, quoted: false } => format!("'{text}'"),
            Token::Ident { text, quoted: true } => format!("quoted name \"{text}\""),
            Token::Integer(_) | Token::Float(_) => "a number".to_string(),
            Token::Str(_) => "a string literal".to_string(),
            Token::Blob(_) => "a blob literal".to_string(),
            Token::Param(_) => "a parameter".to_string(),
            Token::LParen => "'('".to_string(),
            Token::RParen => "')'".to_string(),
            Token::Comma => "','".to_string(),
            Token::Semicolon => "';'".to_string(),
            Token::Dot => "'.'".to_string(),
            Token::Star => "'*'".to_string(),
            Token::Plus => "'+'".to_string(),
            Token::Minus => "'-'".to_string(),
            Token::Slash => "'/'".to_string(),
            Token::Percent => "'%'".to_string(),
            Token::Eq => "'='".to_string(),
            Token::Ne => "'!='".to_string(),
            Token::Lt => "'<'".to_string(),
            Token::Le => "'<='".to_string(),
            Token::Gt => "'>'".to_string(),
            Token::Ge => "'>='".to_string(),
            Token::Concat => "'||'".to_string(),
            Token::Eof => "the end of the input".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Spanned {
    pub token: Token,
    pub line: usize,
    pub column: usize,
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
}

/// Split `sql` into tokens. The last token is always `Eof`.
pub(crate) fn tokenize(sql: &str) -> Result<Vec<Spanned>> {
    let mut lx = Lexer {
        chars: sql.chars().collect(),
        pos: 0,
        line: 1,
        col: 1,
    };
    let mut out = Vec::new();
    loop {
        lx.skip_trivia()?;
        let (line, column) = (lx.line, lx.col);
        let token = lx.token(line, column)?;
        let eof = token == Token::Eof;
        out.push(Spanned {
            token,
            line,
            column,
        });
        if eof {
            break;
        }
    }
    Ok(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| Some((hex_digit(p[0])? << 4) | hex_digit(p[1])?))
        .collect()
}

impl Lexer {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, n: usize) -> Option<char> {
        self.chars.get(self.pos + n).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if c == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(c)
    }

    fn skip_trivia(&mut self) -> Result<()> {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => {
                    self.bump();
                }
                Some('-') if self.peek_at(1) == Some('-') => {
                    while let Some(c) = self.peek() {
                        if c == '\n' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some('/') if self.peek_at(1) == Some('*') => {
                    let (l, c) = (self.line, self.col);
                    self.bump();
                    self.bump();
                    loop {
                        match self.peek() {
                            None => {
                                return Err(ParseError::new("unterminated block comment", l, c))
                            }
                            Some('*') if self.peek_at(1) == Some('/') => {
                                self.bump();
                                self.bump();
                                break;
                            }
                            Some(_) => {
                                self.bump();
                            }
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn token(&mut self, line: usize, col: usize) -> Result<Token> {
        let Some(c) = self.peek() else {
            return Ok(Token::Eof);
        };
        match c {
            c if c.is_ascii_alphabetic() || c == '_' => self.word(line, col),
            c if c.is_ascii_digit() => self.number(line, col),
            '.' if self.peek_at(1).is_some_and(|d| d.is_ascii_digit()) => self.number(line, col),
            '"' => self.quoted_ident(line, col),
            '\'' => {
                self.bump();
                Ok(Token::Str(self.string_body('\'', line, col)?))
            }
            '?' => {
                self.bump();
                Ok(Token::Param(None))
            }
            '$' => self.dollar_param(line, col),
            _ => self.symbol(c, line, col),
        }
    }

    fn word(&mut self, line: usize, col: usize) -> Result<Token> {
        let mut text = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                text.push(c);
                self.bump();
            } else {
                break;
            }
        }
        if (text == "x" || text == "X") && self.peek() == Some('\'') {
            self.bump();
            let body = self.string_body('\'', line, col)?;
            return match decode_hex(&body) {
                Some(bytes) => Ok(Token::Blob(bytes)),
                None => Err(ParseError::new(
                    "blob literal must be an even number of hex digits",
                    line,
                    col,
                )),
            };
        }
        Ok(Token::Ident {
            text,
            quoted: false,
        })
    }

    fn string_body(&mut self, quote: char, line: usize, col: usize) -> Result<String> {
        let mut s = String::new();
        loop {
            match self.bump() {
                None => {
                    return Err(ParseError::new(
                        if quote == '\'' {
                            "unterminated string literal"
                        } else {
                            "unterminated quoted name"
                        },
                        line,
                        col,
                    ))
                }
                Some(c) if c == quote => {
                    if self.peek() == Some(quote) {
                        self.bump();
                        s.push(quote);
                    } else {
                        return Ok(s);
                    }
                }
                Some(c) => s.push(c),
            }
        }
    }

    fn quoted_ident(&mut self, line: usize, col: usize) -> Result<Token> {
        self.bump();
        let text = self.string_body('"', line, col)?;
        if text.is_empty() {
            return Err(ParseError::new("a quoted name cannot be empty", line, col));
        }
        Ok(Token::Ident { text, quoted: true })
    }

    fn number(&mut self, line: usize, col: usize) -> Result<Token> {
        let mut text = String::new();
        let mut is_float = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                text.push(c);
                self.bump();
            } else {
                break;
            }
        }
        if self.peek() == Some('.') && self.peek_at(1).is_some_and(|d| d.is_ascii_digit()) {
            is_float = true;
            text.push('.');
            self.bump();
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    text.push(c);
                    self.bump();
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            let sign = matches!(self.peek_at(1), Some('+' | '-'));
            let digit_at = if sign { 2 } else { 1 };
            if self.peek_at(digit_at).is_some_and(|d| d.is_ascii_digit()) {
                is_float = true;
                text.push('e');
                self.bump();
                if sign {
                    if let Some(s) = self.bump() {
                        text.push(s);
                    }
                }
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        text.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
        }
        if self
            .peek()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return Err(ParseError::new("invalid number", line, col));
        }
        if is_float {
            match text.parse::<f64>() {
                Ok(f) if f.is_finite() => Ok(Token::Float(f)),
                _ => Err(ParseError::new("invalid or out-of-range number", line, col)),
            }
        } else {
            text.parse::<u64>()
                .map(Token::Integer)
                .map_err(|_| ParseError::new("integer literal is too large", line, col))
        }
    }

    fn dollar_param(&mut self, line: usize, col: usize) -> Result<Token> {
        self.bump();
        let mut digits = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                digits.push(c);
                self.bump();
            } else {
                break;
            }
        }
        match digits.parse::<usize>() {
            Ok(n) if (1..=65_535).contains(&n) => Ok(Token::Param(Some(n))),
            _ => Err(ParseError::new(
                "a parameter must be $1 to $65535",
                line,
                col,
            )),
        }
    }

    fn symbol(&mut self, c: char, line: usize, col: usize) -> Result<Token> {
        self.bump();
        Ok(match c {
            '(' => Token::LParen,
            ')' => Token::RParen,
            ',' => Token::Comma,
            ';' => Token::Semicolon,
            '.' => Token::Dot,
            '*' => Token::Star,
            '+' => Token::Plus,
            '-' => Token::Minus,
            '/' => Token::Slash,
            '%' => Token::Percent,
            '=' => {
                if self.peek() == Some('=') {
                    self.bump();
                }
                Token::Eq
            }
            '<' => match self.peek() {
                Some('=') => {
                    self.bump();
                    Token::Le
                }
                Some('>') => {
                    self.bump();
                    Token::Ne
                }
                _ => Token::Lt,
            },
            '>' => {
                if self.peek() == Some('=') {
                    self.bump();
                    Token::Ge
                } else {
                    Token::Gt
                }
            }
            '!' => {
                if self.peek() == Some('=') {
                    self.bump();
                    Token::Ne
                } else {
                    return Err(ParseError::new("expected '=' after '!'", line, col));
                }
            }
            '|' => {
                if self.peek() == Some('|') {
                    self.bump();
                    Token::Concat
                } else {
                    return Err(ParseError::new("expected '||'", line, col));
                }
            }
            other => {
                return Err(ParseError::new(
                    format!("unexpected character '{other}'"),
                    line,
                    col,
                ))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(sql: &str) -> Vec<Token> {
        tokenize(sql)
            .unwrap()
            .into_iter()
            .map(|s| s.token)
            .collect()
    }

    fn id(s: &str) -> Token {
        Token::Ident {
            text: s.to_string(),
            quoted: false,
        }
    }

    fn err(sql: &str) -> ParseError {
        tokenize(sql).unwrap_err()
    }

    #[test]
    fn mixed_statement() {
        let t = toks("SELECT a, 'x''y' FROM \"my t\" -- note\n WHERE x>=1.5e2 /* b */ AND y<>?");
        assert_eq!(
            t,
            vec![
                id("SELECT"),
                id("a"),
                Token::Comma,
                Token::Str("x'y".into()),
                id("FROM"),
                Token::Ident {
                    text: "my t".into(),
                    quoted: true
                },
                id("WHERE"),
                id("x"),
                Token::Ge,
                Token::Float(150.0),
                id("AND"),
                id("y"),
                Token::Ne,
                Token::Param(None),
                Token::Eof,
            ]
        );
    }

    #[test]
    fn numbers() {
        assert_eq!(toks("42")[0], Token::Integer(42));
        assert_eq!(toks("1.5")[0], Token::Float(1.5));
        assert_eq!(toks(".5")[0], Token::Float(0.5));
        assert_eq!(toks("1e3")[0], Token::Float(1000.0));
        assert_eq!(toks("2.5E-1")[0], Token::Float(0.25));
        assert_eq!(toks("18446744073709551615")[0], Token::Integer(u64::MAX));
        assert!(err("18446744073709551616").message.contains("too large"));
        assert!(err("12abc").message.contains("invalid number"));
    }

    #[test]
    fn operators_and_params() {
        assert_eq!(
            toks("<= <> != >= || $12 ="),
            vec![
                Token::Le,
                Token::Ne,
                Token::Ne,
                Token::Ge,
                Token::Concat,
                Token::Param(Some(12)),
                Token::Eq,
                Token::Eof
            ]
        );
        assert!(tokenize("$0").is_err());
        assert!(tokenize("$").is_err());
        assert!(tokenize("a ! b").is_err());
        assert!(tokenize("a | b").is_err());
    }

    #[test]
    fn blobs() {
        assert_eq!(toks("x'00ff'")[0], Token::Blob(vec![0, 255]));
        assert_eq!(toks("X''")[0], Token::Blob(vec![]));
        assert!(tokenize("x'abc'").is_err());
        assert!(tokenize("x'zz'").is_err());
    }

    #[test]
    fn positions_are_tracked() {
        let t = tokenize("SELECT\n  a").unwrap();
        assert_eq!((t[0].line, t[0].column), (1, 1));
        assert_eq!((t[1].line, t[1].column), (2, 3));
    }

    #[test]
    fn errors_have_positions() {
        let e = err("SELECT 'abc");
        assert_eq!((e.line, e.column), (1, 8));
        let e = err("a\n/* open");
        assert_eq!((e.line, e.column), (2, 1));
        let e = err("SELECT #");
        assert_eq!((e.line, e.column), (1, 8));
        assert!(tokenize("\"\"").is_err());
        assert!(tokenize("\"abc").is_err());
    }
}