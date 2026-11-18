// SPDX-License-Identifier: BUSL-1.1
//! Row-level security for signed-in end users.
//!
//! API keys (admin, server-side, public) keep the table permissions from
//! `zikriyon.json`. A *session* (an end user who signed up and logged in)
//! may only touch tables that have a policy, and only as the policy allows:
//!
//! * `owner`: only rows whose owner column equals the user's id
//! * `all`: any row
//! * `none`: not at all
//!
//! The server rewrites the user's statement before it runs: it adds
//! `AND <owner column> = <user id>` to the WHERE clause and forces the owner
//! column of inserted rows. Whatever SQL a user sends, they can never read,
//! change or create another user's rows.

use std::fs;
use std::path::Path;

use serde_json::{json, Value as Json};
use zdb_engine::schema::is_valid_identifier;
use zdb_sql::{BinaryOp, Expr, Literal, Statement};

use crate::accounts::is_system_table;

/// How much of a table an operation may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Not allowed.
    None,
    /// Only the user's own rows.
    Owner,
    /// Any row.
    All,
}

impl Scope {
    /// The name used in the policy file.
    pub fn name(self) -> &'static str {
        match self {
            Scope::None => "none",
            Scope::Owner => "owner",
            Scope::All => "all",
        }
    }

    /// Parse `none`, `owner` or `all`.
    pub fn parse(s: &str) -> Option<Scope> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Scope::None),
            "owner" => Some(Scope::Owner),
            "all" => Some(Scope::All),
            _ => None,
        }
    }
}

/// The rules for one table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Table name.
    pub table: String,
    /// INT column holding the owner's user id.
    pub owner_column: String,
    /// Reading rows.
    pub select: Scope,
    /// Creating rows (`none` or `owner`).
    pub insert: Scope,
    /// Changing rows.
    pub update: Scope,
    /// Deleting rows.
    pub delete: Scope,
}

impl Policy {
    /// Check the policy itself is sensible.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_identifier(&self.table) || is_system_table(&self.table) {
            return Err(format!("'{}' is not a valid table name for a policy", self.table));
        }
        if !is_valid_identifier(&self.owner_column) {
            return Err(format!("'{}' is not a valid column name", self.owner_column));
        }
        if self.insert == Scope::All {
            return Err("insert can only be 'none' or 'owner' (a user may not create rows for others)".into());
        }
        Ok(())
    }
}

/// All policies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySet {
    policies: Vec<Policy>,
}

fn parse_policy(v: &Json) -> Result<Policy, String> {
    let o = v.as_object().ok_or("each policy must be an object")?;
    for k in o.keys() {
        if !["table", "owner_column", "select", "insert", "update", "delete"].contains(&k.as_str()) {
            return Err(format!("policy: unknown field \"{k}\""));
        }
    }
    let text = |k: &str| o.get(k).and_then(Json::as_str).map(str::to_string);
    let table = text("table").ok_or("a policy needs \"table\"")?;
    let owner_column =
        text("owner_column").ok_or_else(|| format!("policy '{table}' needs \"owner_column\""))?;
    let scope = |k: &str| -> Result<Scope, String> {
        match o.get(k) {
            None => Ok(Scope::Owner),
            Some(Json::String(v)) => Scope::parse(v)
                .ok_or_else(|| format!("policy '{table}': \"{k}\" must be none, owner or all")),
            Some(_) => Err(format!("policy '{table}': \"{k}\" must be a string")),
        }
    };
    Ok(Policy {
        select: scope("select")?,
        insert: scope("insert")?,
        update: scope("update")?,
        delete: scope("delete")?,
        owner_column,
        table: table.clone(),
    })
}

impl PolicySet {
    /// Parse the policy file.
    pub fn from_json(text: &str) -> Result<PolicySet, String> {
        let root: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let o = root.as_object().ok_or("the policy file must be a JSON object")?;
        for k in o.keys() {
            if k != "policies" {
                return Err(format!("unknown setting \"{k}\""));
            }
        }
        let list = o
            .get("policies")
            .and_then(Json::as_array)
            .ok_or("the policy file needs a \"policies\" list")?;
        let mut set = PolicySet::default();
        for item in list {
            let p = parse_policy(item)?;
            p.validate()?;
            if set.get(&p.table).is_some() {
                return Err(format!("table '{}' has two policies", p.table));
            }
            set.policies.push(p);
        }
        Ok(set)
    }

    /// The policy file contents.
    pub fn to_json(&self) -> String {
        let list: Vec<Json> = self
            .policies
            .iter()
            .map(|p| {
                json!({
                    "table": p.table,
                    "owner_column": p.owner_column,
                    "select": p.select.name(),
                    "insert": p.insert.name(),
                    "update": p.update.name(),
                    "delete": p.delete.name(),
                })
            })
            .collect();
        let mut s = serde_json::to_string_pretty(&json!({ "policies": list })).unwrap_or_default();
        s.push('\n');
        s
    }

    /// Read a policy file.
    pub fn load(path: &Path) -> Result<PolicySet, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        PolicySet::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Write a policy file (temp file, then rename).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, self.to_json()).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// Add a policy, replacing the one for the same table.
    pub fn set(&mut self, policy: Policy) -> Result<(), String> {
        policy.validate()?;
        match self.policies.iter_mut().find(|p| p.table == policy.table) {
            Some(slot) => *slot = policy,
            None => self.policies.push(policy),
        }
        Ok(())
    }

    /// Remove the policy for `table`; `false` if there was none.
    pub fn remove(&mut self, table: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.table != table);
        self.policies.len() != before
    }

    /// The policy for `table`.
    pub fn get(&self, table: &str) -> Option<&Policy> {
        self.policies.iter().find(|p| p.table == table)
    }

    /// All policies.
    pub fn policies(&self) -> &[Policy] {
        &self.policies
    }

    /// Names of the tables that have a policy.
    pub fn tables(&self) -> Vec<&str> {
        self.policies.iter().map(|p| p.table.as_str()).collect()
    }

    /// `true` if there are no policies.
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }
}

/// Why a statement was refused or could not be adapted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RlsError {
    /// The user may not do this (HTTP 403).
    Forbidden(String),
    /// The statement is not acceptable as written (HTTP 400).
    Invalid(String),
}

fn owner_filter(column: &str, uid: i64) -> Expr {
    Expr::Binary {
        op: BinaryOp::Eq,
        left: Box::new(Expr::Column {
            table: None,
            name: column.to_string(),
        }),
        right: Box::new(Expr::Literal(Literal::Int(uid))),
    }
}

fn and(existing: Option<Expr>, extra: Expr) -> Expr {
    match existing {
        Some(e) => Expr::Binary {
            op: BinaryOp::And,
            left: Box::new(e),
            right: Box::new(extra),
        },
        None => extra,
    }
}

fn policy_for<'a>(set: &'a PolicySet, table: &str) -> Result<&'a Policy, RlsError> {
    set.get(table).ok_or_else(|| {
        RlsError::Forbidden(format!("table '{table}' is not available to signed-in users"))
    })
}

fn denied(table: &str, what: &str) -> RlsError {
    RlsError::Forbidden(format!("signed-in users may not {what} table '{table}'"))
}

/// Rewrite `stmt` so that it can only reach what `uid` may reach.
///
/// `columns_of` returns the column names of a table (needed to place the
/// owner value in `INSERT` statements that list no columns).
pub fn rewrite(
    stmt: &mut Statement,
    set: &PolicySet,
    columns_of: &dyn Fn(&str) -> Option<Vec<String>>,
    uid: i64,
) -> Result<(), RlsError> {
    match stmt {
        Statement::Select(s) => {
            if !s.joins.is_empty() {
                return Err(RlsError::Forbidden(
                    "joins are not available to signed-in users yet".into(),
                ));
            }
            let Some(from) = &s.from else {
                return Ok(());
            };
            let table = from.name.clone();
            let p = policy_for(set, &table)?;
            match p.select {
                Scope::None => return Err(denied(&table, "read")),
                Scope::All => {}
                Scope::Owner => {
                    s.where_clause =
                        Some(and(s.where_clause.take(), owner_filter(&p.owner_column, uid)));
                }
            }
            Ok(())
        }
        Statement::Insert(ins) => {
            let p = policy_for(set, &ins.table)?;
            match p.insert {
                Scope::None => return Err(denied(&ins.table, "insert into")),
                Scope::Owner => {}
                Scope::All => return Err(RlsError::Invalid("misconfigured insert policy".into())),
            }
            let owner = Expr::Literal(Literal::Int(uid));
            match &mut ins.columns {
                Some(cols) => {
                    if let Some(pos) = cols.iter().position(|c| c == &p.owner_column) {
                        for row in &mut ins.rows {
                            if let Some(cell) = row.get_mut(pos) {
                                *cell = owner.clone();
                            }
                        }
                    } else {
                        cols.push(p.owner_column.clone());
                        for row in &mut ins.rows {
                            row.push(owner.clone());
                        }
                    }
                }
                None => {
                    let all = columns_of(&ins.table).ok_or_else(|| {
                        RlsError::Invalid(format!("table '{}' does not exist", ins.table))
                    })?;
                    let pos = all.iter().position(|c| c == &p.owner_column).ok_or_else(|| {
                        RlsError::Invalid(format!(
                            "the policy for '{}' names a column that does not exist",
                            ins.table
                        ))
                    })?;
                    for row in &mut ins.rows {
                        if let Some(cell) = row.get_mut(pos) {
                            *cell = owner.clone();
                        }
                    }
                }
            }
            Ok(())
        }
        Statement::Update(u) => {
            let p = policy_for(set, &u.table)?;
            if u.assignments.iter().any(|(c, _)| c == &p.owner_column) {
                return Err(RlsError::Invalid("the owner column cannot be changed".into()));
            }
            match p.update {
                Scope::None => return Err(denied(&u.table, "update")),
                Scope::All => {}
                Scope::Owner => {
                    u.where_clause =
                        Some(and(u.where_clause.take(), owner_filter(&p.owner_column, uid)));
                }
            }
            Ok(())
        }
        Statement::Delete(d) => {
            let p = policy_for(set, &d.table)?;
            match p.delete {
                Scope::None => return Err(denied(&d.table, "delete from")),
                Scope::All => {}
                Scope::Owner => {
                    d.where_clause =
                        Some(and(d.where_clause.take(), owner_filter(&p.owner_column, uid)));
                }
            }
            Ok(())
        }
        _ => Err(RlsError::Forbidden(
            "this statement is not available to signed-in users".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> PolicySet {
        PolicySet::from_json(
            r#"{"policies": [
                {"table": "notes", "owner_column": "user_id"},
                {"table": "posts", "owner_column": "author_id", "select": "all", "delete": "none"},
                {"table": "hidden", "owner_column": "owner", "select": "none"}
            ]}"#,
        )
        .unwrap()
    }

    fn columns(t: &str) -> Option<Vec<String>> {
        (t == "notes").then(|| vec!["id".to_string(), "user_id".to_string(), "body".to_string()])
    }

    fn show(e: &Expr) -> String {
        match e {
            Expr::Binary { op, left, right } => {
                format!("({} {} {})", op.symbol(), show(left), show(right))
            }
            Expr::Column { table: Some(t), name } => format!("{t}.{name}"),
            Expr::Column { table: None, name } => name.clone(),
            Expr::Literal(Literal::Int(i)) => i.to_string(),
            Expr::Literal(Literal::Text(s)) => format!("'{s}'"),
            Expr::Param(n) => format!("?{n}"),
            _ => "…".to_string(),
        }
    }

    fn run(sql: &str, uid: i64) -> Result<Statement, RlsError> {
        let mut st = zdb_sql::parse(sql).unwrap().statement;
        rewrite(&mut st, &set(), &columns, uid)?;
        Ok(st)
    }

    fn where_of(sql: &str) -> Option<String> {
        match run(sql, 7).unwrap() {
            Statement::Select(s) => s.where_clause.as_ref().map(show),
            Statement::Update(u) => u.where_clause.as_ref().map(show),
            Statement::Delete(d) => d.where_clause.as_ref().map(show),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn select_gets_an_owner_filter_that_cannot_be_bypassed() {
        assert_eq!(where_of("SELECT * FROM notes").unwrap(), "(= user_id 7)");
        assert_eq!(
            where_of("SELECT * FROM notes WHERE id = 1 OR id = 2").unwrap(),
            "(AND (OR (= id 1) (= id 2)) (= user_id 7))",
            "the user's own OR must stay inside its parentheses"
        );
        assert_eq!(
            where_of("SELECT * FROM notes WHERE 1 = 1 OR user_id = 99").unwrap(),
            "(AND (OR (= 1 1) (= user_id 99)) (= user_id 7))"
        );
        assert_eq!(where_of("SELECT * FROM posts"), None, "select=all adds nothing");
        assert!(run("SELECT 1 + 1", 7).is_ok());
    }

    #[test]
    fn update_and_delete_are_confined_to_the_owner() {
        assert_eq!(
            where_of("UPDATE notes SET body = 'x' WHERE id = 3").unwrap(),
            "(AND (= id 3) (= user_id 7))"
        );
        assert_eq!(where_of("UPDATE notes SET body = 'x'").unwrap(), "(= user_id 7)");
        assert_eq!(where_of("DELETE FROM notes").unwrap(), "(= user_id 7)");
        assert!(matches!(
            run("UPDATE notes SET user_id = 99 WHERE id = 1", 7),
            Err(RlsError::Invalid(_))
        ));
        assert!(matches!(
            run("UPDATE notes SET body = 'x', user_id = 1", 7),
            Err(RlsError::Invalid(_))
        ));
        assert!(matches!(run("DELETE FROM posts WHERE id = 1", 7), Err(RlsError::Forbidden(_))));
        assert!(run("UPDATE posts SET title = 'x'", 7).is_ok());
    }

    #[test]
    fn inserts_always_carry_the_users_id() {
        let Statement::Insert(i) = run("INSERT INTO notes (body) VALUES ('a'), ('b')", 7).unwrap() else {
            panic!()
        };
        assert_eq!(i.columns, Some(vec!["body".to_string(), "user_id".to_string()]));
        assert!(i.rows.iter().all(|r| r.len() == 2 && show(&r[1]) == "7"));

        let Statement::Insert(i) = run("INSERT INTO notes (user_id, body) VALUES (99, 'x')", 7).unwrap() else {
            panic!()
        };
        assert_eq!(show(&i.rows[0][0]), "7", "a forged owner is overwritten");
        assert_eq!(show(&i.rows[0][1]), "'x'");

        let Statement::Insert(i) = run("INSERT INTO notes VALUES (NULL, 99, 'x')", 7).unwrap() else {
            panic!()
        };
        assert!(i.columns.is_none());
        assert_eq!(show(&i.rows[0][1]), "7");

        // positional insert into a table whose columns we cannot look up
        assert!(matches!(run("INSERT INTO posts VALUES (NULL, 1, 'x')", 7), Err(RlsError::Invalid(_))));
    }

    #[test]
    fn everything_else_is_refused() {
        for sql in [
            "SELECT * FROM secrets",
            "SELECT * FROM _zk_users",
            "SELECT * FROM hidden",
            "SELECT * FROM notes n JOIN posts p ON n.id = p.id",
            "INSERT INTO secrets VALUES (1)",
            "UPDATE secrets SET a = 1",
            "DELETE FROM secrets",
            "CREATE TABLE t (a INT)",
            "DROP TABLE notes",
            "CREATE INDEX i ON notes (body)",
            "BEGIN",
            "COMMIT",
        ] {
            assert!(
                matches!(run(sql, 7), Err(RlsError::Forbidden(_))),
                "{sql} should be forbidden"
            );
        }
    }

    #[test]
    fn policy_files_roundtrip_and_validate() {
        let s = set();
        assert_eq!(PolicySet::from_json(&s.to_json()).unwrap(), s);
        assert_eq!(s.tables(), vec!["notes", "posts", "hidden"]);
        assert_eq!(s.get("posts").unwrap().select, Scope::All);
        assert_eq!(s.get("notes").unwrap().update, Scope::Owner, "the default is owner");

        let bad = |text: &str| PolicySet::from_json(text).is_err();
        assert!(bad("nope"));
        assert!(bad("[]"));
        assert!(bad(r#"{"policy": []}"#));
        assert!(bad(r#"{"policies": [{"table": "t"}]}"#));
        assert!(bad(r#"{"policies": [{"table": "_zk_users", "owner_column": "uid"}]}"#));
        assert!(bad(r#"{"policies": [{"table": "t", "owner_column": "a b"}]}"#));
        assert!(bad(r#"{"policies": [{"table": "t", "owner_column": "u", "select": "maybe"}]}"#));
        assert!(bad(r#"{"policies": [{"table": "t", "owner_column": "u", "insert": "all"}]}"#));
        assert!(bad(r#"{"policies": [{"table": "t", "owner_column": "u", "typo": 1}]}"#));
        assert!(bad(r#"{"policies": [{"table": "t", "owner_column": "u"}, {"table": "t", "owner_column": "v"}]}"#));
    }

    #[test]
    fn set_replaces_and_remove_removes() {
        let mut s = PolicySet::default();
        assert!(s.is_empty());
        let p = |col: &str| Policy {
            table: "notes".into(),
            owner_column: col.into(),
            select: Scope::Owner,
            insert: Scope::Owner,
            update: Scope::Owner,
            delete: Scope::Owner,
        };
        s.set(p("a")).unwrap();
        s.set(p("b")).unwrap();
        assert_eq!(s.policies().len(), 1);
        assert_eq!(s.get("notes").unwrap().owner_column, "b");
        assert!(s.remove("notes"));
        assert!(!s.remove("notes"));
    }
}