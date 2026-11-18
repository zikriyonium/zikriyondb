// SPDX-License-Identifier: BUSL-1.1
//! Authorization: which tables a statement touches, and what a key may do.

use zdb_sql::{Expr, Statement};

use crate::config::{Op, Permissions};

/// What a statement needs permission for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// A data operation on a table.
    Op(Op),
    /// A schema change (CREATE/DROP TABLE or INDEX).
    Ddl,
}

fn reads_column(e: &Expr) -> bool {
    match e {
        Expr::Column { .. } => true,
        Expr::Literal(_) | Expr::Param(_) => false,
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } => reads_column(expr),
        Expr::Binary { left, right, .. } => reads_column(left) || reads_column(right),
        Expr::InList { expr, list, .. } => reads_column(expr) || list.iter().any(reads_column),
        Expr::Between {
            expr, low, high, ..
        } => reads_column(expr) || reads_column(low) || reads_column(high),
        Expr::Like { expr, pattern, .. } => reads_column(expr) || reads_column(pattern),
        Expr::Function { args, .. } => args.iter().any(reads_column),
    }
}

/// Every `(table, access)` pair the statement needs.
///
/// `UPDATE`/`DELETE` that look at existing data (a `WHERE`, or an expression
/// reading columns) also need `select`, because their outcome reveals data.
pub fn required_access(stmt: &Statement) -> Result<Vec<(String, Access)>, &'static str> {
    let sel = Access::Op(Op::Select);
    let mut out: Vec<(String, Access)> = Vec::new();
    match stmt {
        Statement::Select(s) => {
            if let Some(f) = &s.from {
                out.push((f.name.clone(), sel));
            }
            for j in &s.joins {
                out.push((j.table.name.clone(), sel));
            }
        }
        Statement::Insert(i) => out.push((i.table.clone(), Access::Op(Op::Insert))),
        Statement::Update(u) => {
            out.push((u.table.clone(), Access::Op(Op::Update)));
            if u.where_clause.is_some() || u.assignments.iter().any(|(_, e)| reads_column(e)) {
                out.push((u.table.clone(), sel));
            }
        }
        Statement::Delete(d) => {
            out.push((d.table.clone(), Access::Op(Op::Delete)));
            if d.where_clause.is_some() {
                out.push((d.table.clone(), sel));
            }
        }
        Statement::CreateTable(c) => out.push((c.name.clone(), Access::Ddl)),
        Statement::DropTable { name, .. } => out.push((name.clone(), Access::Ddl)),
        Statement::CreateIndex(c) => out.push((c.table.clone(), Access::Ddl)),
        Statement::DropIndex { name, .. } => out.push((name.clone(), Access::Ddl)),
        Statement::Begin | Statement::Commit | Statement::Rollback => {
            return Err(
                "transaction statements are not allowed here; use /v1/batch for atomic groups",
            )
        }
    }
    Ok(out)
}

/// May `p` perform `access` on `table`?
pub fn allowed(p: &Permissions, table: &str, access: Access) -> bool {
      if table.starts_with("_zk_") {
        return matches!(p, Permissions::Admin); // system tables: admin only
    }
    match (p, access) {
        (Permissions::Admin, _) => true,
        (_, Access::Ddl) => false,
        (Permissions::ReadWrite, Access::Op(_)) => true,
        (Permissions::ReadOnly, Access::Op(op)) => op == Op::Select,
        (Permissions::Custom(rules), Access::Op(op)) => rules
            .iter()
            .any(|r| (r.table == "*" || r.table == table) && r.ops.contains(&op)),
    }
}

/// Should `table` be visible to a key in table listings?
pub fn can_see(p: &Permissions, table: &str) -> bool {
      if table.starts_with("_zk_") {
        return matches!(p, Permissions::Admin);
    }
    match p {
        Permissions::Custom(rules) => rules.iter().any(|r| r.table == "*" || r.table == table),
        _ => true,
    }
}

/// A human-readable explanation for a refusal.
pub fn denied_message(table: &str, access: Access) -> String {
    match access {
        Access::Ddl => "this key may not change the database schema".to_string(),
        Access::Op(Op::Select) => format!("this key may not read table '{table}'"),
        Access::Op(Op::Insert) => format!("this key may not insert into table '{table}'"),
        Access::Op(Op::Update) => format!("this key may not update table '{table}'"),
        Access::Op(Op::Delete) => format!("this key may not delete from table '{table}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Rule;

    fn need(sql: &str) -> Vec<(String, Access)> {
        required_access(&zdb_sql::parse(sql).unwrap().statement).unwrap()
    }

    fn s(t: &str, op: Op) -> (String, Access) {
        (t.to_string(), Access::Op(op))
    }

    #[test]
    fn statements_map_to_access() {
        assert_eq!(need("SELECT 1"), vec![]);
        assert_eq!(need("SELECT * FROM a"), vec![s("a", Op::Select)]);
        assert_eq!(
            need("SELECT * FROM a JOIN b ON a.x = b.x"),
            vec![s("a", Op::Select), s("b", Op::Select)]
        );
        assert_eq!(need("INSERT INTO a VALUES (1)"), vec![s("a", Op::Insert)]);
        assert_eq!(need("DELETE FROM a"), vec![s("a", Op::Delete)]);
        assert_eq!(
            need("DELETE FROM a WHERE id = 1"),
            vec![s("a", Op::Delete), s("a", Op::Select)]
        );
        assert_eq!(need("UPDATE a SET x = 1"), vec![s("a", Op::Update)]);
        assert_eq!(
            need("UPDATE a SET x = x + 1"),
            vec![s("a", Op::Update), s("a", Op::Select)]
        );
        assert_eq!(
            need("UPDATE a SET x = 1 WHERE y = 2"),
            vec![s("a", Op::Update), s("a", Op::Select)]
        );
        assert_eq!(need("CREATE TABLE a (x INT)"), vec![("a".to_string(), Access::Ddl)]);
        assert_eq!(need("DROP TABLE a"), vec![("a".to_string(), Access::Ddl)]);
    }

    #[test]
    fn transactions_are_refused() {
        for sql in ["BEGIN", "COMMIT", "ROLLBACK"] {
            assert!(required_access(&zdb_sql::parse(sql).unwrap().statement).is_err());
        }
    }

    #[test]
    fn permission_matrix() {
        let ddl = Access::Ddl;
        let sel = Access::Op(Op::Select);
        let ins = Access::Op(Op::Insert);
        let del = Access::Op(Op::Delete);

        assert!(allowed(&Permissions::Admin, "t", ddl));
        assert!(!allowed(&Permissions::ReadWrite, "t", ddl));
        assert!(allowed(&Permissions::ReadWrite, "t", del));
        assert!(allowed(&Permissions::ReadOnly, "t", sel));
        assert!(!allowed(&Permissions::ReadOnly, "t", ins));
        assert!(!allowed(&Permissions::ReadOnly, "t", ddl));

        let custom = Permissions::Custom(vec![
            Rule {
                table: "posts".into(),
                ops: vec![Op::Select, Op::Insert],
            },
            Rule {
                table: "*".into(),
                ops: vec![Op::Select],
            },
        ]);
        assert!(allowed(&custom, "posts", ins));
        assert!(!allowed(&custom, "posts", del));
        assert!(allowed(&custom, "other", sel));
        assert!(!allowed(&custom, "other", ins));
        assert!(!allowed(&custom, "posts", ddl));
    }

    #[test]
    fn table_visibility() {
        let only_posts = Permissions::Custom(vec![Rule {
            table: "posts".into(),
            ops: vec![Op::Select],
        }]);
        assert!(can_see(&only_posts, "posts"));
        assert!(!can_see(&only_posts, "users"));
        assert!(can_see(&Permissions::ReadOnly, "users"));
        assert!(can_see(&Permissions::Admin, "users"));
    }

    #[test]
    fn messages_name_the_table() {
        assert!(denied_message("posts", Access::Op(Op::Insert)).contains("posts"));
        assert!(denied_message("x", Access::Ddl).contains("schema"));
    }
}