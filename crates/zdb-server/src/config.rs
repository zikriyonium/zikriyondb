// SPDX-License-Identifier: BUSL-1.1
//! The `zikriyon.json` configuration file.
//!
//! ```json
//! {
//!   "listen": "127.0.0.1:7860",
//!   "database": "zikriyon.zdb",
//!   "cors_origins": ["*"],
//!   "max_body_bytes": 1048576,
//!   "workers": 8,
//!   "access_log": false,
//!   "keys": [
//!     { "name": "admin", "hash": "<sha256 hex>", "role": "admin" },
//!     { "name": "web", "hash": "<sha256 hex>", "role": "app" },
//!     { "name": "custom", "hash": "<sha256 hex>", "role": "custom",
//!       "rules": [ { "table": "posts", "ops": ["select", "insert"] } ],
//!       "rate_per_sec": 20 }
//!   ]
//! }
//! ```
//!
//! Unknown fields are rejected so that typos are caught instead of ignored.
#![allow(missing_docs)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value as Json};

/// A table operation a key may be allowed to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Select,
    Insert,
    Update,
    Delete,
}

impl Op {
    pub fn name(self) -> &'static str {
        match self {
            Op::Select => "select",
            Op::Insert => "insert",
            Op::Update => "update",
            Op::Delete => "delete",
        }
    }

    pub fn parse(s: &str) -> Option<Op> {
        match s.trim().to_ascii_lowercase().as_str() {
            "select" => Some(Op::Select),
            "insert" => Some(Op::Insert),
            "update" => Some(Op::Update),
            "delete" => Some(Op::Delete),
            _ => None,
        }
    }
}

/// "On this table (or `*` for all), these operations are allowed".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub table: String,
    pub ops: Vec<Op>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permissions {
    /// Everything, including schema changes.
    Admin,
    /// Select/insert/update/delete on every table; no schema changes.
    ReadWrite,
    /// Select on every table.
    ReadOnly,
    /// Only what the rules say; no schema changes.
    ///
    /// An empty rule list means "app key": can only call `/v1/auth/*`
    /// (signup, login), never touch user data directly.
    Custom(Vec<Rule>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub name: String,
    /// SHA-256 of the key, lowercase hex.
    pub hash: String,
    pub permissions: Permissions,
    /// Requests per second (0 = unlimited).
    pub rate_per_sec: u32,
    pub burst: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub listen: String,
    /// Database file, as written (relative paths are relative to the config file).
    pub database: String,
    pub cors_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub workers: usize,
    pub access_log: bool,
    pub keys: Vec<ApiKey>,
}

const KNOWN_KEYS: &[&str] = &[
    "listen",
    "database",
    "cors_origins",
    "max_body_bytes",
    "workers",
    "access_log",
    "keys",
];

fn valid_table_pattern(t: &str) -> bool {
    t == "*"
        || (!t.is_empty()
            && t.len() <= 64
            && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

fn opt_str(o: &Map<String, Json>, k: &str) -> Result<Option<String>, String> {
    match o.get(k) {
        None => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("\"{k}\" must be a string")),
    }
}

fn opt_u64(o: &Map<String, Json>, k: &str) -> Result<Option<u64>, String> {
    match o.get(k) {
        None => Ok(None),
        Some(Json::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("\"{k}\" must be a non-negative whole number")),
        Some(_) => Err(format!("\"{k}\" must be a number")),
    }
}

fn opt_bool(o: &Map<String, Json>, k: &str) -> Result<Option<bool>, String> {
    match o.get(k) {
        None => Ok(None),
        Some(Json::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("\"{k}\" must be true or false")),
    }
}

fn parse_rule(v: &Json, key_name: &str) -> Result<Rule, String> {
    let o = v
        .as_object()
        .ok_or_else(|| format!("key '{key_name}': each rule must be an object"))?;
    let table = opt_str(o, "table")?
        .ok_or_else(|| format!("key '{key_name}': a rule needs a \"table\""))?;
    if !valid_table_pattern(&table) {
        return Err(format!(
            "key '{key_name}': '{table}' is not a valid table name (use * for all tables)"
        ));
    }
    let ops_json = o
        .get("ops")
        .and_then(Json::as_array)
        .ok_or_else(|| format!("key '{key_name}': a rule needs an \"ops\" list"))?;
    let mut ops = Vec::new();
    for op in ops_json {
        let s = op
            .as_str()
            .ok_or_else(|| format!("key '{key_name}': ops must be strings"))?;
        let parsed = Op::parse(s).ok_or_else(|| {
            format!("key '{key_name}': unknown operation '{s}' (select, insert, update, delete)")
        })?;
        if !ops.contains(&parsed) {
            ops.push(parsed);
        }
    }
    if ops.is_empty() {
        return Err(format!("key '{key_name}': a rule needs at least one operation"));
    }
    Ok(Rule { table, ops })
}

fn parse_key(v: &Json) -> Result<ApiKey, String> {
    let o = v.as_object().ok_or("each key must be an object")?;
    let name = opt_str(o, "name")?.ok_or("each key needs a \"name\"")?;
    if name.is_empty() || name.len() > 64 {
        return Err("a key name must be 1 to 64 characters".into());
    }
    let hash = opt_str(o, "hash")?
        .ok_or_else(|| format!("key '{name}' needs a \"hash\""))?
        .to_ascii_lowercase();
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("key '{name}': \"hash\" must be 64 hex characters"));
    }
    let role = opt_str(o, "role")?.ok_or_else(|| format!("key '{name}' needs a \"role\""))?;
    let permissions = match role.as_str() {
        "admin" => Permissions::Admin,
        "readwrite" => Permissions::ReadWrite,
        "readonly" => Permissions::ReadOnly,
        "app" => Permissions::Custom(Vec::new()),
        "custom" => {
            let rules = o
                .get("rules")
                .and_then(Json::as_array)
                .ok_or_else(|| format!("key '{name}': a custom key needs a \"rules\" list"))?;
            if rules.is_empty() {
                return Err(format!("key '{name}': \"rules\" must not be empty"));
            }
            Permissions::Custom(
                rules
                    .iter()
                    .map(|r| parse_rule(r, &name))
                    .collect::<Result<_, _>>()?,
            )
        }
        other => {
            return Err(format!(
                "key '{name}': unknown role '{other}' (admin, readwrite, readonly, custom, app)"
            ))
        }
    };
    let rate = opt_u64(o, "rate_per_sec")?.unwrap_or(0);
    let rate = u32::try_from(rate).map_err(|_| format!("key '{name}': rate_per_sec is too large"))?;
    let burst = opt_u64(o, "burst")?.unwrap_or(0);
    let mut burst =
        u32::try_from(burst).map_err(|_| format!("key '{name}': burst is too large"))?;
    if rate > 0 && burst == 0 {
        burst = rate.saturating_mul(2);
    }
    for k in o.keys() {
        if !["name", "hash", "role", "rules", "rate_per_sec", "burst"].contains(&k.as_str()) {
            return Err(format!("key '{name}': unknown field \"{k}\""));
        }
    }
    Ok(ApiKey {
        name,
        hash,
        permissions,
        rate_per_sec: rate,
        burst,
    })
}

impl Config {
    /// A configuration with default settings and the given keys.
    pub fn with_keys(keys: Vec<ApiKey>) -> Config {
        Config {
            listen: "127.0.0.1:7860".to_string(),
            database: "zikriyon.zdb".to_string(),
            cors_origins: vec!["*".to_string()],
            max_body_bytes: 1_048_576,
            workers: 8,
            access_log: false,
            keys,
        }
    }

    pub fn from_json(text: &str) -> Result<Config, String> {
        let root: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let o = root.as_object().ok_or("the config must be a JSON object")?;
        for k in o.keys() {
            if !KNOWN_KEYS.contains(&k.as_str()) {
                return Err(format!("unknown setting \"{k}\""));
            }
        }

        let mut cfg = Config::with_keys(Vec::new());
        if let Some(v) = opt_str(o, "listen")? {
            if v.is_empty() || !v.contains(':') {
                return Err("\"listen\" must look like host:port".into());
            }
            cfg.listen = v;
        }
        if let Some(v) = opt_str(o, "database")? {
            if v.is_empty() {
                return Err("\"database\" must not be empty".into());
            }
            cfg.database = v;
        }
        if let Some(v) = o.get("cors_origins") {
            let arr = v
                .as_array()
                .ok_or("\"cors_origins\" must be a list of strings")?;
            cfg.cors_origins = arr
                .iter()
                .map(|x| {
                    x.as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .ok_or("\"cors_origins\" must be a list of non-empty strings")
                })
                .collect::<Result<_, _>>()?;
        }
        if let Some(n) = opt_u64(o, "max_body_bytes")? {
            if !(1024..=64 * 1024 * 1024).contains(&n) {
                return Err("\"max_body_bytes\" must be between 1024 and 67108864".into());
            }
            cfg.max_body_bytes = n as usize;
        }
        if let Some(n) = opt_u64(o, "workers")? {
            if !(1..=256).contains(&n) {
                return Err("\"workers\" must be between 1 and 256".into());
            }
            cfg.workers = n as usize;
        }
        if let Some(b) = opt_bool(o, "access_log")? {
            cfg.access_log = b;
        }

        let keys = o
            .get("keys")
            .and_then(Json::as_array)
            .ok_or("the config needs a \"keys\" list")?;
        cfg.keys = keys.iter().map(parse_key).collect::<Result<_, _>>()?;
        if cfg.keys.is_empty() {
            return Err("at least one API key is required (run `zikriyon init`)".into());
        }
        let mut names = HashSet::new();
        for k in &cfg.keys {
            if !names.insert(k.name.as_str()) {
                return Err(format!("duplicate key name '{}'", k.name));
            }
        }
        Ok(cfg)
    }

    pub fn to_json(&self) -> String {
        let keys: Vec<Json> = self
            .keys
            .iter()
            .map(|k| {
                let mut o = Map::new();
                o.insert("name".into(), json!(k.name));
                o.insert("hash".into(), json!(k.hash));
                match &k.permissions {
                    Permissions::Admin => {
                        o.insert("role".into(), json!("admin"));
                    }
                    Permissions::ReadWrite => {
                        o.insert("role".into(), json!("readwrite"));
                    }
                    Permissions::ReadOnly => {
                        o.insert("role".into(), json!("readonly"));
                    }
                    Permissions::Custom(rules) if rules.is_empty() => {
                        o.insert("role".into(), json!("app"));
                    }
                    Permissions::Custom(rules) => {
                        o.insert("role".into(), json!("custom"));
                        let rules: Vec<Json> = rules
                            .iter()
                            .map(|r| {
                                json!({
                                    "table": r.table,
                                    "ops": r.ops.iter().map(|o| o.name()).collect::<Vec<_>>(),
                                })
                            })
                            .collect();
                        o.insert("rules".into(), Json::Array(rules));
                    }
                }
                if k.rate_per_sec > 0 {
                    o.insert("rate_per_sec".into(), json!(k.rate_per_sec));
                    o.insert("burst".into(), json!(k.burst));
                }
                Json::Object(o)
            })
            .collect();
        let root = json!({
            "listen": self.listen,
            "database": self.database,
            "cors_origins": self.cors_origins,
            "max_body_bytes": self.max_body_bytes,
            "workers": self.workers,
            "access_log": self.access_log,
            "keys": keys,
        });
        let mut text = serde_json::to_string_pretty(&root).unwrap_or_default();
        text.push('\n');
        text
    }

    /// The database path, resolved against the directory of the config file.
    pub fn database_path(&self, config_file: &Path) -> PathBuf {
        let base = config_file.parent().unwrap_or_else(|| Path::new(""));
        base.join(&self.database)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn minimal() -> String {
        format!(r#"{{ "keys": [ {{ "name": "a", "hash": "{HASH}", "role": "admin" }} ] }}"#)
    }

    #[test]
    fn minimal_config_gets_defaults() {
        let c = Config::from_json(&minimal()).unwrap();
        assert_eq!(c.listen, "127.0.0.1:7860");
        assert_eq!(c.workers, 8);
        assert_eq!(c.max_body_bytes, 1_048_576);
        assert_eq!(c.keys.len(), 1);
        assert_eq!(c.keys[0].permissions, Permissions::Admin);
    }

    #[test]
    fn full_roundtrip() {
        let text = format!(
            r#"{{
              "listen": "0.0.0.0:9000", "database": "d.zdb", "cors_origins": ["https://a.com"],
              "max_body_bytes": 2048, "workers": 3, "access_log": true,
              "keys": [
                {{ "name": "admin", "hash": "{HASH}", "role": "admin" }},
                {{ "name": "web", "hash": "{HASH}x", "role": "readonly" }}
              ] }}"#
        )
        .replace(&format!("{HASH}x"), &HASH.replace('b', "c"));
        let c = Config::from_json(&text).unwrap();
        assert_eq!(c.listen, "0.0.0.0:9000");
        assert_eq!(c.cors_origins, vec!["https://a.com".to_string()]);
        assert!(c.access_log);
        let again = Config::from_json(&c.to_json()).unwrap();
        assert_eq!(again, c);
    }

    #[test]
    fn custom_rules_roundtrip() {
        let text = format!(
            r#"{{ "keys": [ {{ "name": "web", "hash": "{HASH}", "role": "custom",
               "rules": [ {{ "table": "posts", "ops": ["Select", "insert", "select"] }},
                          {{ "table": "*", "ops": ["select"] }} ],
               "rate_per_sec": 10 }} ] }}"#
        );
        let c = Config::from_json(&text).unwrap();
        let Permissions::Custom(rules) = &c.keys[0].permissions else {
            panic!("not custom")
        };
        assert_eq!(rules[0].ops, vec![Op::Select, Op::Insert]);
        assert_eq!(c.keys[0].rate_per_sec, 10);
        assert_eq!(c.keys[0].burst, 20, "burst defaults to twice the rate");
        assert_eq!(Config::from_json(&c.to_json()).unwrap(), c);
    }

    #[test]
    fn app_role_roundtrip() {
        let text = format!(
            r#"{{ "keys": [ {{ "name": "web", "hash": "{HASH}", "role": "app" }} ] }}"#
        );
        let c = Config::from_json(&text).unwrap();
        assert_eq!(c.keys[0].permissions, Permissions::Custom(Vec::new()));
        let json = c.to_json();
        assert!(json.contains("\"role\": \"app\""), "{json}");
        assert_eq!(Config::from_json(&json).unwrap(), c);
    }

    #[test]
    fn bad_configs_are_rejected_with_clear_messages() {
        let bad = |text: &str, needle: &str| {
            let e = Config::from_json(text).unwrap_err();
            assert!(e.contains(needle), "{e:?} should contain {needle:?}");
        };
        bad("nope", "invalid JSON");
        bad("[]", "JSON object");
        bad(r#"{ "keys": [] }"#, "at least one");
        bad(r#"{ "listn": "x", "keys": [] }"#, "unknown setting");
        bad(r#"{ "listen": "nohostport", "keys": [] }"#, "host:port");
        bad(r#"{ "workers": 0, "keys": [] }"#, "workers");
        bad(r#"{ "max_body_bytes": 10, "keys": [] }"#, "max_body_bytes");
        bad(
            r#"{ "keys": [ { "name": "a", "hash": "abc", "role": "admin" } ] }"#,
            "64 hex",
        );
        bad(
            &format!(r#"{{ "keys": [ {{ "name": "a", "hash": "{HASH}", "role": "god" }} ] }}"#),
            "unknown role",
        );
        bad(
            &format!(r#"{{ "keys": [ {{ "name": "a", "hash": "{HASH}", "role": "custom" }} ] }}"#),
            "rules",
        );
        bad(
            &format!(
                r#"{{ "keys": [ {{ "name": "a", "hash": "{HASH}", "role": "custom",
                   "rules": [ {{ "table": "t", "ops": ["drop"] }} ] }} ] }}"#
            ),
            "unknown operation",
        );
        bad(
            &format!(
                r#"{{ "keys": [ {{ "name": "a", "hash": "{HASH}", "role": "admin", "typo": 1 }} ] }}"#
            ),
            "unknown field",
        );
        bad(
            &format!(
                r#"{{ "keys": [ {{ "name": "a", "hash": "{HASH}", "role": "admin" }},
                                 {{ "name": "a", "hash": "{HASH}", "role": "admin" }} ] }}"#
            ),
            "duplicate key name",
        );
    }

    #[test]
    fn database_path_is_relative_to_the_config_file() {
        let c = Config::from_json(&minimal()).unwrap();
        assert_eq!(
            c.database_path(Path::new("/etc/zik/zikriyon.json")),
            PathBuf::from("/etc/zik/zikriyon.zdb")
        );
        assert_eq!(
            c.database_path(Path::new("zikriyon.json")),
            PathBuf::from("zikriyon.zdb")
        );
    }
}