// SPDX-License-Identifier: BUSL-1.1
//! The `zikriyon` command line.
//!
//! ```text
//! zikriyon init    [--dir DIR] [--listen HOST:PORT]
//! zikriyon serve   [--config FILE]
//! zikriyon add-key --name NAME --role admin|readwrite|readonly|custom
//!                  [--allow TABLE=op,op ...] [--rate N] [--config FILE]
//! zikriyon link    --uri 'zikriyon://link?...'   [--config FILE]
//! zikriyon link    --relay HOST:PORT --subdomain NAME --token TOKEN [--config FILE]
//! zikriyon unlink  [--config FILE]
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use zdb_engine::Database;

use crate::auth::{generate_key, hash_key};
use crate::config::{ApiKey, Config, Op, Permissions, Rule};
use crate::pairing::{parse_link, TunnelSettings};
use crate::rls::{Policy, PolicySet, Scope};
use crate::server;
use crate::util::now_stamp;

const DEFAULT_CONFIG: &str = "zikriyon.json";
const TUNNEL_FILE: &str = "zikriyon-tunnel.json";
const POLICIES_FILE: &str = "zikriyon-policies.json";

fn help() -> &'static str {
    "ZikriyonDB server\n\
     \n\
     USAGE:\n\
     \x20 zikriyon init    [--dir DIR] [--listen HOST:PORT]\n\
     \x20 zikriyon serve   [--config FILE]\n\
     \x20 zikriyon add-key --name NAME --role admin|readwrite|readonly|custom\n\
     \x20                  [--allow TABLE=select,insert ...] [--rate N] [--config FILE]\n\
     \x20 zikriyon link    --uri 'zikriyon://link?...'  [--config FILE]\n\
     \x20 zikriyon link    --relay HOST:PORT --subdomain NAME --token TOKEN [--config FILE]\n\
     \x20 zikriyon unlink  [--config FILE]\n\
     \x20 zikriyon policy  set|list|remove ...\n\
     \x20 zikriyon backup  [--out FILE] [--config FILE]      (server band hone par)\n\
     \x20 zikriyon check   [--config FILE]                   (server band hone par)\n\
     \x20 zikriyon restore --from FILE [--config FILE]       (server band hone par)\n\
     \x20 zikriyon help\n"
}

/// Run a command (`args` excludes the program name).
pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        print!("{}", help());
        return Ok(());
    };
    match cmd.as_str() {
        "init" => cmd_init(rest),
        "serve" => cmd_serve(rest),
        "add-key" => cmd_add_key(rest),
        "link" => crate::tunnel_cmds::link(rest),
        "unlink" => cmd_unlink(rest),
        "policy" => cmd_policy(rest),
        "site" => crate::site_cmds::run(rest),
        "tls" => crate::https_front::tls_cmd(rest),
"backup" => cmd_backup(rest),
        "check" => cmd_check(rest),
        "restore" => cmd_restore(rest),
        "help" | "--help" | "-h" => {
            print!("{}", help());
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (try `zikriyon help`)")),
    }
}

struct Flags {
    values: Vec<(String, String)>,
}

impl Flags {
    fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.values
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<Flags, String> {
    let mut values = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let Some(name) = args[i].strip_prefix("--") else {
            return Err(format!("unexpected argument '{}'", args[i]));
        };
        if !allowed.contains(&name) {
            return Err(format!("unknown option --{name}"));
        }
        let Some(value) = args.get(i + 1) else {
            return Err(format!("option --{name} needs a value"));
        };
        values.push((name.to_string(), value.clone()));
        i += 2;
    }
    Ok(Flags { values })
}

fn load_config(path: &Path) -> Result<Config, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e} (run `zikriyon init` first)", path.display()))?;
    Config::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn tunnel_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(TUNNEL_FILE)
}

fn config_path_from(flags: &Flags) -> PathBuf {
    PathBuf::from(flags.get("config").unwrap_or(DEFAULT_CONFIG))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["dir", "listen"])?;
    let dir = PathBuf::from(flags.get("dir").unwrap_or("."));
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let config_path = dir.join(DEFAULT_CONFIG);
    if config_path.exists() {
        return Err(format!("{} already exists", config_path.display()));
    }

    let key = generate_key("sec")?;
    let mut cfg = Config::with_keys(vec![ApiKey {
        name: "admin".to_string(),
        hash: hash_key(&key),
        permissions: Permissions::Admin,
        rate_per_sec: 0,
        burst: 0,
    }]);
    if let Some(l) = flags.get("listen") {
        cfg.listen = l.to_string();
    }
    let db_path = cfg.database_path(&config_path);
    if !db_path.exists() {
        Database::create(&db_path)
            .and_then(Database::close)
            .map_err(|e| format!("cannot create {}: {e}", db_path.display()))?;
    }
    fs::write(&config_path, cfg.to_json())
        .map_err(|e| format!("cannot write {}: {e}", config_path.display()))?;

    println!("Created {} and {}", config_path.display(), db_path.display());
    println!();
    println!("Your admin API key (shown only once, keep it secret):");
    println!("  {key}");
    println!();
    println!("Start the server with:  zikriyon serve --config {}", config_path.display());
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let config_path = config_path_from(&flags);
    let cfg = load_config(&config_path)?;
    let db_path = cfg.database_path(&config_path);

    let tunnel_file = tunnel_path(&config_path);
    let tunnel_settings = if tunnel_file.exists() {
        let text = fs::read_to_string(&tunnel_file)
            .map_err(|e| format!("cannot read {}: {e}", tunnel_file.display()))?;
        Some(
            TunnelSettings::from_json(&text)
                .map_err(|e| format!("{}: {e}", tunnel_file.display()))?,
        )
    } else {
        None
    };

    let db = Database::open_or_create(&db_path)
        .map_err(|e| format!("cannot open {}: {e}", db_path.display()))?;
    let policies_file = policies_path(&config_path);
    let policies = load_policies_or_empty(&policies_file)?;
    if !policies.is_empty() {
        println!(
            "Row-level security policies loaded for: {}",
            policies.tables().join(", ")
        );
    }
    let handle = server::start_with_policies(cfg, db, policies)?;
    crate::site::enable_for(&handle.app(), &config_path);
    crate::https_front::start_for_serve(handle.addr(), &config_path)?;
    println!("ZikriyonDB is listening on http://{}", handle.addr());
    println!("Database: {}   (Ctrl+C to stop)", db_path.display());

    let _tunnel = match tunnel_settings {
        Some(s) => {
            println!("Connecting to the relay {} as '{}' ...", s.relay, s.subdomain);
            Some(crate::tunnel_cmds::spawn_for_serve(handle.app(), &config_path, s).map_err(|e| format!("cannot start the tunnel: {e}"))?)
        }
        None => None,
    };
    handle.join();
    Ok(())
}

fn parse_allow(spec: &str) -> Result<Rule, String> {
    let (table, ops) = spec
        .split_once('=')
        .ok_or_else(|| format!("--allow '{spec}' must look like TABLE=select,insert"))?;
    let table = table.trim();
    if table != "*"
        && (table.is_empty()
            || table.len() > 64
            || !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    {
        return Err(format!("'{table}' is not a valid table name (use * for all)"));
    }
    let mut parsed = Vec::new();
    for o in ops.split(',') {
        let op = Op::parse(o).ok_or_else(|| {
            format!("unknown operation '{}' (select, insert, update, delete)", o.trim())
        })?;
        if !parsed.contains(&op) {
            parsed.push(op);
        }
    }
    Ok(Rule {
        table: table.to_string(),
        ops: parsed,
    })
}

fn cmd_add_key(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["name", "role", "allow", "rate", "config"])?;
    let name = flags.get("name").ok_or("--name is required")?.to_string();
    let role = flags.get("role").ok_or("--role is required")?;
    let config_path = config_path_from(&flags);
    let mut cfg = load_config(&config_path)?;
    if cfg.keys.iter().any(|k| k.name == name) {
        return Err(format!("a key named '{name}' already exists"));
    }

    let allows = flags.all("allow");
    let (permissions, kind) = match role {
        "admin" => (Permissions::Admin, "sec"),
        "readwrite" => (Permissions::ReadWrite, "sec"),
        "readonly" => (Permissions::ReadOnly, "pub"),
        "app" => (Permissions::Custom(Vec::new()), "pub"),
        "custom" => {
            if allows.is_empty() {
                return Err("a custom key needs at least one --allow TABLE=ops".into());
            }
            let rules = allows
                .iter()
                .map(|a| parse_allow(a))
                .collect::<Result<Vec<_>, _>>()?;
            (Permissions::Custom(rules), "pub")
        }
        other => {
            return Err(format!(
                "unknown role '{other}' (admin, readwrite, readonly, custom, app)"
            ))
        }
    };
    if role != "custom" && !allows.is_empty() {
        return Err("--allow only applies to --role custom".into());
    }
    let rate: u32 = match flags.get("rate") {
        Some(r) => r.parse().map_err(|_| "--rate must be a whole number")?,
        None => 0,
    };

    let key = generate_key(kind)?;
    cfg.keys.push(ApiKey {
        name: name.clone(),
        hash: hash_key(&key),
        permissions,
        rate_per_sec: rate,
        burst: rate.saturating_mul(2),
    });
    fs::write(&config_path, cfg.to_json())
        .map_err(|e| format!("cannot write {}: {e}", config_path.display()))?;

    println!("Added key '{name}' ({role}). The key (shown only once):");
    println!("  {key}");
    println!("Restart the server to load it.");
    Ok(())
}

#[allow(dead_code)]
fn cmd_link(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["uri", "relay", "subdomain", "token", "config"])?;
    let settings = if let Some(uri) = flags.get("uri") {
        if flags.get("relay").is_some() || flags.get("subdomain").is_some() || flags.get("token").is_some() {
            return Err("use either --uri or --relay/--subdomain/--token, not both".into());
        }
        parse_link(uri)?
    } else {
        let s = TunnelSettings {
            relay: flags.get("relay").ok_or("--relay (or --uri) is required")?.to_string(),
            subdomain: flags.get("subdomain").ok_or("--subdomain is required")?.to_string(),
            token: flags.get("token").ok_or("--token is required")?.to_string(),
        };
        s.validate()?;
        s
    };
    let config_path = config_path_from(&flags);
    let file = tunnel_path(&config_path);
    fs::write(&file, settings.to_json())
        .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    println!("Linked to the relay {} as '{}'.", settings.relay, settings.subdomain);
    println!("Saved {} (it contains the secret token).", file.display());
    println!("Restart `zikriyon serve` to connect.");
    Ok(())
}

fn cmd_unlink(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let file = tunnel_path(&config_path_from(&flags));
    if !file.exists() {
        return Err(format!("{} does not exist; nothing to unlink", file.display()));
    }
    fs::remove_file(&file).map_err(|e| format!("cannot remove {}: {e}", file.display()))?;
    println!("Removed {}. Restart `zikriyon serve` to disconnect.", file.display());
    Ok(())
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn remove_db_files(p: &Path) {
    let _ = fs::remove_file(p);
    let _ = fs::remove_file(with_suffix(p, ".wal"));
    let _ = fs::remove_file(with_suffix(p, ".lock"));
}

fn open_for_maintenance(path: &Path) -> Result<Database, String> {
    Database::open(path).map_err(|e| {
        format!(
            "cannot open {}: {e}\n(if `zikriyon serve` is running, stop it first, or use the admin HTTP endpoints)",
            path.display()
        )
    })
}

fn cmd_backup(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "out"])?;
    let config_path = config_path_from(&flags);
    let cfg = load_config(&config_path)?;
    let db_path = cfg.database_path(&config_path);
    let out = match flags.get("out") {
        Some(o) => PathBuf::from(o),
        None => db_path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join("backups")
            .join(format!("zikriyon-{}.zdb", now_stamp())),
    };
    let mut db = open_for_maintenance(&db_path)?;
    let info = db.backup_to(&out).map_err(|e| format!("backup failed: {e}"))?;
    db.close().map_err(|e| e.to_string())?;
    println!(
        "Backup written: {} ({} bytes, {} pages)",
        info.path.display(),
        info.bytes,
        info.pages
    );
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let config_path = config_path_from(&flags);
    let cfg = load_config(&config_path)?;
    let db_path = cfg.database_path(&config_path);
    let db = open_for_maintenance(&db_path)?;
    let report = db
        .check()
        .map_err(|e| format!("INTEGRITY CHECK FAILED: {e}"))?;
    db.close().map_err(|e| e.to_string())?;
    println!(
        "OK: {} table(s), {} row(s), {} pages ({} free)",
        report.tables, report.rows, report.total_pages, report.free_pages
    );
    Ok(())
}

fn cmd_restore(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "from"])?;
    let from = PathBuf::from(flags.get("from").ok_or("--from is required")?);
    let config_path = config_path_from(&flags);
    let cfg = load_config(&config_path)?;
    let db_path = cfg.database_path(&config_path);
    if !from.exists() {
        return Err(format!("{} does not exist", from.display()));
    }
    if from == db_path {
        return Err("--from must be a different file than the live database".into());
    }

    if db_path.exists() {
        open_for_maintenance(&db_path)?
            .close()
            .map_err(|e| e.to_string())?;
    }

    let staging = with_suffix(&db_path, ".restore-tmp");
    remove_db_files(&staging);
    fs::copy(&from, &staging).map_err(|e| format!("cannot copy {}: {e}", from.display()))?;
    let verified = (|| -> Result<String, String> {
        let db = Database::open(&staging)
            .map_err(|e| format!("{} is not a usable database: {e}", from.display()))?;
        let r = db
            .check()
            .map_err(|e| format!("{} failed the integrity check: {e}", from.display()))?;
        db.close().map_err(|e| e.to_string())?;
        Ok(format!("{} table(s), {} row(s)", r.tables, r.rows))
    })();
    let summary = match verified {
        Ok(s) => s,
        Err(e) => {
            remove_db_files(&staging);
            return Err(e);
        }
    };
    let _ = fs::remove_file(with_suffix(&staging, ".wal"));
    let _ = fs::remove_file(with_suffix(&staging, ".lock"));

    let mut kept: Option<PathBuf> = None;
    if db_path.exists() {
        let bak = with_suffix(&db_path, &format!(".before-restore-{}", now_stamp()));
        fs::rename(&db_path, &bak).map_err(|e| format!("cannot move the old database aside: {e}"))?;
        let wal = with_suffix(&db_path, ".wal");
        if wal.exists() {
            let _ = fs::rename(&wal, with_suffix(&bak, ".wal"));
        }
        kept = Some(bak);
    }
    if let Err(e) = fs::rename(&staging, &db_path) {
        if let Some(bak) = &kept {
            let _ = fs::rename(bak, &db_path);
        }
        return Err(format!("cannot put the restored database in place: {e}"));
    }

    println!("Restored {} ({summary}).", db_path.display());
    if let Some(bak) = kept {
        println!("The previous database was kept as {}", bak.display());
    }
    println!("Start `zikriyon serve` again.");
    Ok(())
}

fn policies_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(POLICIES_FILE)
}

fn load_policies_or_empty(path: &Path) -> Result<PolicySet, String> {
    if path.exists() {
        PolicySet::load(path)
    } else {
        Ok(PolicySet::default())
    }
}

fn cmd_policy(args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("usage: zikriyon policy set|list|remove ... (see `zikriyon help`)".into());
    };
    match sub.as_str() {
        "list" => {
            let flags = parse_flags(rest, &["config"])?;
            let set = load_policies_or_empty(&policies_path(&config_path_from(&flags)))?;
            if set.is_empty() {
                println!("No policies: signed-in users cannot reach any table.");
            }
            for p in set.policies() {
                println!(
                    "{}  owner column: {}  select={} insert={} update={} delete={}",
                    p.table,
                    p.owner_column,
                    p.select.name(),
                    p.insert.name(),
                    p.update.name(),
                    p.delete.name()
                );
            }
            Ok(())
        }
        "set" => {
            let flags = parse_flags(
                rest,
                &["config", "table", "owner-column", "select", "insert", "update", "delete"],
            )?;
            let table = flags.get("table").ok_or("--table is required")?;
            let owner = flags.get("owner-column").ok_or("--owner-column is required")?;
            let scope = |name: &str| -> Result<Scope, String> {
                match flags.get(name) {
                    Some(v) => Scope::parse(v)
                        .ok_or_else(|| format!("--{name} must be none, owner or all")),
                    None => Ok(Scope::Owner),
                }
            };
            let policy = Policy {
                table: table.to_string(),
                owner_column: owner.to_string(),
                select: scope("select")?,
                insert: scope("insert")?,
                update: scope("update")?,
                delete: scope("delete")?,
            };
            let path = policies_path(&config_path_from(&flags));
            let mut set = load_policies_or_empty(&path)?;
            set.set(policy)?;
            set.save(&path)?;
            println!("Policy for '{table}' saved in {}.", path.display());
            println!("Restart `zikriyon serve` to apply it.");
            Ok(())
        }
        "remove" => {
            let flags = parse_flags(rest, &["config", "table"])?;
            let table = flags.get("table").ok_or("--table is required")?;
            let path = policies_path(&config_path_from(&flags));
            let mut set = load_policies_or_empty(&path)?;
            if !set.remove(table) {
                return Err(format!("there is no policy for '{table}'"));
            }
            set.save(&path)?;
            println!("Policy for '{table}' removed. Restart `zikriyon serve` to apply it.");
            Ok(())
        }
        other => Err(format!("unknown policy command '{other}' (set, list, remove)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn flag_parsing() {
        let f = parse_flags(&args(&["--name", "a", "--allow", "x=select", "--allow", "y=insert"]), &["name", "allow"]).unwrap();
        assert_eq!(f.get("name"), Some("a"));
        assert_eq!(f.all("allow"), vec!["x=select", "y=insert"]);
        assert!(parse_flags(&args(&["--nope", "1"]), &["name"]).is_err());
        assert!(parse_flags(&args(&["--name"]), &["name"]).is_err());
        assert!(parse_flags(&args(&["stray"]), &["name"]).is_err());
    }

    #[test]
    fn allow_specs() {
        let r = parse_allow("posts=select,Insert,select").unwrap();
        assert_eq!(r.table, "posts");
        assert_eq!(r.ops, vec![Op::Select, Op::Insert]);
        assert_eq!(parse_allow("*=select").unwrap().table, "*");
        assert!(parse_allow("posts").is_err());
        assert!(parse_allow("posts=drop").is_err());
        assert!(parse_allow("bad name=select").is_err());
    }

    #[test]
    fn init_then_add_keys() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        run(&args(&["init", "--dir", d, "--listen", "127.0.0.1:9999"])).unwrap();
        let cfg_path = dir.path().join("zikriyon.json");
        assert!(cfg_path.exists());
        assert!(dir.path().join("zikriyon.zdb").exists());
        assert!(run(&args(&["init", "--dir", d])).is_err(), "init must not overwrite");

        let c = load_config(&cfg_path).unwrap();
        assert_eq!(c.listen, "127.0.0.1:9999");
        assert_eq!(c.keys.len(), 1);

        let cp = cfg_path.to_str().unwrap();
        run(&args(&["add-key", "--config", cp, "--name", "web", "--role", "custom",
            "--allow", "posts=select,insert", "--rate", "10"])).unwrap();
        run(&args(&["add-key", "--config", cp, "--name", "viewer", "--role", "readonly"])).unwrap();
        let c = load_config(&cfg_path).unwrap();
        assert_eq!(c.keys.len(), 3);
        assert_eq!(c.keys[1].rate_per_sec, 10);
        assert!(matches!(c.keys[1].permissions, Permissions::Custom(_)));
        assert_eq!(c.keys[2].permissions, Permissions::ReadOnly);

        assert!(run(&args(&["add-key", "--config", cp, "--name", "web", "--role", "readonly"])).is_err());
        assert!(run(&args(&["add-key", "--config", cp, "--name", "x", "--role", "custom"])).is_err());
        assert!(run(&args(&["add-key", "--config", cp, "--name", "y", "--role", "readonly", "--allow", "t=select"])).is_err());
        assert!(run(&args(&["add-key", "--config", cp, "--name", "z", "--role", "god"])).is_err());
    }

    #[test]
    fn link_and_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("zikriyon.json");
        let cp = cfg.to_str().unwrap();
        let tunnel = dir.path().join(TUNNEL_FILE);

        run(&args(&["link", "--config", cp, "--uri",
            "zikriyon://link?relay=relay.example.com%3A7861&sub=myshop&token=zk_tun_abc"])).unwrap();
        let s = TunnelSettings::from_json(&fs::read_to_string(&tunnel).unwrap()).unwrap();
        assert_eq!(s.relay, "relay.example.com:7861");
        assert_eq!(s.subdomain, "myshop");
        assert_eq!(s.token, "zk_tun_abc");

        run(&args(&["link", "--config", cp, "--relay", "h.example:1", "--subdomain", "other", "--token", "t"])).unwrap();
        assert_eq!(TunnelSettings::from_json(&fs::read_to_string(&tunnel).unwrap()).unwrap().subdomain, "other");

        assert!(run(&args(&["link", "--config", cp, "--uri", "https://nope"])).is_err());
        assert!(run(&args(&["link", "--config", cp, "--uri", "zikriyon://link?relay=h:1&sub=abc&token=t", "--token", "x"])).is_err());
        assert!(run(&args(&["link", "--config", cp, "--relay", "h:1"])).is_err());
        assert!(run(&args(&["link", "--config", cp, "--relay", "bad", "--subdomain", "abc", "--token", "t"])).is_err());

        run(&args(&["unlink", "--config", cp])).unwrap();
        assert!(!tunnel.exists());
        assert!(run(&args(&["unlink", "--config", cp])).is_err());
    }

    #[test]
    fn unknown_commands_are_reported() {
        assert!(run(&args(&["frobnicate"])).is_err());
        assert!(run(&args(&["help"])).is_ok());
        assert!(run(&[]).is_ok());
        assert!(run(&args(&["serve", "--config", "/definitely/not/here.json"])).is_err());
    }
}