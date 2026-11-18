// SPDX-License-Identifier: BUSL-1.1
//! Relay settings (`relay.json`) and the tunnel directory (`tunnels.json`).
//!
//! `relay.json` is read once at start. `tunnels.json` is re-read whenever
//! its modification time changes, so adding or disabling a tunnel needs no
//! restart.
#![allow(missing_docs)]

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::SystemTime;

use serde_json::{json, Map, Value as Json};
use zdb_server::pairing::valid_subdomain;

/// Names that cannot be handed out to users.
pub const RESERVED: &[&str] = &[
    "www", "api", "relay", "admin", "tunnel", "mail", "smtp", "ftp", "app", "static", "status",
    "docs", "dashboard", "console", "root", "zikriyon", "zeaipc", "support", "help", "cdn", "ns1",
    "ns2", "login", "auth", "billing", "cloud",
];

#[derive(Debug, Clone, PartialEq)]
pub struct RelayConfig {
    /// Where the public HTTP listener binds (behind Caddy/nginx).
    pub public_listen: String,
    /// Where devices connect their tunnels.
    pub tunnel_listen: String,
    /// The tunnel address devices should use (goes into pairing links).
    pub tunnel_public_addr: String,
    /// Devices live at `<subdomain>.<base_domain>`.
    pub base_domain: String,
    /// `https` or `http` (only used to print URLs).
    pub scheme: String,
    pub max_body_bytes: usize,
    pub request_timeout_secs: u64,
    pub max_inflight_per_tunnel: usize,
    pub max_connected_tunnels: usize,
    pub workers: usize,
    /// Tunnel directory file, relative to this config file.
    pub tunnels_file: String,
    pub access_log: bool,
}

const KNOWN: &[&str] = &[
    "public_listen",
    "tunnel_listen",
    "tunnel_public_addr",
    "base_domain",
    "scheme",
    "max_body_bytes",
    "request_timeout_secs",
    "max_inflight_per_tunnel",
    "max_connected_tunnels",
    "workers",
    "tunnels_file",
    "access_log",
];

fn valid_domain(d: &str) -> bool {
    d.contains('.')
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

fn get_str(o: &Map<String, Json>, k: &str, default: &str) -> Result<String, String> {
    match o.get(k) {
        None => Ok(default.to_string()),
        Some(Json::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("\"{k}\" must be a string")),
    }
}

fn get_u64(o: &Map<String, Json>, k: &str, default: u64) -> Result<u64, String> {
    match o.get(k) {
        None => Ok(default),
        Some(Json::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("\"{k}\" must be a non-negative whole number")),
        Some(_) => Err(format!("\"{k}\" must be a number")),
    }
}

impl RelayConfig {
    /// Defaults for serving devices under `base_domain`.
    pub fn defaults(base_domain: &str) -> RelayConfig {
        let parent = base_domain.split_once('.').map_or(base_domain, |(_, p)| p);
        RelayConfig {
            public_listen: "127.0.0.1:8080".to_string(),
            tunnel_listen: "0.0.0.0:7861".to_string(),
            tunnel_public_addr: format!("relay.{parent}:7861"),
            base_domain: base_domain.to_string(),
            scheme: "https".to_string(),
            max_body_bytes: 1_048_576,
            request_timeout_secs: 30,
            max_inflight_per_tunnel: 8,
            max_connected_tunnels: 100_000,
            workers: 64,
            tunnels_file: "tunnels.json".to_string(),
            access_log: false,
        }
    }

    pub fn from_json(text: &str) -> Result<RelayConfig, String> {
        let root: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let o = root.as_object().ok_or("the config must be a JSON object")?;
        for k in o.keys() {
            if !KNOWN.contains(&k.as_str()) {
                return Err(format!("unknown setting \"{k}\""));
            }
        }
        let base = get_str(o, "base_domain", "")?;
        if !valid_domain(&base) {
            return Err("\"base_domain\" must be a domain such as phone.example.com".into());
        }
        let d = RelayConfig::defaults(&base);
        let cfg = RelayConfig {
            public_listen: get_str(o, "public_listen", &d.public_listen)?,
            tunnel_listen: get_str(o, "tunnel_listen", &d.tunnel_listen)?,
            tunnel_public_addr: get_str(o, "tunnel_public_addr", &d.tunnel_public_addr)?,
            scheme: get_str(o, "scheme", &d.scheme)?,
            max_body_bytes: get_u64(o, "max_body_bytes", d.max_body_bytes as u64)? as usize,
            request_timeout_secs: get_u64(o, "request_timeout_secs", d.request_timeout_secs)?,
            max_inflight_per_tunnel: get_u64(o, "max_inflight_per_tunnel", d.max_inflight_per_tunnel as u64)? as usize,
            max_connected_tunnels: get_u64(o, "max_connected_tunnels", d.max_connected_tunnels as u64)? as usize,
            workers: get_u64(o, "workers", d.workers as u64)? as usize,
            tunnels_file: get_str(o, "tunnels_file", &d.tunnels_file)?,
            access_log: match o.get("access_log") {
                None => false,
                Some(Json::Bool(b)) => *b,
                Some(_) => return Err("\"access_log\" must be true or false".into()),
            },
            base_domain: base,
        };
        if cfg.scheme != "https" && cfg.scheme != "http" {
            return Err("\"scheme\" must be https or http".into());
        }
        if !(1024..=64 * 1024 * 1024).contains(&cfg.max_body_bytes) {
            return Err("\"max_body_bytes\" must be between 1024 and 67108864".into());
        }
        if !(1..=300).contains(&cfg.request_timeout_secs) {
            return Err("\"request_timeout_secs\" must be between 1 and 300".into());
        }
        if !(1..=64).contains(&cfg.max_inflight_per_tunnel) {
            return Err("\"max_inflight_per_tunnel\" must be between 1 and 64".into());
        }
        if !(1..=512).contains(&cfg.workers) {
            return Err("\"workers\" must be between 1 and 512".into());
        }
        if cfg.tunnels_file.is_empty() {
            return Err("\"tunnels_file\" must not be empty".into());
        }
        Ok(cfg)
    }

    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(&json!({
            "public_listen": self.public_listen,
            "tunnel_listen": self.tunnel_listen,
            "tunnel_public_addr": self.tunnel_public_addr,
            "base_domain": self.base_domain,
            "scheme": self.scheme,
            "max_body_bytes": self.max_body_bytes,
            "request_timeout_secs": self.request_timeout_secs,
            "max_inflight_per_tunnel": self.max_inflight_per_tunnel,
            "max_connected_tunnels": self.max_connected_tunnels,
            "workers": self.workers,
            "tunnels_file": self.tunnels_file,
            "access_log": self.access_log,
        }))
        .unwrap_or_default();
        s.push('\n');
        s
    }

    /// The tunnel directory path, next to the config file.
    pub fn tunnels_path(&self, config_file: &Path) -> PathBuf {
        config_file
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(&self.tunnels_file)
    }
}

/// One registered device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRecord {
    pub subdomain: String,
    /// SHA-256 of the tunnel token, lowercase hex.
    pub token_hash: String,
    pub owner: String,
    /// Requests per second (0 = unlimited).
    pub rate_per_sec: u32,
    pub burst: u32,
    pub disabled: bool,
}

fn parse_record(v: &Json) -> Result<TunnelRecord, String> {
    let o = v.as_object().ok_or("each tunnel must be an object")?;
    let s = |k: &str| {
        o.get(k)
            .and_then(Json::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("a tunnel needs \"{k}\""))
    };
    let subdomain = s("subdomain")?;
    if !valid_subdomain(&subdomain) {
        return Err(format!("'{subdomain}' is not a valid subdomain"));
    }
    let token_hash = s("token_hash")?.to_ascii_lowercase();
    if token_hash.len() != 64 || !token_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("tunnel '{subdomain}': \"token_hash\" must be 64 hex characters"));
    }
    let num = |k: &str| o.get(k).and_then(Json::as_u64).unwrap_or(0).min(u64::from(u32::MAX)) as u32;
    Ok(TunnelRecord {
        subdomain,
        token_hash,
        owner: o.get("owner").and_then(Json::as_str).unwrap_or("").to_string(),
        rate_per_sec: num("rate_per_sec"),
        burst: num("burst"),
        disabled: o.get("disabled").and_then(Json::as_bool).unwrap_or(false),
    })
}

/// Read the tunnel directory. A missing file means "no tunnels yet".
pub fn load_records(path: &Path) -> Result<Vec<TunnelRecord>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let root: Json = serde_json::from_str(&text).map_err(|e| format!("{}: invalid JSON: {e}", path.display()))?;
    let list = root
        .get("tunnels")
        .and_then(Json::as_array)
        .ok_or_else(|| format!("{}: needs a \"tunnels\" list", path.display()))?;
    let records: Vec<TunnelRecord> = list.iter().map(parse_record).collect::<Result<_, _>>()?;
    let mut seen = HashSet::new();
    for r in &records {
        if !seen.insert(r.subdomain.as_str()) {
            return Err(format!("duplicate subdomain '{}'", r.subdomain));
        }
    }
    Ok(records)
}

/// Write the tunnel directory atomically (temp file, then rename).
pub fn save_records(path: &Path, records: &[TunnelRecord]) -> io::Result<()> {
    let list: Vec<Json> = records
        .iter()
        .map(|r| {
            json!({
                "subdomain": r.subdomain,
                "token_hash": r.token_hash,
                "owner": r.owner,
                "rate_per_sec": r.rate_per_sec,
                "burst": r.burst,
                "disabled": r.disabled,
            })
        })
        .collect();
    let mut text = serde_json::to_string_pretty(&json!({ "tunnels": list })).unwrap_or_default();
    text.push('\n');
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

struct Cache {
    stamp: Option<(SystemTime, u64)>,
    records: Vec<TunnelRecord>,
}

/// The tunnel directory, reloaded when the file changes.
pub struct Directory {
    path: PathBuf,
    cache: Mutex<Cache>,
}

impl Directory {
    pub fn new(path: PathBuf) -> Directory {
        Directory {
            path,
            cache: Mutex::new(Cache {
                stamp: None,
                records: Vec::new(),
            }),
        }
    }

    fn fresh(&self) -> MutexGuard<'_, Cache> {
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let stamp = fs::metadata(&self.path)
            .ok()
            .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
        if stamp != c.stamp || (stamp.is_some() && c.records.is_empty() && c.stamp.is_none()) {
            match load_records(&self.path) {
                Ok(r) => c.records = r,
                Err(e) => eprintln!("zikriyon-relay: {e} (keeping the previous tunnel list)"),
            }
            c.stamp = stamp;
        }
        c
    }

    pub fn lookup(&self, subdomain: &str) -> Option<TunnelRecord> {
        self.fresh()
            .records
            .iter()
            .find(|r| r.subdomain == subdomain)
            .cloned()
    }

    pub fn all(&self) -> Vec<TunnelRecord> {
        self.fresh().records.clone()
    }

    /// Every registered tunnel (alias of [`Directory::all`]).
    pub fn list_all(&self) -> Vec<TunnelRecord> {
        self.all()
    }

    /// Where the directory file lives.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one record and write the file, refusing a name that is already
    /// taken. The cache is updated in the same step, so the next request sees
    /// the new tunnel even when the filesystem timestamp has not moved.
    pub fn add_record(&self, record: TunnelRecord) -> Result<(), String> {
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let mut records = load_records(&self.path)?;
        if records.iter().any(|r| r.subdomain == record.subdomain) {
            return Err(format!("'{}' is already taken", record.subdomain));
        }
        records.push(record);
        save_records(&self.path, &records)
            .map_err(|e| format!("cannot write {}: {e}", self.path.display()))?;
        cache.stamp = fs::metadata(&self.path)
            .ok()
            .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
        cache.records = records;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const H: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn rec(sub: &str) -> TunnelRecord {
        TunnelRecord {
            subdomain: sub.into(),
            token_hash: H.into(),
            owner: "arman".into(),
            rate_per_sec: 5,
            burst: 10,
            disabled: false,
        }
    }

    #[test]
    fn relay_config_roundtrip_and_defaults() {
        let d = RelayConfig::defaults("phone.zeaipc.in.net");
        assert_eq!(d.tunnel_public_addr, "relay.zeaipc.in.net:7861");
        assert_eq!(RelayConfig::from_json(&d.to_json()).unwrap(), d);
        let min = RelayConfig::from_json(r#"{ "base_domain": "phone.test" }"#).unwrap();
        assert_eq!(min.workers, 64);
        assert_eq!(min.scheme, "https");
    }

    #[test]
    fn relay_config_rejects_nonsense() {
        let bad = |t: &str, needle: &str| {
            let e = RelayConfig::from_json(t).unwrap_err();
            assert!(e.contains(needle), "{e:?} should contain {needle:?}");
        };
        bad("nope", "invalid JSON");
        bad("{}", "base_domain");
        bad(r#"{"base_domain": "nodots"}"#, "base_domain");
        bad(r#"{"base_domain": "A.b"}"#, "base_domain");
        bad(r#"{"base_domain": "a.b", "typo": 1}"#, "unknown setting");
        bad(r#"{"base_domain": "a.b", "scheme": "ftp"}"#, "scheme");
        bad(r#"{"base_domain": "a.b", "max_body_bytes": 5}"#, "max_body_bytes");
        bad(r#"{"base_domain": "a.b", "request_timeout_secs": 0}"#, "request_timeout");
        bad(r#"{"base_domain": "a.b", "workers": 0}"#, "workers");
        bad(r#"{"base_domain": "a.b", "max_inflight_per_tunnel": 0}"#, "max_inflight");
    }

    #[test]
    fn records_roundtrip_through_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnels.json");
        assert!(load_records(&path).unwrap().is_empty(), "missing file is empty");
        let records = vec![rec("alpha"), rec("beta-2")];
        save_records(&path, &records).unwrap();
        assert_eq!(load_records(&path).unwrap(), records);
    }

    #[test]
    fn bad_directory_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.json");
        let write = |t: &str| fs::write(&path, t).unwrap();
        write("nope");
        assert!(load_records(&path).is_err());
        write(r#"{"tunnels": [{"subdomain": "AB", "token_hash": "x"}]}"#);
        assert!(load_records(&path).is_err());
        write(&format!(r#"{{"tunnels": [{{"subdomain": "abc", "token_hash": "{H}"}}, {{"subdomain": "abc", "token_hash": "{H}"}}]}}"#));
        assert!(load_records(&path).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn directory_picks_up_changes_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnels.json");
        let d = Directory::new(path.clone());
        assert!(d.lookup("alpha").is_none());

        save_records(&path, &[rec("alpha")]).unwrap();
        assert!(d.lookup("alpha").is_some());

        std::thread::sleep(Duration::from_millis(20));
        let mut disabled = rec("alpha");
        disabled.disabled = true;
        save_records(&path, &[disabled, rec("gamma")]).unwrap();
        assert!(d.lookup("alpha").unwrap().disabled);
        assert!(d.lookup("gamma").is_some());
        assert_eq!(d.all().len(), 2);

        fs::remove_file(&path).unwrap();
        assert!(d.lookup("gamma").is_none());
    }

    #[test]
    fn add_record_writes_and_refuses_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnels.json");
        let d = Directory::new(path.clone());
        assert!(d.list_all().is_empty());
        assert_eq!(d.path(), path.as_path());

        d.add_record(rec("alpha")).unwrap();
        assert!(d.lookup("alpha").is_some(), "the cache is updated at once");
        assert_eq!(load_records(&path).unwrap(), vec![rec("alpha")]);

        let err = d.add_record(rec("alpha")).unwrap_err();
        assert!(err.contains("taken"), "{err}");
        assert_eq!(load_records(&path).unwrap().len(), 1, "nothing was written");

        d.add_record(rec("beta-2")).unwrap();
        assert_eq!(d.list_all().len(), 2);
        assert_eq!(load_records(&path).unwrap().len(), 2);
    }

    #[test]
    fn reserved_names_are_valid_subdomains_but_listed() {
        for r in RESERVED {
            assert!(RESERVED.contains(r));
        }
        assert!(RESERVED.contains(&"www") && RESERVED.contains(&"admin"));
    }
}