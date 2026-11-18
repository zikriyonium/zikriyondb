// SPDX-License-Identifier: BUSL-1.1
//! ZikriyonDB Cloud control plane (invitation phase).
//!
//! An administrator gives each user a **cloud key** (`zk_cld_…`). With it the
//! app creates, lists, rotates and deletes *online databases*: each one is a
//! relay tunnel with its own subdomain and token. Nothing here needs the
//! administrator once the key has been handed out.
//!
//! * `GET    /v1/cloud/health`                    (no key)
//! * `GET    /v1/cloud/me`
//! * `GET    /v1/cloud/databases`
//! * `POST   /v1/cloud/databases`   `{"name": "My Shop", "slug": "myshop"}`
//! * `POST   /v1/cloud/databases/{id}/rotate`
//! * `DELETE /v1/cloud/databases/{id}`
//!
//! State lives in `cloud.json` next to `relay.json`; tunnels are written to
//! the relay's `tunnels.json`, which the relay reloads by itself. Keys and
//! tunnel tokens are stored only as hashes and shown once.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};
use zdb_server::auth::{bearer_token, ct_eq, generate_key, hash_key, hex, random_bytes};
use zdb_server::pairing::{format_link, valid_subdomain, TunnelSettings};
use zdb_server::ratelimit::RateLimiter;
use zdb_server::routes::{Reply, Request};

use crate::config::{load_records, save_records, RelayConfig, TunnelRecord, RESERVED};
use crate::tlscfg::add_pin_to_link;

const MAX_BODY: u64 = 16 * 1024;
const DEFAULT_MAX_DATABASES: u32 = 3;
const CREATIONS_PER_HOUR: usize = 5;
const STORE_FILE: &str = "cloud.json";

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

// ---- storage ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CloudKey {
    id: String,
    owner: String,
    hash: String,
    max_databases: u32,
    disabled: bool,
    created: u64,
}

#[derive(Clone, Debug)]
struct CloudDb {
    id: String,
    key_id: String,
    name: String,
    subdomain: String,
    created: u64,
    deleted: bool,
}

#[derive(Default)]
struct Store {
    keys: Vec<CloudKey>,
    dbs: Vec<CloudDb>,
}

fn s(j: &Json, k: &str) -> String {
    j.get(k).and_then(Json::as_str).unwrap_or("").to_string()
}
fn n(j: &Json, k: &str) -> u64 {
    j.get(k).and_then(Json::as_u64).unwrap_or(0)
}
fn b(j: &Json, k: &str) -> bool {
    j.get(k).and_then(Json::as_bool).unwrap_or(false)
}

impl Store {
    fn parse(text: &str) -> Result<Store, String> {
        let j: Json = serde_json::from_str(text).map_err(|e| format!("invalid {STORE_FILE}: {e}"))?;
        let keys = j["keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|k| CloudKey {
                        id: s(k, "id"),
                        owner: s(k, "owner"),
                        hash: s(k, "hash"),
                        max_databases: n(k, "max_databases") as u32,
                        disabled: b(k, "disabled"),
                        created: n(k, "created"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let dbs = j["databases"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|d| CloudDb {
                        id: s(d, "id"),
                        key_id: s(d, "key_id"),
                        name: s(d, "name"),
                        subdomain: s(d, "subdomain"),
                        created: n(d, "created"),
                        deleted: b(d, "deleted"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Store { keys, dbs })
    }

    fn to_json(&self) -> String {
        let keys: Vec<Json> = self
            .keys
            .iter()
            .map(|k| {
                json!({"id": k.id, "owner": k.owner, "hash": k.hash, "max_databases": k.max_databases,
                       "disabled": k.disabled, "created": k.created})
            })
            .collect();
        let dbs: Vec<Json> = self
            .dbs
            .iter()
            .map(|d| {
                json!({"id": d.id, "key_id": d.key_id, "name": d.name, "subdomain": d.subdomain,
                       "created": d.created, "deleted": d.deleted})
            })
            .collect();
        let mut text = serde_json::to_string_pretty(&json!({"keys": keys, "databases": dbs})).unwrap_or_default();
        text.push('\n');
        text
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(text.as_bytes())
}

fn atomic_write(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    write_private(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

fn store_path(config: &Path) -> PathBuf {
    config.parent().unwrap_or_else(|| Path::new("")).join(STORE_FILE)
}

fn load_store(path: &Path) -> Result<Store, String> {
    match fs::read_to_string(path) {
        Ok(t) => Store::parse(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn random_id(prefix: &str) -> Result<String, String> {
    Ok(format!("{prefix}_{}", &hex(&random_bytes(5)?)[..10]))
}

/// Create a cloud key (the secret is returned once; only its hash is stored).
pub(crate) fn add_key(config: &Path, owner: &str, max_databases: u32) -> Result<String, String> {
    let owner = owner.trim();
    if owner.is_empty() || owner.chars().count() > 80 || owner.chars().any(char::is_control) {
        return Err("--owner must be 1 to 80 printable characters".into());
    }
    if !(1..=100).contains(&max_databases) {
        return Err("--max-databases must be between 1 and 100".into());
    }
    let path = store_path(config);
    let mut store = load_store(&path)?;
    let secret = format!("zk_cld_{}", hex(&random_bytes(32)?));
    store.keys.push(CloudKey {
        id: random_id("k")?,
        owner: owner.to_string(),
        hash: hash_key(&secret),
        max_databases,
        disabled: false,
        created: now_secs(),
    });
    atomic_write(&path, &store.to_json())?;
    Ok(secret)
}

// ---- the API ---------------------------------------------------------------------

/// The control plane.
pub struct Cloud {
    config_path: PathBuf,
    cfg: RelayConfig,
    tunnels_path: PathBuf,
    store_path: PathBuf,
    lock: Mutex<()>,
    limiter: Mutex<RateLimiter>,
    creations: Mutex<HashMap<String, Vec<u64>>>,
    per_ip: (u32, u32),
    per_key: (u32, u32),
}

fn unauthorized() -> Reply {
    Reply::error(401, "unauthorized", "a valid cloud key is required (Authorization: Bearer <key>)")
}

fn internal(e: impl std::fmt::Display) -> Reply {
    eprintln!("zikriyon-cloud: internal error: {e}");
    Reply::error(500, "internal_error", "internal error")
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let mut out: String = out.trim_matches('-').chars().take(30).collect();
    out = out.trim_end_matches('-').to_string();
    if out.len() < 3 {
        // too short (or no usable letters at all): still a valid 3-40 character address
        out = if out.is_empty() { "database".to_string() } else { format!("db-{out}") };
    }
    out
}

impl Cloud {
    /// Open the control plane for the relay configured in `config_path`.
    pub fn new(config_path: &Path) -> Result<Cloud, String> {
        let text = fs::read_to_string(config_path)
            .map_err(|e| format!("cannot read {}: {e} (run `zikriyon-relay init` first)", config_path.display()))?;
        let cfg = RelayConfig::from_json(&text).map_err(|e| format!("{}: {e}", config_path.display()))?;
        Ok(Cloud {
            tunnels_path: cfg.tunnels_path(config_path),
            store_path: store_path(config_path),
            config_path: config_path.to_path_buf(),
            cfg,
            lock: Mutex::new(()),
            limiter: Mutex::new(RateLimiter::new()),
            creations: Mutex::new(HashMap::new()),
            per_ip: (5, 20),
            per_key: (2, 10),
        })
    }

    /// Change the request limits (rate per second, burst); 0 means unlimited.
    pub fn set_limits(&mut self, per_ip: (u32, u32), per_key: (u32, u32)) {
        self.per_ip = per_ip;
        self.per_key = per_key;
    }

    fn limited(&self, name: &str, limit: (u32, u32), now: Instant) -> bool {
        self.limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(name, limit.0, limit.1, now)
            .is_err()
    }

    /// Handle one request. `client` is the caller's address (for rate limits).
    pub fn handle(&self, req: &Request, now: Instant, client: &str) -> Reply {
        let path = req.path.trim_end_matches('/');
        if req.method == "GET" && path == "/v1/cloud/health" {
            return Reply::json(200, json!({"status": "ok", "service": "zikriyon-cloud"}));
        }
        if !path.starts_with("/v1/cloud/") {
            return Reply::error(404, "not_found", "no such route");
        }
        if self.limited(&format!("ip:{client}"), self.per_ip, now) {
            return Reply::error(429, "rate_limited", "too many requests");
        }
        let Some(token) = bearer_token(&req.headers) else {
            return unauthorized();
        };
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut store = match load_store(&self.store_path) {
            Ok(st) => st,
            Err(e) => return internal(e),
        };
        let hashed = hash_key(&token);
        let Some(key) = store
            .keys
            .iter()
            .find(|k| !k.disabled && ct_eq(k.hash.as_bytes(), hashed.as_bytes()))
            .cloned()
        else {
            return unauthorized();
        };
        if self.limited(&format!("key:{}", key.id), self.per_key, now) {
            return Reply::error(429, "rate_limited", "too many requests");
        }

        let method = req.method.as_str();
        match (method, path) {
            ("GET", "/v1/cloud/me") => {
                let used = store.dbs.iter().filter(|d| d.key_id == key.id && !d.deleted).count();
                Reply::json(200, json!({"owner": key.owner, "max_databases": key.max_databases, "databases": used}))
            }
            ("GET", "/v1/cloud/databases") => {
                let list: Vec<Json> = store
                    .dbs
                    .iter()
                    .filter(|d| d.key_id == key.id && !d.deleted)
                    .map(|d| self.db_json(d))
                    .collect();
                Reply::json(200, json!({"databases": list}))
            }
            ("POST", "/v1/cloud/databases") => self.create(&key, &mut store, req),
            _ => {
                let rest = path.strip_prefix("/v1/cloud/databases/").unwrap_or("");
                let mut parts = rest.split('/');
                let (id, action) = (parts.next().unwrap_or(""), parts.next());
                if id.is_empty() || parts.next().is_some() {
                    return Reply::error(404, "not_found", "no such route");
                }
                match (method, action) {
                    ("POST", Some("rotate")) => self.rotate(&key, &store, id),
                    ("DELETE", None) => self.delete(&key, &mut store, id),
                    _ => Reply::error(405, "method_not_allowed", "this route does not support that method"),
                }
            }
        }
    }

    fn db_json(&self, d: &CloudDb) -> Json {
        json!({
            "id": d.id, "name": d.name, "subdomain": d.subdomain,
            "public_url": format!("{}://{}.{}", self.cfg.scheme, d.subdomain, self.cfg.base_domain),
            "created": d.created,
        })
    }

    fn pair_link(&self, subdomain: &str, token: &str) -> String {
        let link = format_link(&TunnelSettings {
            relay: self.cfg.tunnel_public_addr.clone(),
            subdomain: subdomain.to_string(),
            token: token.to_string(),
        });
        add_pin_to_link(&link, &self.config_path)
    }

    fn save_tunnels(&self, records: &[TunnelRecord]) -> Result<(), String> {
        let tmp = self.tunnels_path.with_extension("tmp");
        save_records(&tmp, records).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &self.tunnels_path)
            .map_err(|e| format!("cannot replace {}: {e}", self.tunnels_path.display()))
    }

    fn creation_allowed(&self, key_id: &str) -> bool {
        let mut map = self.creations.lock().unwrap_or_else(|p| p.into_inner());
        let now = now_secs();
        let times = map.entry(key_id.to_string()).or_default();
        times.retain(|t| now.saturating_sub(*t) < 3600);
        if times.len() >= CREATIONS_PER_HOUR {
            return false;
        }
        times.push(now);
        true
    }

    fn create(&self, key: &CloudKey, store: &mut Store, req: &Request) -> Reply {
        let body: Json = match serde_json::from_slice(&req.body) {
            Ok(j) => j,
            Err(e) => return Reply::error(400, "invalid_json", format!("invalid JSON: {e}")),
        };
        let name = body["name"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
            return Reply::error(400, "bad_request", "\"name\" must be 1 to 60 printable characters");
        }
        let active = store.dbs.iter().filter(|d| d.key_id == key.id && !d.deleted).count() as u32;
        if active >= key.max_databases {
            return Reply::error(
                403,
                "limit_reached",
                format!("this key may have {} online database(s); delete one first", key.max_databases),
            );
        }
        if !self.creation_allowed(&key.id) {
            return Reply::error(429, "rate_limited", "too many databases created recently; try again later");
        }
        let mut records = match load_records(&self.tunnels_path) {
            Ok(r) => r,
            Err(e) => return internal(e),
        };
        let taken = |sub: &str, records: &[TunnelRecord], store: &Store| {
            RESERVED.contains(&sub)
                || records.iter().any(|r| r.subdomain == sub)
                || store.dbs.iter().any(|d| d.subdomain == sub)
        };
        let subdomain = match body.get("slug").and_then(Json::as_str) {
            Some(slug) => {
                let slug = slug.trim().to_string();
                if !valid_subdomain(&slug) {
                    return Reply::error(400, "invalid_slug", "\"slug\" must be 3 to 40 characters of a-z, 0-9 and -");
                }
                if taken(&slug, &records, store) {
                    return Reply::error(409, "subdomain_taken", "that address is already used");
                }
                slug
            }
            None => {
                let base = slugify(&name);
                let mut chosen = None;
                for attempt in 0..8 {
                    let candidate = if attempt == 0 && !taken(&base, &records, store) {
                        base.clone()
                    } else {
                        let r = match random_bytes(2) {
                            Ok(r) => r,
                            Err(e) => return internal(e),
                        };
                        format!("{base}-{}", hex(&r))
                    };
                    if valid_subdomain(&candidate) && !taken(&candidate, &records, store) {
                        chosen = Some(candidate);
                        break;
                    }
                }
                match chosen {
                    Some(c) => c,
                    None => return Reply::error(409, "subdomain_taken", "could not find a free address; send a \"slug\""),
                }
            }
        };
        let token = match generate_key("tun") {
            Ok(t) => t,
            Err(e) => return internal(e),
        };
        records.push(TunnelRecord {
            subdomain: subdomain.clone(),
            token_hash: hash_key(&token),
            owner: key.owner.clone(),
            rate_per_sec: 100,
            burst: 200,
            disabled: false,
        });
        let id = match random_id("d") {
            Ok(i) => i,
            Err(e) => return internal(e),
        };
        let db = CloudDb { id, key_id: key.id.clone(), name, subdomain: subdomain.clone(), created: now_secs(), deleted: false };
        store.dbs.push(db.clone());
        if let Err(e) = self.save_tunnels(&records).and_then(|()| atomic_write(&self.store_path, &store.to_json())) {
            return internal(e);
        }
        let mut out = self.db_json(&db);
        out["pair_link"] = json!(self.pair_link(&subdomain, &token));
        out["note"] = json!("The pair link contains the tunnel token. It is shown only once.");
        Reply::json(200, out)
    }

    fn rotate(&self, key: &CloudKey, store: &Store, id: &str) -> Reply {
        let Some(db) = store.dbs.iter().find(|d| d.id == id && d.key_id == key.id && !d.deleted) else {
            return Reply::error(404, "not_found", "no such database");
        };
        let mut records = match load_records(&self.tunnels_path) {
            Ok(r) => r,
            Err(e) => return internal(e),
        };
        let Some(rec) = records.iter_mut().find(|r| r.subdomain == db.subdomain) else {
            return Reply::error(404, "not_found", "the tunnel of this database is missing");
        };
        let token = match generate_key("tun") {
            Ok(t) => t,
            Err(e) => return internal(e),
        };
        rec.token_hash = hash_key(&token);
        if let Err(e) = self.save_tunnels(&records) {
            return internal(e);
        }
        let mut out = self.db_json(db);
        out["pair_link"] = json!(self.pair_link(&db.subdomain, &token));
        out["note"] = json!("The old token stops working when the device reconnects. The new one is shown only once.");
        Reply::json(200, out)
    }

    fn delete(&self, key: &CloudKey, store: &mut Store, id: &str) -> Reply {
        let Some(db) = store.dbs.iter_mut().find(|d| d.id == id && d.key_id == key.id && !d.deleted) else {
            return Reply::error(404, "not_found", "no such database");
        };
        let mut records = match load_records(&self.tunnels_path) {
            Ok(r) => r,
            Err(e) => return internal(e),
        };
        if let Some(rec) = records.iter_mut().find(|r| r.subdomain == db.subdomain) {
            rec.disabled = true; // the name stays reserved: nobody else can take it over
        }
        db.deleted = true;
        if let Err(e) = self.save_tunnels(&records).and_then(|()| atomic_write(&self.store_path, &store.to_json())) {
            return internal(e);
        }
        Reply::json(200, json!({"ok": true}))
    }
}

// ---- sockets ---------------------------------------------------------------------

fn respond(cloud: &Cloud, mut rq: tiny_http::Request) {
    let method = rq.method().to_string().to_ascii_uppercase();
    let url = rq.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = rq
        .headers()
        .iter()
        .map(|h| (h.field.to_string().to_ascii_lowercase(), h.value.to_string()))
        .collect();
    let client = headers
        .iter()
        .find(|(k, _)| k == "x-forwarded-for")
        .map(|(_, v)| v.split(',').next().unwrap_or("").trim().to_string())
        .or_else(|| rq.remote_addr().map(|a| a.ip().to_string()))
        .unwrap_or_default();
    let mut body = Vec::new();
    let _ = rq.as_reader().take(MAX_BODY + 1).read_to_end(&mut body);
    let reply = if body.len() as u64 > MAX_BODY {
        Reply::error(413, "body_too_large", "the request body is too large")
    } else {
        let req = Request { method, path, headers, body };
        catch_unwind(AssertUnwindSafe(|| cloud.handle(&req, Instant::now(), &client)))
            .unwrap_or_else(|_| Reply::error(500, "internal_error", "internal error"))
    };
    let mut response =
        tiny_http::Response::from_string(reply.body).with_status_code(tiny_http::StatusCode(reply.status));
    for (k, v) in &reply.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            response = response.with_header(h);
        }
    }
    let _ = rq.respond(response);
}

/// Serve the API on `listen` (use a loopback address; Caddy proxies to it).
pub fn serve(cloud: Arc<Cloud>, listen: &str) -> Result<(), String> {
    let server = Arc::new(tiny_http::Server::http(listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?);
    let mut threads = Vec::new();
    for _ in 0..8 {
        let (server, cloud) = (Arc::clone(&server), Arc::clone(&cloud));
        threads.push(thread::spawn(move || loop {
            match server.recv() {
                Ok(rq) => respond(&cloud, rq),
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }));
    }
    for t in threads {
        let _ = t.join();
    }
    Ok(())
}

// ---- command line ----------------------------------------------------------------

type Flags = Vec<(String, String)>;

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
    Ok(values)
}

fn flag<'a>(flags: &'a Flags, name: &str) -> Option<&'a str> {
    flags.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// `zikriyon-relay cloud-key add|list|disable|enable`
pub fn cloud_key_cmd(args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("usage: zikriyon-relay cloud-key add --owner NAME [--max-databases N] | list | disable --id ID | enable --id ID  [--config FILE]".into());
    };
    let flags = parse_flags(rest, &["config", "owner", "max-databases", "id"])?;
    let config = PathBuf::from(flag(&flags, "config").unwrap_or("relay.json"));
    let path = store_path(&config);
    match sub.as_str() {
        "add" => {
            let owner = flag(&flags, "owner").ok_or("--owner is required")?;
            let max: u32 = match flag(&flags, "max-databases") {
                Some(m) => m.parse().map_err(|_| "--max-databases must be a whole number")?,
                None => DEFAULT_MAX_DATABASES,
            };
            let secret = add_key(&config, owner, max)?;
            println!("Cloud key for {owner} (up to {max} online databases):");
            println!("  {secret}");
            println!("Shown only once. The user pastes it in the app (Settings, ZikriyonDB Cloud).");
            Ok(())
        }
        "list" => {
            let store = load_store(&path)?;
            if store.keys.is_empty() {
                println!("No cloud keys yet.");
            }
            for k in &store.keys {
                let used = store.dbs.iter().filter(|d| d.key_id == k.id && !d.deleted).count();
                println!(
                    "{}  owner={}  databases={}/{}  {}",
                    k.id, k.owner, used, k.max_databases, if k.disabled { "DISABLED" } else { "active" }
                );
            }
            Ok(())
        }
        "disable" | "enable" => {
            let id = flag(&flags, "id").ok_or("--id is required")?;
            let mut store = load_store(&path)?;
            let Some(k) = store.keys.iter_mut().find(|k| k.id == id) else {
                return Err(format!("no cloud key with id '{id}'"));
            };
            let disabled = sub == "disable";
            k.disabled = disabled;
            atomic_write(&path, &store.to_json())?;
            println!("{id} is now {}.", if disabled { "disabled" } else { "enabled" });
            Ok(())
        }
        other => Err(format!("unknown cloud-key command '{other}'")),
    }
}

/// `zikriyon-relay cloud-serve [--config FILE] [--listen 127.0.0.1:8090]`
pub fn cloud_serve_cmd(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "listen"])?;
    let config = PathBuf::from(flag(&flags, "config").unwrap_or("relay.json"));
    let listen = flag(&flags, "listen").unwrap_or("127.0.0.1:8090");
    let cloud = Arc::new(Cloud::new(&config)?);
    println!("zikriyon-cloud: API on http://{listen}/v1/cloud/ (put a TLS proxy in front)");
    serve(cloud, listen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static CALLS: AtomicUsize = AtomicUsize::new(0);

    struct Fx {
        dir: tempfile::TempDir,
        cloud: Cloud,
        config: PathBuf,
        key: String,
    }

    fn setup(max: u32) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("relay.json");
        fs::write(&config, RelayConfig::from_json(r#"{"base_domain": "phone.test"}"#).unwrap().to_json()).unwrap();
        let key = add_key(&config, "arman", max).unwrap();
        let mut cloud = Cloud::new(&config).unwrap();
        cloud.set_limits((0, 0), (0, 0));
        Fx { dir, cloud, config, key }
    }

    fn call(f: &Fx, method: &str, path: &str, key: Option<&str>, body: &str) -> (u16, Json) {
        let _ = CALLS.fetch_add(1, Ordering::SeqCst);
        let req = Request {
            method: method.into(),
            path: path.into(),
            headers: key.map(|k| vec![("authorization".to_string(), format!("Bearer {k}"))]).unwrap_or_default(),
            body: body.as_bytes().to_vec(),
        };
        let reply = f.cloud.handle(&req, Instant::now(), "10.0.0.1");
        (reply.status, serde_json::from_str(&reply.body).unwrap_or(Json::Null))
    }

    fn create(f: &Fx, key: &str, body: Json) -> (u16, Json) {
        call(f, "POST", "/v1/cloud/databases", Some(key), &body.to_string())
    }

    fn code(j: &Json) -> &str {
        j["error"]["code"].as_str().unwrap_or("")
    }

    #[test]
    fn health_is_open_and_everything_else_needs_a_key() {
        let f = setup(3);
        assert_eq!(call(&f, "GET", "/v1/cloud/health", None, "").0, 200);
        assert_eq!(call(&f, "GET", "/v1/cloud/me", None, "").0, 401);
        assert_eq!(call(&f, "GET", "/v1/cloud/me", Some("zk_cld_wrong"), "").0, 401);
        assert_eq!(call(&f, "GET", "/v1/cloud/me", Some(&f.key), "").0, 200);
        assert_eq!(call(&f, "GET", "/v1/elsewhere", Some(&f.key), "").0, 404);
    }

    #[test]
    fn creating_a_database_makes_a_tunnel_and_a_pair_link() {
        let f = setup(3);
        let (s, j) = create(&f, &f.key, json!({"name": "My Shop"}));
        assert_eq!(s, 200, "{j}");
        let sub = j["subdomain"].as_str().unwrap().to_string();
        assert_eq!(sub, "my-shop");
        assert_eq!(j["public_url"], "https://my-shop.phone.test");
        let link = j["pair_link"].as_str().unwrap();
        assert!(link.starts_with("zikriyon://link?") && link.contains("sub=my-shop") && link.contains("token=zk_tun_"), "{link}");

        let records = load_records(&f.dir.path().join("tunnels.json")).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].subdomain, "my-shop");
        assert_eq!(records[0].owner, "arman");
        assert!(!records[0].disabled);
        let raw = fs::read_to_string(f.dir.path().join("tunnels.json")).unwrap();
        let cloud_raw = fs::read_to_string(f.dir.path().join("cloud.json")).unwrap();
        assert!(!raw.contains("zk_tun_") && !cloud_raw.contains("zk_tun_") && !cloud_raw.contains(&f.key), "secrets are stored hashed only");

        let (_, list) = call(&f, "GET", "/v1/cloud/databases", Some(&f.key), "");
        assert_eq!(list["databases"].as_array().unwrap().len(), 1);
        assert!(!list.to_string().contains("zk_tun_"), "tokens are never listed");
        let (_, me) = call(&f, "GET", "/v1/cloud/me", Some(&f.key), "");
        assert_eq!((me["databases"].clone(), me["max_databases"].clone()), (json!(1), json!(3)));
    }

    #[test]
    fn limits_and_names_are_enforced() {
        let f = setup(2);
        assert_eq!(create(&f, &f.key, json!({"name": "One", "slug": "shop-one"})).0, 200);
        let (s, j) = create(&f, &f.key, json!({"name": "Two", "slug": "shop-one"}));
        assert_eq!((s, code(&j)), (409, "subdomain_taken"));
        assert_eq!(create(&f, &f.key, json!({"name": "Two", "slug": "shop-two"})).0, 200);
        let (s, j) = create(&f, &f.key, json!({"name": "Three"}));
        assert_eq!((s, code(&j)), (403, "limit_reached"));

        let g = setup(5);
        for (body, status, c) in [
            (json!({"name": ""}), 400, "bad_request"),
            (json!({"name": "x".repeat(61)}), 400, "bad_request"),
            (json!({"name": "ok", "slug": "AB"}), 400, "invalid_slug"),
            (json!({"name": "ok", "slug": "has space"}), 400, "invalid_slug"),
            (json!({"name": "ok", "slug": "admin"}), 409, "subdomain_taken"),
        ] {
            let (s, j) = create(&g, &g.key, body.clone());
            assert_eq!((s, code(&j)), (status, c), "{body}");
        }
        assert_eq!(call(&g, "POST", "/v1/cloud/databases", Some(&g.key), "not json").0, 400);
        // a name with no usable letters still gets a valid address
        let (s, j) = create(&g, &g.key, json!({"name": "!!"}));
        assert_eq!(s, 200, "{j}");
        assert!(valid_subdomain(j["subdomain"].as_str().unwrap()));
        // the same name twice gets different addresses
        let a = create(&g, &g.key, json!({"name": "Café"})).1;
        let b = create(&g, &g.key, json!({"name": "Café"})).1;
        assert_ne!(a["subdomain"], b["subdomain"]);
    }

    #[test]
    fn users_cannot_touch_each_others_databases() {
        let f = setup(3);
        let other = add_key(&f.config, "someone-else", 3).unwrap();
        let (_, mine) = create(&f, &f.key, json!({"name": "Mine"}));
        let id = mine["id"].as_str().unwrap().to_string();
        let path = format!("/v1/cloud/databases/{id}");
        assert_eq!(call(&f, "POST", &format!("{path}/rotate"), Some(&other), "").0, 404);
        assert_eq!(call(&f, "DELETE", &path, Some(&other), "").0, 404);
        let (_, theirs) = call(&f, "GET", "/v1/cloud/databases", Some(&other), "");
        assert_eq!(theirs["databases"].as_array().unwrap().len(), 0);
        assert_eq!(call(&f, "POST", &format!("{path}/rotate"), Some(&f.key), "").0, 200);
    }

    #[test]
    fn rotating_replaces_the_token_and_deleting_disables_the_tunnel() {
        let f = setup(3);
        let (_, db) = create(&f, &f.key, json!({"name": "Shop", "slug": "myshop"}));
        let id = db["id"].as_str().unwrap().to_string();
        let tunnels = f.dir.path().join("tunnels.json");
        let before = load_records(&tunnels).unwrap()[0].token_hash.clone();

        let (s, j) = call(&f, "POST", &format!("/v1/cloud/databases/{id}/rotate"), Some(&f.key), "");
        assert_eq!(s, 200, "{j}");
        assert!(j["pair_link"].as_str().unwrap().contains("token=zk_tun_"));
        assert_ne!(load_records(&tunnels).unwrap()[0].token_hash, before);

        let (s, _) = call(&f, "DELETE", &format!("/v1/cloud/databases/{id}"), Some(&f.key), "");
        assert_eq!(s, 200);
        assert!(load_records(&tunnels).unwrap()[0].disabled);
        let (_, list) = call(&f, "GET", "/v1/cloud/databases", Some(&f.key), "");
        assert_eq!(list["databases"].as_array().unwrap().len(), 0);
        assert_eq!(call(&f, "DELETE", &format!("/v1/cloud/databases/{id}"), Some(&f.key), "").0, 404);

        let (s, j) = create(&f, &f.key, json!({"name": "Again", "slug": "myshop"}));
        assert_eq!((s, code(&j)), (409, "subdomain_taken"), "a deleted name is not reusable");
    }

    #[test]
    fn disabled_keys_stop_working_and_the_cli_manages_keys() {
        let f = setup(3);
        let cfg = f.config.to_str().unwrap().to_string();
        let args = |list: &[&str]| list.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        cloud_key_cmd(&args(&["list", "--config", &cfg])).unwrap();
        let id = load_store(&store_path(&f.config)).unwrap().keys[0].id.clone();
        cloud_key_cmd(&args(&["disable", "--id", &id, "--config", &cfg])).unwrap();
        assert_eq!(call(&f, "GET", "/v1/cloud/me", Some(&f.key), "").0, 401);
        cloud_key_cmd(&args(&["enable", "--id", &id, "--config", &cfg])).unwrap();
        assert_eq!(call(&f, "GET", "/v1/cloud/me", Some(&f.key), "").0, 200);

        cloud_key_cmd(&args(&["add", "--owner", "Asha", "--max-databases", "2", "--config", &cfg])).unwrap();
        assert_eq!(load_store(&store_path(&f.config)).unwrap().keys.len(), 2);
        for bad in [
            args(&["add", "--config", &cfg]),
            args(&["add", "--owner", "", "--config", &cfg]),
            args(&["add", "--owner", "A", "--max-databases", "0", "--config", &cfg]),
            args(&["add", "--owner", "A", "--max-databases", "x", "--config", &cfg]),
            args(&["disable", "--id", "nope", "--config", &cfg]),
            args(&["frobnicate"]),
            args(&[]),
        ] {
            assert!(cloud_key_cmd(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn requests_are_rate_limited() {
        let mut f = setup(3);
        f.cloud.set_limits((0, 0), (1, 2));
        let codes: Vec<u16> = (0..6).map(|_| call(&f, "GET", "/v1/cloud/me", Some(&f.key), "").0).collect();
        assert_eq!(&codes[..2], &[200, 200]);
        assert!(codes.contains(&429), "{codes:?}");
    }

    #[test]
    fn slugs_are_always_valid() {
        for name in ["My Shop", "  --  ", "ü", "A", "x".repeat(200).as_str(), "Hello, World!!", "123"] {
            let s = slugify(name);
            assert!(valid_subdomain(&s), "{name:?} -> {s:?}");
        }
        assert_eq!(slugify("My Shop"), "my-shop");
    }
}
