// SPDX-License-Identifier: BUSL-1.1
//! The control plane: a small HTTP API on `127.0.0.1:8081` that lets a
//! trusted backend (the ZikriyonDB website, a billing worker, a support
//! script) create and list tunnels without shelling out to
//! `zikriyon-relay add-tunnel`.
//!
//! Every request needs `Authorization: Bearer <ZIKRIYON_MASTER_KEY>`. The
//! key is read from the environment once, at start. When it is not set the
//! control plane stays off and the relay runs exactly as before.
//!
//! ```text
//! POST /api/v1/tunnels/create   {"owner": "...", "subdomain_hint": "..."}
//! GET  /api/v1/tunnels/list
//! GET  /health
//! ```
//!
//! It speaks plain HTTP/1.1 over a `TcpListener` — no web framework, so the
//! relay keeps its small dependency set. Caddy terminates TLS in front of
//! it (`api.zikriyondb.zeaipc.in`).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};
use zdb_server::auth::{ct_eq, hex, random_bytes};
use zdb_server::pairing::valid_subdomain;

use crate::config::RESERVED;
use crate::relay::Relay;

/// Environment variable holding the shared secret for this API.
pub const MASTER_KEY_ENV: &str = "ZIKRIYON_MASTER_KEY";

/// Where the control plane listens by default (behind the reverse proxy).
pub const DEFAULT_ADDR: &str = "127.0.0.1:8081";

/// Requests larger than this are refused.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Connections that may be handled at the same time.
const MAX_CONNECTIONS: usize = 64;

/// How long a client may take to send its request.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// How many names one create call may try before giving up.
const CREATE_ATTEMPTS: usize = 10;

/// Longest subdomain the relay accepts.
const MAX_SUBDOMAIN: usize = 40;

/// Longest stem kept when a random suffix is appended (40 - `-` - 4 hex).
const MAX_STEM: usize = 35;

/// Is a master key configured? The relay only starts the control plane when
/// this is true, so a plain `zikriyon-relay serve` opens no extra port.
pub fn enabled() -> bool {
    matches!(std::env::var(MASTER_KEY_ENV), Ok(k) if !k.trim().is_empty())
}

/// Serve the control plane on `addr` until the process exits.
///
/// Returns `Ok(())` immediately (with a warning) when
/// [`MASTER_KEY_ENV`] is unset: the API is then disabled rather than open.
pub fn serve(addr: String, relay: Arc<Relay>) -> Result<(), String> {
    let key = match std::env::var(MASTER_KEY_ENV) {
        Ok(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => {
            eprintln!(
                "zikriyon-relay: {MASTER_KEY_ENV} is not set; the control plane is disabled"
            );
            return Ok(());
        }
    };
    serve_with_key(addr, relay, key)
}

/// Serve the control plane with an explicit master key.
///
/// [`serve`] uses this after reading the key from the environment; tests use
/// it to avoid touching process-wide state.
pub fn serve_with_key(
    addr: String,
    relay: Arc<Relay>,
    master_key: String,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr.as_str())
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| addr.clone());
    eprintln!("zikriyon-relay: control plane listening on {local}");

    let key = Arc::new(master_key);
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    live.fetch_sub(1, Ordering::SeqCst);
                    continue; // too busy: drop this connection
                }
                let (relay2, key2, live2) =
                    (Arc::clone(&relay), Arc::clone(&key), Arc::clone(&live));
                let spawned = thread::Builder::new()
                    .name("relay-control".into())
                    .spawn(move || {
                        handle_connection(relay2, key2.as_str(), stream);
                        live2.fetch_sub(1, Ordering::SeqCst);
                    });
                if spawned.is_err() {
                    live.fetch_sub(1, Ordering::SeqCst);
                    eprintln!("zikriyon-relay: cannot start a control plane thread");
                }
            }
            Err(e) => {
                eprintln!("zikriyon-relay: control plane accept error: {e}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// One parsed HTTP/1.1 request (headers only, plus the body as text).
struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpRequest {
    /// A header value, case-insensitively.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The path without its query string.
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
}

fn handle_connection(relay: Arc<Relay>, master_key: &str, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let request = match read_request(&mut stream) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_json(
                &mut stream,
                400,
                &json!({ "error": "bad_request", "message": e }),
            );
            return;
        }
    };
    let (status, body) = handle_request(&relay, master_key, &request);
    let _ = write_json(&mut stream, status, &body);
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return Err("the request headers are too large".into());
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("the connection closed before the request was complete".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let start = lines.next().ok_or("empty request")?;
    let mut parts = start.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_ascii_uppercase();
    let target = parts.next().ok_or("missing path")?.to_string();
    let _version = parts.next();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or("malformed header")?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }

    let want: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if want > MAX_REQUEST_BYTES {
        return Err("the request body is too large".into());
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < want {
        let n = stream.read(&mut chunk).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(want);

    Ok(HttpRequest {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Route one request. Returns the status code and the JSON body.
fn handle_request(relay: &Relay, master_key: &str, req: &HttpRequest) -> (u16, Json) {
    let path = req.path();
    if !authorized(req.header("authorization"), master_key) {
        return (
            401,
            json!({
                "error": "unauthorized",
                "message": format!("a valid `Authorization: Bearer <{MASTER_KEY_ENV}>` header is required"),
            }),
        );
    }

    match (req.method.as_str(), path) {
        ("GET", "/health") | ("GET", "/api/v1/health") => {
            (200, json!({ "status": "ok", "tunnels_online": relay.sessions_online() }))
        }
        ("POST", "/api/v1/tunnels/create") => create_tunnel(relay, &req.body),
        ("GET", "/api/v1/tunnels/list") => (200, list_tunnels(relay)),
        ("POST", "/api/v1/tunnels/list") | ("GET", "/api/v1/tunnels/create") => (
            405,
            json!({ "error": "method_not_allowed", "message": "wrong method for this endpoint" }),
        ),
        _ => (
            404,
            json!({ "error": "not_found", "message": format!("no endpoint {path}") }),
        ),
    }
}

/// Create a tunnel for `owner`, preferring `subdomain_hint`.
///
/// A taken or unusable hint falls back to `<hint>-<4 hex>`, so a caller never
/// has to invent a name itself.
fn create_tunnel(relay: &Relay, body: &str) -> (u16, Json) {
    let parsed: Json = if body.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    400,
                    json!({ "error": "invalid_json", "message": e.to_string() }),
                )
            }
        }
    };
    if !parsed.is_object() {
        return (
            400,
            json!({ "error": "invalid_body", "message": "the body must be a JSON object" }),
        );
    }
    let owner = parsed
        .get("owner")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let hint = parsed
        .get("subdomain_hint")
        .and_then(Json::as_str)
        .unwrap_or("");
    let base = sanitize_hint(hint);

    let mut last_error = String::from("no free subdomain found");
    for attempt in 0..CREATE_ATTEMPTS {
        let candidate = if attempt == 0 && valid_subdomain(&base) {
            base.clone()
        } else {
            let stem = if base.is_empty() {
                "tun".to_string()
            } else {
                truncate(&base, MAX_STEM)
            };
            let stem = if stem.is_empty() { "tun".to_string() } else { stem };
            format!("{stem}-{}", random_suffix())
        };
        if RESERVED.contains(&candidate.as_str()) {
            last_error = format!("'{candidate}' is reserved");
            continue;
        }
        match relay.add_tunnel_auto(&candidate, &owner) {
            Ok(created) => {
                return (
                    201,
                    json!({
                        "subdomain": candidate,
                        "owner": owner,
                        "token": created.token,
                        "public_url": created.public_url,
                        "pair_link": created.pair_link,
                    }),
                )
            }
            Err(e) => last_error = e,
        }
    }
    (
        409,
        json!({ "error": "tunnel_not_created", "message": last_error }),
    )
}

fn list_tunnels(relay: &Relay) -> Json {
    let tunnels: Vec<Json> = relay
        .list_records()
        .into_iter()
        .map(|r| {
            json!({
                "subdomain": r.subdomain,
                "owner": r.owner,
                "active": !r.disabled,
                "rate_per_sec": r.rate_per_sec,
            })
        })
        .collect();
    json!({
        "base_domain": relay.base_domain(),
        "tunnels": tunnels,
    })
}

/// `Authorization: Bearer <key>` with the right key.
fn authorized(header: Option<&str>, master_key: &str) -> bool {
    if master_key.is_empty() {
        return false;
    }
    let Some(value) = header else {
        return false;
    };
    let mut parts = value.split_whitespace();
    let scheme = parts.next().unwrap_or("");
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let Some(token) = parts.next() else {
        return false;
    };
    ct_eq(token.as_bytes(), master_key.as_bytes())
}

/// Lowercase `a-z`, `0-9` and `-`, at most [`MAX_SUBDOMAIN`] characters.
fn sanitize_hint(hint: &str) -> String {
    let mut out = String::new();
    for c in hint.trim().chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    truncate(out.trim_matches('-'), MAX_SUBDOMAIN)
}

fn truncate(s: &str, max: usize) -> String {
    let cut: String = s.chars().take(max).collect();
    cut.trim_end_matches('-').to_string()
}

/// Four random hex characters, such as `a1b2`.
fn random_suffix() -> String {
    match random_bytes(2) {
        Ok(b) => hex(&b),
        Err(_) => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            format!("{:04x}", nanos & 0xffff)
        }
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn write_json(stream: &mut TcpStream, status: u16, body: &Json) -> std::io::Result<()> {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    let head = format!(
        "HTTP/1.1 {status} {}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n",
        status_text(status),
        text.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(text.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load_records, Directory, RelayConfig};
    use std::path::Path;

    const KEY: &str = "test-master-key";

    fn relay_at(dir: &Path) -> Relay {
        Relay::new(
            RelayConfig::defaults("phone.test"),
            Directory::new(dir.join("tunnels.json")),
        )
    }

    fn req(method: &str, target: &str, auth: Option<&str>, body: &str) -> HttpRequest {
        let mut headers = vec![("host".to_string(), "api.zikriyondb.test".to_string())];
        if let Some(a) = auth {
            headers.push(("authorization".to_string(), a.to_string()));
        }
        if !body.is_empty() {
            headers.push(("content-length".to_string(), body.len().to_string()));
        }
        HttpRequest {
            method: method.to_string(),
            target: target.to_string(),
            headers,
            body: body.to_string(),
        }
    }

    fn bearer(key: &str) -> String {
        format!("Bearer {key}")
    }

    #[test]
    fn test_auth_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_at(dir.path());
        let body = r#"{"owner": "arman", "subdomain_hint": "myshop"}"#;

        let (status, json) = handle_request(&relay, KEY, &req("POST", "/api/v1/tunnels/create", None, body));
        assert_eq!(status, 401, "no header at all");
        assert_eq!(json["error"], "unauthorized");

        let (status, _) = handle_request(&relay, KEY, &req("GET", "/api/v1/tunnels/list", Some("Bearer wrong-key"), ""));
        assert_eq!(status, 401, "wrong key");

        let (status, _) = handle_request(&relay, KEY, &req("GET", "/api/v1/tunnels/list", Some(KEY), ""));
        assert_eq!(status, 401, "no Bearer scheme");

        let (status, _) = handle_request(&relay, "", &req("GET", "/api/v1/tunnels/list", Some("Bearer "), ""));
        assert_eq!(status, 401, "an empty configured key never matches");

        assert!(load_records(&dir.path().join("tunnels.json")).unwrap().is_empty(), "nothing was created");
    }

    #[test]
    fn test_create_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_at(dir.path());
        let body = r#"{"owner": "arman", "subdomain_hint": "myshop"}"#;

        let (status, json) = handle_request(&relay, KEY, &req("POST", "/api/v1/tunnels/create", Some(bearer(KEY).as_str()), body));
        assert_eq!(status, 201, "{json}");
        assert_eq!(json["subdomain"], "myshop");
        assert_eq!(json["owner"], "arman");
        assert_eq!(json["public_url"], "https://myshop.phone.test");
        let token = json["token"].as_str().unwrap();
        assert!(token.starts_with("zk_tun_"), "{token}");
        let link = json["pair_link"].as_str().unwrap();
        assert!(link.starts_with("zikriyon://link?"), "{link}");
        assert!(link.contains("sub=myshop"), "{link}");
        assert!(link.contains(&format!("token={token}")), "{link}");

        let records = load_records(&dir.path().join("tunnels.json")).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].subdomain, "myshop");
        assert_eq!(records[0].owner, "arman");
        assert!(!records[0].disabled);
        assert_eq!(records[0].token_hash, zdb_server::auth::hash_key(token), "only the hash is stored");
        assert_eq!(relay.list_records().len(), 1, "the live directory sees it too");

        // The same hint again must not clash: it gets a random suffix.
        let (status, json) = handle_request(&relay, KEY, &req("POST", "/api/v1/tunnels/create", Some(bearer(KEY).as_str()), body));
        assert_eq!(status, 201, "{json}");
        let second = json["subdomain"].as_str().unwrap();
        assert_ne!(second, "myshop");
        assert!(second.starts_with("myshop-"), "{second}");
        assert!(valid_subdomain(second), "{second}");
        assert_eq!(load_records(&dir.path().join("tunnels.json")).unwrap().len(), 2);

        // A reserved name falls back to a suffix as well.
        let (status, json) = handle_request(&relay, KEY, &req("POST", "/api/v1/tunnels/create", Some(bearer(KEY).as_str()), r#"{"owner": "x", "subdomain_hint": "admin"}"#));
        assert_eq!(status, 201, "{json}");
        let third = json["subdomain"].as_str().unwrap();
        assert!(third.starts_with("admin-"), "{third}");

        // A missing hint still produces a usable name.
        let (status, json) = handle_request(&relay, KEY, &req("POST", "/api/v1/tunnels/create", Some(bearer(KEY).as_str()), r#"{"owner": "x"}"#));
        assert_eq!(status, 201, "{json}");
        assert!(valid_subdomain(json["subdomain"].as_str().unwrap()));

        // Nonsense is rejected.
        let (status, _) = handle_request(&relay, KEY, &req("POST", "/api/v1/tunnels/create", Some(bearer(KEY).as_str()), "not json"));
        assert_eq!(status, 400);
    }

    #[test]
    fn test_list_tunnels() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_at(dir.path());

        let (status, json) = handle_request(&relay, KEY, &req("GET", "/api/v1/tunnels/list", Some(bearer(KEY).as_str()), ""));
        assert_eq!(status, 200);
        assert_eq!(json["tunnels"].as_array().unwrap().len(), 0, "empty to start with");
        assert_eq!(json["base_domain"], "phone.test");

        relay.add_tunnel_auto("myshop", "arman").unwrap();
        relay.add_tunnel_auto("beta-2", "zoya").unwrap();

        let (status, json) = handle_request(&relay, KEY, &req("GET", "/api/v1/tunnels/list", Some(bearer(KEY).as_str()), ""));
        assert_eq!(status, 200);
        let tunnels = json["tunnels"].as_array().unwrap();
        assert_eq!(tunnels.len(), 2);
        assert_eq!(tunnels[0]["subdomain"], "myshop");
        assert_eq!(tunnels[0]["owner"], "arman");
        assert_eq!(tunnels[0]["active"], true);
        assert_eq!(tunnels[1]["subdomain"], "beta-2");

        // A disabled tunnel reports itself as inactive.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let path = dir.path().join("tunnels.json");
        let mut records = load_records(&path).unwrap();
        records[1].disabled = true;
        crate::config::save_records(&path, &records).unwrap();
        let (status, json) = handle_request(&relay, KEY, &req("GET", "/api/v1/tunnels/list", Some(bearer(KEY).as_str()), ""));
        assert_eq!(status, 200);
        assert_eq!(json["tunnels"][1]["active"], false);
    }

    #[test]
    fn routing_and_helpers() {
        let dir = tempfile::tempdir().unwrap();
        let relay = relay_at(dir.path());
        let auth = bearer(KEY);

        let (status, _) = handle_request(&relay, KEY, &req("GET", "/health", Some(auth.as_str()), ""));
        assert_eq!(status, 200, "health needs the key but exists");
        let (status, _) = handle_request(&relay, KEY, &req("GET", "/api/v1/nowhere", Some(auth.as_str()), ""));
        assert_eq!(status, 404);
        let (status, _) = handle_request(&relay, KEY, &req("GET", "/api/v1/tunnels/create", Some(auth.as_str()), ""));
        assert_eq!(status, 405);

        assert_eq!(sanitize_hint("My Shop!"), "my-shop");
        assert_eq!(sanitize_hint("--a__b--"), "a-b");
        assert_eq!(sanitize_hint(""), "");
        assert_eq!(truncate(&"a".repeat(50), MAX_STEM).len(), MAX_STEM);
        assert_eq!(random_suffix().len(), 4);
        assert!(!authorized(Some("Bearer "), KEY));
        assert!(authorized(Some("bearer test-master-key"), KEY), "the scheme is case-insensitive");
    }

    #[test]
    fn http_roundtrip_over_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(relay_at(dir.path()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let key = KEY.to_string();
        let server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_connection(relay, &key, stream);
            }
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let body = r#"{"owner": "arman", "subdomain_hint": "socket"}"#;
        write!(
            client,
            "POST /api/v1/tunnels/create HTTP/1.1\r\nHost: api.test\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut raw = String::new();
        client.read_to_string(&mut raw).unwrap();
        server.join().unwrap();

        assert!(raw.starts_with("HTTP/1.1 201 Created"), "{raw}");
        assert!(raw.contains("\"subdomain\":\"socket\""), "{raw}");
        assert!(raw.contains("\"token\":\"zk_tun_"), "{raw}");
    }
}
