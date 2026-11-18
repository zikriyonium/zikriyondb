// SPDX-License-Identifier: BUSL-1.1
//! The relay core: routing public requests to tunnels, and serving tunnel
//! connections. Everything here works on plain structs and `TcpStream`s, so
//! it is tested without a web server.

use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use zdb_server::auth::{ct_eq, generate_key, hash_key};
use zdb_server::pairing::{format_link, valid_subdomain, TunnelSettings};
use zdb_server::ratelimit::RateLimiter;
use zdb_server::routes::{Reply, Request};
use zdb_server::tunnel_proto::{
    decode_hello, decode_response, encode_hello_err, encode_hello_ok, is_timeout, read_frame,
    read_frame_max, write_frame, Frame, FrameType, TunnelRequest, TunnelResponse, MAX_HELLO_BYTES,
};

use crate::config::{Directory, RelayConfig, TunnelRecord, RESERVED};
use crate::sessions::{ForwardError, Session, Sessions};

const MAX_PENDING_HANDSHAKES: usize = 256;
const IDLE_LIMIT: Duration = Duration::from_secs(60);

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "host",
];

fn relay_error(status: u16, code: &'static str, message: &str) -> Reply {
    let mut r = Reply::error(status, code, message);
    // Errors made by the relay itself must be readable by browser JavaScript.
    r.headers
        .push(("Access-Control-Allow-Origin".into(), "*".into()));
    r.headers.push(("Cache-Control".into(), "no-store".into()));
    r
}

struct HandshakeSlot<'a>(&'a AtomicUsize);

impl<'a> HandshakeSlot<'a> {
    fn acquire(counter: &'a AtomicUsize) -> Option<Self> {
        if counter.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_HANDSHAKES {
            counter.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(HandshakeSlot(counter))
        }
    }
}

impl Drop for HandshakeSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The relay.
pub struct Relay {
    cfg: RelayConfig,
    directory: Directory,
    sessions: Sessions,
    limiter: Mutex<RateLimiter>,
    handshakes: AtomicUsize,
}

impl Relay {
    /// Build a relay from its settings and tunnel directory.
    pub fn new(cfg: RelayConfig, directory: Directory) -> Relay {
        Relay {
            cfg,
            directory,
            sessions: Sessions::new(),
            limiter: Mutex::new(RateLimiter::new()),
            handshakes: AtomicUsize::new(0),
        }
    }

    /// The relay's settings.
    pub fn config(&self) -> &RelayConfig {
        &self.cfg
    }

    /// Number of devices currently connected.
    pub fn sessions_online(&self) -> usize {
        self.sessions.count()
    }

    /// Disconnect everyone (shutdown).
    pub fn close_all_sessions(&self) {
        self.sessions.close_all();
    }

    /// The public address of a device.
    pub fn public_url(&self, subdomain: &str) -> String {
        format!("{}://{}.{}", self.cfg.scheme, subdomain, self.cfg.base_domain)
    }

    /// The domain devices live under (`abc.<base_domain>`).
    pub fn base_domain(&self) -> String {
        self.cfg.base_domain.clone()
    }

    /// Every registered device, read through the tunnel directory (so a
    /// change made by another process shows up without a restart).
    pub fn list_records(&self) -> Vec<TunnelRecord> {
        self.directory.list_all()
    }

    /// Create a tunnel the way `zikriyon-relay add-tunnel` does: validate the
    /// name, mint a token, store only its hash, and hand back the pairing
    /// link. The token itself is never written to disk and cannot be
    /// recovered later.
    pub fn add_tunnel_auto(&self, subdomain: &str, owner: &str) -> Result<CreatedTunnel, String> {
        if subdomain.len() < 3 || subdomain.len() > 40 {
            return Err("subdomain must be 3-40 chars".into());
        }
        if !subdomain
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err("invalid subdomain".into());
        }
        // The same rule the directory and the CLI apply, so a name accepted
        // here can always be read back from `tunnels.json`.
        if !valid_subdomain(subdomain) {
            return Err(format!(
                "'{subdomain}' is not a valid name (3-40 chars: a-z, 0-9, -, not starting or ending with -)"
            ));
        }
        if RESERVED.contains(&subdomain) {
            return Err(format!("'{subdomain}' is reserved"));
        }

        let token = generate_key("tun")?;
        let record = TunnelRecord {
            subdomain: subdomain.to_string(),
            token_hash: hash_key(&token),
            owner: owner.to_string(),
            rate_per_sec: 100,
            burst: 200,
            disabled: false,
        };
        self.directory.add_record(record)?;

        let public_url = self.public_url(subdomain);
        let pair_link = format_link(&TunnelSettings {
            relay: self.cfg.tunnel_public_addr.clone(),
            subdomain: subdomain.to_string(),
            token: token.clone(),
        });
        Ok(CreatedTunnel {
            token,
            pair_link,
            public_url,
        })
    }

    /// `abc.phone.zeaipc.in.net[:port]` gives `abc`.
    fn subdomain_of(&self, host: Option<&str>) -> Option<String> {
        let host = host?;
        let host = match host.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => host,
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let sub = host.strip_suffix(&format!(".{}", self.cfg.base_domain))?;
        valid_subdomain(sub).then(|| sub.to_string())
    }

    fn client_ip(req: &Request, peer: Option<IpAddr>) -> String {
        let forwarded = req
            .header("x-forwarded-for")
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match peer {
            // Only a proxy on this machine (Caddy/nginx) may tell us the real address.
            Some(p) if p.is_loopback() => forwarded.map_or_else(|| p.to_string(), str::to_string),
            Some(p) => p.to_string(),
            None => "unknown".to_string(),
        }
    }

    /// Answer a request for `/__relay/...` (health and the TLS "ask" hook).
    pub fn handle_internal(&self, path: &str, query: &str, peer: Option<IpAddr>) -> Option<Reply> {
        match path {
            "/__relay/health" => Some(Reply::json(
                200,
                json!({ "status": "ok", "tunnels_online": self.sessions_online() }),
            )),
            // Caddy's on-demand TLS asks here before it requests a certificate.
            "/__relay/tls-allowed" => {
                if !peer.is_some_and(|p| p.is_loopback()) {
                    return Some(relay_error(403, "forbidden", "local use only"));
                }
                let domain = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("domain="))
                    .unwrap_or("");
                let known = self
                    .subdomain_of(Some(domain))
                    .and_then(|s| self.directory.lookup(&s))
                    .is_some_and(|r| !r.disabled);
                Some(if known {
                    Reply::json(200, json!({ "allowed": true }))
                } else {
                    relay_error(404, "unknown_tunnel", "no such tunnel")
                })
            }
            _ => None,
        }
    }

    /// Forward one public request to the device it is addressed to.
    pub fn handle_public(&self, req: &Request, peer: Option<IpAddr>, now: Instant) -> Reply {
        if req.body.len() > self.cfg.max_body_bytes {
            return relay_error(413, "body_too_large", "the request body is too large");
        }
        let Some(sub) = self.subdomain_of(req.header("host")) else {
            return relay_error(404, "unknown_host", "this host is not served by the relay");
        };
        let Some(record) = self.directory.lookup(&sub).filter(|r| !r.disabled) else {
            return relay_error(404, "unknown_tunnel", "no such tunnel");
        };
        let limited = self
            .limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(&sub, record.rate_per_sec, record.burst, now);
        if let Err(wait) = limited {
            let mut r = relay_error(429, "rate_limited", "too many requests");
            let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
            r.headers.push(("Retry-After".into(), secs.to_string()));
            return r;
        }
        let Some(session) = self.sessions.get(&sub) else {
            return relay_error(502, "phone_offline", "the device behind this address is offline");
        };

        let mut headers: Vec<(String, String)> = req
            .headers
            .iter()
            .filter(|(k, _)| !HOP_BY_HOP.contains(&k.as_str()) && !k.starts_with("x-forwarded-"))
            .cloned()
            .collect();
        headers.push(("x-forwarded-for".into(), Self::client_ip(req, peer)));
        headers.push(("x-forwarded-proto".into(), self.cfg.scheme.clone()));
        let tunneled = TunnelRequest {
            method: req.method.clone(),
            path: req.path.clone(),
            headers,
            body: req.body.clone(),
        };

        match session.forward(&tunneled, Duration::from_secs(self.cfg.request_timeout_secs)) {
            Ok(resp) => to_reply(resp),
            Err(ForwardError::Offline) => {
                relay_error(502, "phone_offline", "the device behind this address is offline")
            }
            Err(ForwardError::Timeout) => {
                relay_error(504, "phone_timeout", "the device did not answer in time")
            }
            Err(ForwardError::Busy) => {
                relay_error(503, "too_busy", "the device is handling too many requests")
            }
            Err(ForwardError::TooLarge) => {
                relay_error(413, "body_too_large", "the request is too large to forward")
            }
        }
    }

    /// Serve one device connection: handshake, then forward responses until
    /// the connection ends. Blocks, so run it on its own thread.
    pub fn serve_tunnel(&self, mut stream: TcpStream) {
        let Some(slot) = HandshakeSlot::acquire(&self.handshakes) else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        let hello = match read_frame_max(&mut stream, MAX_HELLO_BYTES) {
            Ok(Some(f)) if f.kind == FrameType::Hello => f,
            _ => return,
        };
        let refuse = |stream: &mut TcpStream, msg: &str, fatal: bool| {
            let _ = write_frame(
                stream,
                &Frame {
                    kind: FrameType::HelloErr,
                    id: 0,
                    payload: encode_hello_err(msg, fatal),
                },
            );
        };
        let (sub, token) = match decode_hello(&hello.payload) {
            Ok(x) => x,
            Err(m) => {
                refuse(&mut stream, &m, true);
                return;
            }
        };

        let given = hash_key(&token);
        let authorized = valid_subdomain(&sub)
            && self
                .directory
                .lookup(&sub)
                .is_some_and(|r| !r.disabled && ct_eq(r.token_hash.as_bytes(), given.as_bytes()));
        if !authorized {
            // The same answer for "no such tunnel" and "wrong token".
            thread::sleep(Duration::from_millis(300));
            refuse(&mut stream, "invalid subdomain or token", true);
            return;
        }
        if self.sessions.count() >= self.cfg.max_connected_tunnels {
            refuse(&mut stream, "the relay is at capacity, try again later", false);
            return;
        }

        let session = match Session::new(
            self.sessions.next_session_id(),
            sub.clone(),
            &stream,
            self.cfg.max_inflight_per_tunnel,
        ) {
            Ok(s) => Arc::new(s),
            Err(_) => return,
        };
        let ok = Frame {
            kind: FrameType::HelloOk,
            id: 0,
            payload: encode_hello_ok(&self.public_url(&sub)),
        };
        if session.send_frame(&ok).is_err() {
            return;
        }
        drop(slot);

        if let Some(old) = self.sessions.insert(Arc::clone(&session)) {
            old.close(); // a reconnecting device replaces its stale connection
        }
        if self.cfg.access_log {
            eprintln!("zikriyon-relay: '{sub}' connected");
        }
        self.read_loop(&session, &mut stream);
        session.close();
        self.sessions.remove_if(&sub, session.id);
        if self.cfg.access_log {
            eprintln!("zikriyon-relay: '{sub}' disconnected");
        }
    }

    fn read_loop(&self, session: &Arc<Session>, stream: &mut TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        let mut last = Instant::now();
        loop {
            if session.is_closed() {
                return;
            }
            match read_frame(stream) {
                Ok(Some(f)) => {
                    last = Instant::now();
                    match f.kind {
                        FrameType::Response => match decode_response(&f.payload) {
                            Ok(r) => session.deliver(f.id, r),
                            Err(_) => session.deliver(
                                f.id,
                                TunnelResponse {
                                    status: 502,
                                    headers: vec![],
                                    body: br#"{"error":{"code":"bad_gateway","message":"the device sent an invalid response"}}"#.to_vec(),
                                },
                            ),
                        },
                        FrameType::Ping => {
                            let pong = Frame {
                                kind: FrameType::Pong,
                                id: f.id,
                                payload: Vec::new(),
                            };
                            if session.send_frame(&pong).is_err() {
                                return;
                            }
                        }
                        FrameType::Pong => {}
                        _ => return,
                    }
                }
                Ok(None) => return,
                Err(e) if is_timeout(&e) => {
                    if last.elapsed() > IDLE_LIMIT {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }
}

/// A tunnel that was just created. `token` is shown once and never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedTunnel {
    /// The secret tunnel token (`zk_tun_...`).
    pub token: String,
    /// A `zikriyon://link?...` URI the device can import.
    pub pair_link: String,
    /// The public address, such as `https://myshop.phone.test`.
    pub public_url: String,
}

fn to_reply(resp: TunnelResponse) -> Reply {
    Reply {
        status: resp.status,
        body: String::from_utf8_lossy(&resp.body).into_owned(),
        headers: resp
            .headers
            .into_iter()
            .filter(|(k, _)| !HOP_BY_HOP.contains(&k.to_ascii_lowercase().as_str()))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{save_records, TunnelRecord};
    use zdb_server::auth::hash_key;

    fn relay_with(records: &[TunnelRecord], tweak: impl FnOnce(&mut RelayConfig)) -> (tempfile::TempDir, Relay) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnels.json");
        save_records(&path, records).unwrap();
        let mut cfg = RelayConfig::defaults("phone.test");
        tweak(&mut cfg);
        (dir, Relay::new(cfg, Directory::new(path)))
    }

    fn rec(sub: &str, rate: u32) -> TunnelRecord {
        TunnelRecord {
            subdomain: sub.into(),
            token_hash: hash_key("tok"),
            owner: String::new(),
            rate_per_sec: rate,
            burst: rate,
            disabled: false,
        }
    }

    fn request(host: Option<&str>, body: usize) -> Request {
        Request {
            method: "POST".into(),
            path: "/v1/query".into(),
            headers: host.map(|h| vec![("host".to_string(), h.to_string())]).unwrap_or_default(),
            body: vec![b'x'; body],
        }
    }

    fn code(r: &Reply) -> String {
        serde_json::from_str::<serde_json::Value>(&r.body).unwrap()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    #[test]
    fn host_names_map_to_subdomains() {
        let (_d, relay) = relay_with(&[], |_| {});
        let sub = |h: &str| relay.subdomain_of(Some(h));
        assert_eq!(sub("abc.phone.test"), Some("abc".into()));
        assert_eq!(sub("ABC.Phone.Test:8080"), Some("abc".into()));
        assert_eq!(sub("abc.phone.test."), Some("abc".into()));
        assert_eq!(sub("a.b.phone.test"), None, "nested names are not tunnels");
        assert_eq!(sub("phone.test"), None);
        assert_eq!(sub("abc.other.test"), None);
        assert_eq!(sub("ab.phone.test"), None, "too short to be valid");
        assert_eq!(relay.subdomain_of(None), None);
        assert_eq!(relay.public_url("abc"), "https://abc.phone.test");
    }

    #[test]
    fn unroutable_requests_get_clear_errors() {
        let (_d, relay) = relay_with(&[rec("known", 0)], |c| c.max_body_bytes = 1024);
        let now = Instant::now();
        let r = relay.handle_public(&request(Some("evil.example.com"), 0), None, now);
        assert_eq!((r.status, code(&r).as_str()), (404, "unknown_host"));
        let r = relay.handle_public(&request(Some("ghost.phone.test"), 0), None, now);
        assert_eq!((r.status, code(&r).as_str()), (404, "unknown_tunnel"));
        let r = relay.handle_public(&request(Some("known.phone.test"), 0), None, now);
        assert_eq!((r.status, code(&r).as_str()), (502, "phone_offline"));
        assert!(r.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "*"));
        let r = relay.handle_public(&request(Some("known.phone.test"), 2000), None, now);
        assert_eq!((r.status, code(&r).as_str()), (413, "body_too_large"));
        let r = relay.handle_public(&request(None, 0), None, now);
        assert_eq!(r.status, 404);
    }

    #[test]
    fn disabled_tunnels_are_invisible() {
        let mut disabled = rec("known", 0);
        disabled.disabled = true;
        let (_d, relay) = relay_with(&[disabled], |_| {});
        let r = relay.handle_public(&request(Some("known.phone.test"), 0), None, Instant::now());
        assert_eq!(code(&r), "unknown_tunnel");
    }

    #[test]
    fn per_tunnel_rate_limit() {
        let (_d, relay) = relay_with(&[rec("known", 1)], |_| {});
        let now = Instant::now();
        let req = request(Some("known.phone.test"), 0);
        assert_eq!(relay.handle_public(&req, None, now).status, 502, "first request is allowed through");
        let r = relay.handle_public(&req, None, now);
        assert_eq!(r.status, 429);
        assert!(r.headers.iter().any(|(k, _)| k == "Retry-After"));
        assert_eq!(relay.handle_public(&req, None, now + Duration::from_secs(2)).status, 502);
    }

    #[test]
    fn client_address_is_only_trusted_from_a_local_proxy() {
        let mut req = request(Some("a.phone.test"), 0);
        req.headers.push(("x-forwarded-for".into(), "203.0.113.9, 10.0.0.1".into()));
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let remote: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(Relay::client_ip(&req, Some(local)), "203.0.113.9");
        assert_eq!(Relay::client_ip(&req, Some(remote)), "198.51.100.7", "spoofed header ignored");
        assert_eq!(Relay::client_ip(&req, None), "unknown");
    }

    #[test]
    fn internal_endpoints() {
        let (_d, relay) = relay_with(&[rec("known", 0)], |_| {});
        let local: Option<IpAddr> = Some("127.0.0.1".parse().unwrap());
        let remote: Option<IpAddr> = Some("198.51.100.7".parse().unwrap());

        let r = relay.handle_internal("/__relay/health", "", remote).unwrap();
        assert_eq!(r.status, 200);
        assert!(relay.handle_internal("/v1/query", "", local).is_none());

        let ask = |q: &str, peer| relay.handle_internal("/__relay/tls-allowed", q, peer).unwrap().status;
        assert_eq!(ask("domain=known.phone.test", local), 200);
        assert_eq!(ask("domain=ghost.phone.test", local), 404);
        assert_eq!(ask("domain=known.evil.com", local), 404);
        assert_eq!(ask("domain=known.phone.test", remote), 403, "certificate hook is local only");
        assert_eq!(ask("", local), 404);
    }

    #[test]
    fn add_tunnel_auto_saves_and_lists() {
        let (dir, relay) = relay_with(&[], |_| {});
        assert_eq!(relay.base_domain(), "phone.test");
        assert!(relay.list_records().is_empty());

        let created = relay.add_tunnel_auto("myshop", "arman").unwrap();
        assert!(created.token.starts_with("zk_tun_"), "{}", created.token);
        assert_eq!(created.public_url, "https://myshop.phone.test");
        assert!(created.pair_link.starts_with("zikriyon://link?"), "{}", created.pair_link);
        assert!(created.pair_link.contains("sub=myshop"), "{}", created.pair_link);

        let records = relay.list_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].subdomain, "myshop");
        assert_eq!(records[0].owner, "arman");
        assert_eq!(records[0].token_hash, hash_key(&created.token), "only the hash is stored");
        assert!(!records[0].disabled);

        // The write reached the file, so another process sees it.
        let saved = crate::config::load_records(&dir.path().join("tunnels.json")).unwrap();
        assert_eq!(saved, records);

        // A second call for the same name is refused, and nothing is lost.
        assert!(relay.add_tunnel_auto("myshop", "zoya").unwrap_err().contains("taken"));
        assert_eq!(relay.list_records().len(), 1);
    }

    #[test]
    fn add_tunnel_auto_rejects_bad_names() {
        let (_d, relay) = relay_with(&[], |_| {});
        let bad = |s: &str| relay.add_tunnel_auto(s, "").unwrap_err();
        assert!(bad("ab").contains("3-40"));
        assert!(bad(&"a".repeat(41)).contains("3-40"));
        assert!(bad("My Shop").contains("invalid"));
        assert!(bad("-lead").contains("invalid") || bad("-lead").contains("valid name"));
        assert!(bad("admin").contains("reserved"));
        assert!(relay.list_records().is_empty(), "nothing was written");
    }
}