// SPDX-License-Identifier: BUSL-1.1
//! End-to-end: a real relay, a real tunnel client and a real database,
//! all talking over localhost sockets.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use zdb_engine::Database;
use zdb_relay::config::{save_records, RelayConfig, TunnelRecord};
use zdb_relay::server::{start, RelayHandle};
use zdb_server::auth::{generate_key, hash_key};
use zdb_server::config::{ApiKey, Config, Permissions};
use zdb_server::pairing::TunnelSettings;
use zdb_server::routes::App;
use zdb_server::tunnel_client;
use zdb_server::tunnel_proto::{
    decode_hello_ok, encode_hello, read_frame, write_frame, Frame, FrameType,
};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Env {
    _dir: tempfile::TempDir,
    relay: RelayHandle,
    public: String,
    tunnel: String,
}

fn start_relay(tunnels: &[(&str, &str)], tweak: impl FnOnce(&mut RelayConfig)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let (pp, tp) = (free_port(), free_port());
    let mut cfg = RelayConfig::defaults("phone.test");
    cfg.public_listen = format!("127.0.0.1:{pp}");
    cfg.tunnel_listen = format!("127.0.0.1:{tp}");
    cfg.workers = 8;
    tweak(&mut cfg);
    let records: Vec<TunnelRecord> = tunnels
        .iter()
        .map(|(sub, token)| TunnelRecord {
            subdomain: sub.to_string(),
            token_hash: hash_key(token),
            owner: String::new(),
            rate_per_sec: 0,
            burst: 0,
            disabled: false,
        })
        .collect();
    let path = dir.path().join("tunnels.json");
    save_records(&path, &records).unwrap();
    let relay = start(cfg, path).unwrap();
    Env {
        _dir: dir,
        relay,
        public: format!("127.0.0.1:{pp}"),
        tunnel: format!("127.0.0.1:{tp}"),
    }
}

fn phone_app(dir: &Path, admin: &str) -> Arc<App> {
    let db = Database::create(dir.join("phone.zdb")).unwrap();
    let cfg = Config::with_keys(vec![ApiKey {
        name: "admin".into(),
        hash: hash_key(admin),
        permissions: Permissions::Admin,
        rate_per_sec: 0,
        burst: 0,
    }]);
    Arc::new(App::new(cfg, db))
}

fn settings(env: &Env, sub: &str, token: &str) -> TunnelSettings {
    TunnelSettings {
        relay: env.tunnel.clone(),
        subdomain: sub.into(),
        token: token.into(),
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

fn http(addr: &str, host: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap();
    (status, body.to_string())
}

fn query(env: &Env, host: &str, admin: &str, sql: &str) -> (u16, Json) {
    let auth = format!("Bearer {admin}");
    let body = json!({ "sql": sql }).to_string();
    let (s, b) = http(&env.public, host, "POST", "/v1/query", &[("Authorization", auth.as_str())], &body);
    (s, serde_json::from_str(&b).unwrap_or(Json::Null))
}

/// Connect a raw socket as a device and complete the handshake.
fn raw_device(env: &Env, sub: &str, token: &str) -> TcpStream {
    let mut c = TcpStream::connect(&env.tunnel).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write_frame(&mut c, &Frame { kind: FrameType::Hello, id: 0, payload: encode_hello(sub, token) }).unwrap();
    let reply = read_frame(&mut c).unwrap().unwrap();
    assert_eq!(reply.kind, FrameType::HelloOk, "handshake should succeed");
    c
}

#[test]
fn a_request_travels_through_the_tunnel_and_back() {
    let env = start_relay(&[("demo", "tun-secret")], |_| {});
    let dir = tempfile::tempdir().unwrap();
    let admin = generate_key("sec").unwrap();
    let client = tunnel_client::spawn(phone_app(dir.path(), &admin), settings(&env, "demo", "tun-secret")).unwrap();
    wait_until("the device to connect", || env.relay.sessions_online() == 1);

    let host = "demo.phone.test";
    let (s, body) = http(&env.public, host, "GET", "/v1/health", &[], "");
    assert_eq!(s, 200);
    assert!(body.contains("\"ok\""));

    let (s, _) = query(&env, host, "wrong-key", "SELECT 1");
    assert_eq!(s, 401, "the device still checks API keys");

    let (s, j) = query(&env, host, &admin, "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT)");
    assert_eq!(s, 200, "{j}");
    let (s, _) = query(&env, host, &admin, "INSERT INTO notes VALUES (1, 'hello through the tunnel')");
    assert_eq!(s, 200);
    let (s, j) = query(&env, host, &admin, "SELECT body FROM notes WHERE id = 1");
    assert_eq!(s, 200);
    assert_eq!(j["rows"], json!([["hello through the tunnel"]]));

    // CORS preflight is answered by the device itself.
    let (s, _) = http(&env.public, host, "OPTIONS", "/v1/query", &[("Origin", "https://site.example")], "");
    assert_eq!(s, 204);

    client.shutdown();
    env.relay.shutdown();
}

#[test]
fn unknown_and_offline_addresses_get_clear_errors() {
    let env = start_relay(&[("demo", "tun-secret")], |_| {});
    let (s, b) = http(&env.public, "demo.phone.test", "GET", "/v1/health", &[], "");
    assert_eq!(s, 502, "registered but not connected: {b}");
    assert!(b.contains("phone_offline"));
    let (s, b) = http(&env.public, "ghost.phone.test", "GET", "/v1/health", &[], "");
    assert_eq!((s, b.contains("unknown_tunnel")), (404, true));
    let (s, b) = http(&env.public, "evil.example.com", "GET", "/v1/health", &[], "");
    assert_eq!((s, b.contains("unknown_host")), (404, true));
    let (s, b) = http(&env.public, "x", "GET", "/__relay/health", &[], "");
    assert_eq!((s, b.contains("tunnels_online")), (200, true));
    env.relay.shutdown();
}

#[test]
fn a_wrong_token_is_refused_and_the_client_gives_up() {
    let env = start_relay(&[("demo", "tun-secret")], |_| {});
    let dir = tempfile::tempdir().unwrap();
    let client = tunnel_client::spawn(phone_app(dir.path(), "k"), settings(&env, "demo", "WRONG")).unwrap();
    wait_until("the client to give up", || client.is_finished());
    assert_eq!(env.relay.sessions_online(), 0);
    client.join();

    // A raw attempt gets a HelloErr that does not reveal whether the name exists.
    for (sub, token) in [("demo", "WRONG"), ("ghost", "tun-secret")] {
        let mut c = TcpStream::connect(&env.tunnel).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write_frame(&mut c, &Frame { kind: FrameType::Hello, id: 0, payload: encode_hello(sub, token) }).unwrap();
        let f = read_frame(&mut c).unwrap().unwrap();
        assert_eq!(f.kind, FrameType::HelloErr);
        assert!(String::from_utf8_lossy(&f.payload).contains("invalid subdomain or token"));
    }
    env.relay.shutdown();
}

#[test]
fn two_devices_stay_completely_separate() {
    let env = start_relay(&[("alpha", "tok-a"), ("bravo", "tok-b")], |_| {});
    let (da, db_) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (ka, kb) = (generate_key("sec").unwrap(), generate_key("sec").unwrap());
    let ca = tunnel_client::spawn(phone_app(da.path(), &ka), settings(&env, "alpha", "tok-a")).unwrap();
    let cb = tunnel_client::spawn(phone_app(db_.path(), &kb), settings(&env, "bravo", "tok-b")).unwrap();
    wait_until("both devices", || env.relay.sessions_online() == 2);

    let (s, _) = query(&env, "alpha.phone.test", &ka, "CREATE TABLE only_on_alpha (id INT PRIMARY KEY)");
    assert_eq!(s, 200);
    let (s, j) = query(&env, "bravo.phone.test", &kb, "SELECT * FROM only_on_alpha");
    assert_eq!(s, 404, "bravo has no such table: {j}");
    let (s, _) = query(&env, "bravo.phone.test", &ka, "SELECT 1");
    assert_eq!(s, 401, "alpha's key is meaningless on bravo");

    ca.shutdown();
    cb.shutdown();
    env.relay.shutdown();
}

#[test]
fn a_device_that_disconnects_is_reported_offline() {
    let env = start_relay(&[("demo", "tun-secret")], |_| {});
    let dir = tempfile::tempdir().unwrap();
    let client = tunnel_client::spawn(phone_app(dir.path(), "k"), settings(&env, "demo", "tun-secret")).unwrap();
    wait_until("connect", || env.relay.sessions_online() == 1);
    assert_eq!(http(&env.public, "demo.phone.test", "GET", "/v1/health", &[], "").0, 200);

    client.shutdown();
    wait_until("disconnect", || env.relay.sessions_online() == 0);
    assert_eq!(http(&env.public, "demo.phone.test", "GET", "/v1/health", &[], "").0, 502);
    env.relay.shutdown();
}

#[test]
fn a_device_that_never_answers_times_out() {
    let env = start_relay(&[("demo", "tun-secret")], |c| c.request_timeout_secs = 1);
    let mut device = raw_device(&env, "demo", "tun-secret");
    wait_until("session", || env.relay.sessions_online() == 1);

    let public = env.public.clone();
    let waiter = thread::spawn(move || http(&public, "demo.phone.test", "GET", "/v1/health", &[], ""));
    // The request does arrive at the device...
    let f = loop {
        let f = read_frame(&mut device).unwrap().unwrap();
        if f.kind == FrameType::Request {
            break f;
        }
    };
    assert_eq!(f.kind, FrameType::Request);
    // ...but it never answers.
    let (s, b) = waiter.join().unwrap();
    assert_eq!(s, 504, "{b}");
    assert!(b.contains("phone_timeout"));
    env.relay.shutdown();
}

#[test]
fn a_reconnecting_device_replaces_its_stale_connection() {
    let env = start_relay(&[("demo", "tun-secret")], |_| {});
    let mut first = raw_device(&env, "demo", "tun-secret");
    wait_until("first session", || env.relay.sessions_online() == 1);
    let _second = raw_device(&env, "demo", "tun-secret");

    // The old connection is closed by the relay.
    first.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let start = Instant::now();
    loop {
        match read_frame(&mut first) {
            Ok(None) | Err(_) => break,
            Ok(Some(_)) => assert!(start.elapsed() < Duration::from_secs(5), "old connection should close"),
        }
    }
    assert_eq!(env.relay.sessions_online(), 1);
    env.relay.shutdown();
}

#[test]
fn the_hello_reply_announces_the_public_address() {
    let env = start_relay(&[("demo", "tun-secret")], |_| {});
    let mut c = TcpStream::connect(&env.tunnel).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write_frame(&mut c, &Frame { kind: FrameType::Hello, id: 0, payload: encode_hello("demo", "tun-secret") }).unwrap();
    let f = read_frame(&mut c).unwrap().unwrap();
    assert_eq!(f.kind, FrameType::HelloOk);
    assert_eq!(decode_hello_ok(&f.payload), "https://demo.phone.test");
    env.relay.shutdown();
}