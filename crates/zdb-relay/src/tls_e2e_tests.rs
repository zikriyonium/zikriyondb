// SPDX-License-Identifier: BUSL-1.1
//! End-to-end over TLS: a real relay with TLS on the tunnel port, and
//! devices that connect through the bridge.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use zdb_server::auth::hash_key;
use zdb_server::tls::{client_config, server_config, server_name, ClientTrust};
use zdb_server::tls_bridge::connect_tls;
use zdb_server::tunnel_proto::{
    decode_hello_ok, encode_hello, encode_response, read_frame, write_frame, Frame, FrameType,
    TunnelResponse,
};

use crate::config::{save_records, RelayConfig, TunnelRecord};
use crate::server::{start_with_tls, RelayHandle, TlsSettings};
use crate::tlsgen::generate_self_signed;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Env {
    _dir: tempfile::TempDir,
    relay: RelayHandle,
    public: String,
    tunnel: String,
    cert: PathBuf,
}

fn start(tunnels: &[(&str, &str)], required: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let (pp, tp) = (free_port(), free_port());
    let mut cfg = RelayConfig::defaults("phone.test");
    cfg.public_listen = format!("127.0.0.1:{pp}");
    cfg.tunnel_listen = format!("127.0.0.1:{tp}");
    cfg.workers = 4;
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

    let g = generate_self_signed(&["127.0.0.1".to_string()], 30).unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&cert, &g.cert_pem).unwrap();
    std::fs::write(&key, &g.key_pem).unwrap();
    let config = server_config(&cert, &key).unwrap();
    let relay = start_with_tls(cfg, path, Some(TlsSettings { config, required })).unwrap();
    Env {
        _dir: dir,
        relay,
        public: format!("127.0.0.1:{pp}"),
        tunnel: format!("127.0.0.1:{tp}"),
        cert,
    }
}

fn tls_device(env: &Env, trust: ClientTrust) -> std::io::Result<TcpStream> {
    let sock = TcpStream::connect(&env.tunnel)?;
    let s = connect_tls(sock, client_config(&trust).unwrap(), server_name(&env.tunnel).unwrap())?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(s)
}

fn hello(stream: &mut TcpStream, sub: &str, token: &str) -> Frame {
    write_frame(stream, &Frame { kind: FrameType::Hello, id: 0, payload: encode_hello(sub, token) }).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    read_frame(stream).unwrap().unwrap()
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

fn http_get(addr: &str, host: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap();
    (status, body.to_string())
}

#[test]
fn a_tls_device_serves_requests_and_a_required_relay_refuses_plain() {
    let env = start(&[("demo", "tok")], true);

    // A plain device is refused before it can even say hello.
    let mut plain = TcpStream::connect(&env.tunnel).unwrap();
    plain.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write_frame(&mut plain, &Frame { kind: FrameType::Hello, id: 0, payload: encode_hello("demo", "tok") }).unwrap();
    if let Ok(Some(f)) = read_frame(&mut plain) {
        assert_ne!(f.kind, FrameType::HelloOk, "plain devices must not get in");
    }
    assert_eq!(env.relay.sessions_online(), 0);

    // A TLS device is welcome, and traffic flows both ways.
    let mut dev = tls_device(&env, ClientTrust::CaFile(env.cert.clone())).unwrap();
    let ok = hello(&mut dev, "demo", "tok");
    assert_eq!(ok.kind, FrameType::HelloOk);
    assert_eq!(decode_hello_ok(&ok.payload), "https://demo.phone.test");
    wait_until("the device to register", || env.relay.sessions_online() == 1);

    let public = env.public.clone();
    let client = thread::spawn(move || http_get(&public, "demo.phone.test", "/v1/health"));
    let req = loop {
        let f = read_frame(&mut dev).unwrap().unwrap();
        if f.kind == FrameType::Request {
            break f;
        }
    };
    let resp = TunnelResponse {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: br#"{"via":"tls"}"#.to_vec(),
    };
    write_frame(&mut dev, &Frame { kind: FrameType::Response, id: req.id, payload: encode_response(&resp) }).unwrap();
    let (status, body) = client.join().unwrap();
    assert_eq!((status, body.as_str()), (200, r#"{"via":"tls"}"#));
    env.relay.shutdown();
}

#[test]
fn an_optional_relay_accepts_both_plain_and_tls_devices() {
    let env = start(&[("alpha", "tok-a"), ("bravo", "tok-b")], false);

    let mut plain = TcpStream::connect(&env.tunnel).unwrap();
    assert_eq!(hello(&mut plain, "alpha", "tok-a").kind, FrameType::HelloOk);

    let mut tls = tls_device(&env, ClientTrust::CaFile(env.cert.clone())).unwrap();
    assert_eq!(hello(&mut tls, "bravo", "tok-b").kind, FrameType::HelloOk);

    wait_until("both devices", || env.relay.sessions_online() == 2);
    env.relay.shutdown();
}

#[test]
fn a_device_with_the_wrong_pin_or_token_never_gets_in() {
    let env = start(&[("demo", "tok")], true);

    assert!(tls_device(&env, ClientTrust::Pin([0u8; 32])).is_err(), "wrong pin");

    let mut dev = tls_device(&env, ClientTrust::CaFile(env.cert.clone())).unwrap();
    let reply = hello(&mut dev, "demo", "WRONG");
    assert_eq!(reply.kind, FrameType::HelloErr, "a good TLS connection still needs the token");
    assert_eq!(env.relay.sessions_online(), 0);
    env.relay.shutdown();
}

#[test]
fn garbage_on_the_tunnel_port_does_not_hurt_the_relay() {
    let env = start(&[("demo", "tok")], true);

    for junk in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        &[0x16, 0x03, 0x01, 0xFF, 0xFF][..],
        &[0u8; 64][..],
        &b"\x16\x03\x03"[..],
    ] {
        let mut s = TcpStream::connect(&env.tunnel).unwrap();
        let _ = s.write_all(junk);
        let _ = s.shutdown(std::net::Shutdown::Write);
    }
    thread::sleep(Duration::from_millis(300));

    let mut dev = tls_device(&env, ClientTrust::CaFile(env.cert.clone())).unwrap();
    assert_eq!(hello(&mut dev, "demo", "tok").kind, FrameType::HelloOk);
    wait_until("the device to register", || env.relay.sessions_online() == 1);
    env.relay.shutdown();
}

// ---- a real tunnel client over TLS ---------------------------------------------------

use std::sync::Arc;
use zdb_engine::Database;
use zdb_server::config::{ApiKey, Config, Permissions};
use zdb_server::pairing::TunnelSettings;
use zdb_server::routes::App;
use zdb_server::tls::{fingerprint, load_certs};
use zdb_server::tunnel_client::spawn_with_tls;
use zdb_server::tunnel_tls::TlsMode;

fn phone_app(dir: &std::path::Path) -> Arc<App> {
    let db = Database::create(dir.join("phone.zdb")).unwrap();
    let cfg = Config::with_keys(vec![ApiKey {
        name: "admin".into(),
        hash: hash_key("admin-secret"),
        permissions: Permissions::Admin,
        rate_per_sec: 0,
        burst: 0,
    }]);
    Arc::new(App::new(cfg, db))
}

fn device_settings(env: &Env) -> TunnelSettings {
    TunnelSettings {
        relay: env.tunnel.clone(),
        subdomain: "demo".into(),
        token: "tok".into(),
    }
}

#[test]
fn a_real_device_serves_requests_through_the_tls_tunnel() {
    let env = start(&[("demo", "tok")], true);
    let dir = tempfile::tempdir().unwrap();
    let certs = load_certs(&env.cert).unwrap();
    let pin = TlsMode::Pin(fingerprint(certs[0].as_ref()));
    let client = spawn_with_tls(phone_app(dir.path()), device_settings(&env), pin).unwrap();
    wait_until("the device to connect over TLS", || env.relay.sessions_online() == 1);

    let (status, body) = http_get(&env.public, "demo.phone.test", "/v1/health");
    assert_eq!(status, 200);
    assert!(body.contains("\"ok\""));

    client.shutdown();
    env.relay.shutdown();
}

#[test]
fn a_device_that_pins_the_wrong_certificate_gives_up() {
    let env = start(&[("demo", "tok")], true);
    let dir = tempfile::tempdir().unwrap();
    let client = spawn_with_tls(phone_app(dir.path()), device_settings(&env), TlsMode::Pin([9u8; 32])).unwrap();
    wait_until("the client to give up", || client.is_finished());
    assert_eq!(env.relay.sessions_online(), 0);
    client.join();
    env.relay.shutdown();
}