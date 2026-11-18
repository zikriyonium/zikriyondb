// SPDX-License-Identifier: BUSL-1.1
//! The HTTP upgrade path on a real relay: what Caddy sends when a device
//! connects through port 443.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use zdb_server::auth::hash_key;
use zdb_server::tls::server_config;
use zdb_server::tunnel_http::{read_head, upgrade_request, MAX_HEAD};
use zdb_server::tunnel_proto::{encode_hello, read_frame, write_frame, Frame, FrameType};

use crate::config::{save_records, RelayConfig, TunnelRecord};
use crate::server::{start_with_tls, RelayHandle, TlsSettings};
use crate::tlsgen::generate_self_signed;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Env {
    _dir: tempfile::TempDir,
    relay: RelayHandle,
    tunnel: String,
}

fn start(with_tls: bool, required: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let (pp, tp) = (free_port(), free_port());
    let mut cfg = RelayConfig::defaults("phone.test");
    cfg.public_listen = format!("127.0.0.1:{pp}");
    cfg.tunnel_listen = format!("127.0.0.1:{tp}");
    cfg.workers = 2;
    let path = dir.path().join("tunnels.json");
    save_records(
        &path,
        &[TunnelRecord {
            subdomain: "demo".into(),
            token_hash: hash_key("tok"),
            owner: String::new(),
            rate_per_sec: 0,
            burst: 0,
            disabled: false,
        }],
    )
    .unwrap();
    let tls = with_tls.then(|| {
        let g = generate_self_signed(&["127.0.0.1".to_string()], 30).unwrap();
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&c, &g.cert_pem).unwrap();
        std::fs::write(&k, &g.key_pem).unwrap();
        TlsSettings { config: server_config(&c, &k).unwrap(), required }
    });
    let relay = start_with_tls(cfg, path, tls).unwrap();
    Env { _dir: dir, relay, tunnel: format!("127.0.0.1:{tp}") }
}

fn connect(addr: &str) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

fn upgraded(addr: &str) -> TcpStream {
    let mut s = connect(addr);
    s.write_all(upgrade_request("relay.test").as_bytes()).unwrap();
    let head = read_head(&mut s, MAX_HEAD).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    s
}

fn hello_ok(s: &mut TcpStream) -> bool {
    write_frame(s, &Frame { kind: FrameType::Hello, id: 0, payload: encode_hello("demo", "tok") }).unwrap();
    matches!(read_frame(s), Ok(Some(f)) if f.kind == FrameType::HelloOk)
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn an_upgrade_from_a_local_proxy_works_even_when_tls_is_required() {
    let env = start(true, true);
    let mut s = upgraded(&env.tunnel);
    assert!(hello_ok(&mut s));
    wait_until("the device to register", || env.relay.sessions_online() == 1);
    env.relay.shutdown();
}

#[test]
fn an_upgrade_also_works_on_a_relay_without_tls_settings() {
    let env = start(false, false);
    let mut s = upgraded(&env.tunnel);
    assert!(hello_ok(&mut s));
    env.relay.shutdown();
}

#[test]
fn bad_upgrade_requests_are_refused_and_the_relay_stays_healthy() {
    let env = start(true, true);
    let bad_requests: Vec<Vec<u8>> = vec![
        b"GET /other HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n".to_vec(),
        b"GET /zikriyon-tunnel HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
        b"POST /zikriyon-tunnel HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n".to_vec(),
        [b"GET /".as_slice(), &[b'a'; 9000]].concat(),
    ];
    for req in bad_requests {
        let mut s = connect(&env.tunnel);
        let _ = s.write_all(&req);
        let mut answer = Vec::new();
        let _ = s.read_to_end(&mut answer);
        assert!(
            !String::from_utf8_lossy(&answer).contains("101 Switching"),
            "a bad request must never be upgraded"
        );
    }
    let mut s = upgraded(&env.tunnel);
    assert!(hello_ok(&mut s));
    env.relay.shutdown();
}
