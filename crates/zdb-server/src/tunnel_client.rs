// SPDX-License-Identifier: BUSL-1.1
//! The tunnel client: keeps one outbound connection to the relay and answers
//! the requests it forwards, using the same [`App`] as the local HTTP server.
//!
//! With a TLS mode other than `off`, the connection is wrapped by
//! [`crate::tls_bridge`], so everything below (frames, handshake, requests)
//! works unchanged on the decrypted stream.
//!
//! It reconnects with exponential backoff (1 s up to 30 s). A refusal from
//! the relay (wrong token or subdomain) or a rejected TLS identity (wrong
//! pin, untrusted certificate) is final and stops the client.

use std::io;
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::pairing::TunnelSettings;
use crate::routes::{App, Reply, Request};
use crate::tls::server_name;
use crate::tls_bridge::ClientConfig;
use crate::tunnel_http::connect_stream;
use crate::tunnel_proto::{
    decode_hello_err, decode_hello_ok, decode_request, encode_hello, encode_response, is_timeout,
    read_frame, write_frame, Frame, FrameType, TunnelResponse,
};
use crate::tunnel_tls::TlsMode;

const READ_POLL: Duration = Duration::from_millis(500);
const PING_EVERY: Duration = Duration::from_secs(15);
const DEAD_AFTER: Duration = Duration::from_secs(60);
const MAX_INFLIGHT: usize = 32;

/// A running tunnel client.
pub struct TunnelHandle {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl TunnelHandle {
    /// `true` once the client has given up (for example after a refusal).
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Stop and wait.
    pub fn shutdown(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.join();
    }

    /// Wait until the client stops.
    pub fn join(self) {
        let _ = self.thread.join();
    }
}

/// Start the client in a background thread, without TLS.
pub fn spawn(app: Arc<App>, settings: TunnelSettings) -> io::Result<TunnelHandle> {
    spawn_with_tls(app, settings, TlsMode::Off)
}

/// Start the client in a background thread, checking the relay as `tls` says.
pub fn spawn_with_tls(
    app: Arc<App>,
    settings: TunnelSettings,
    tls: TlsMode,
) -> io::Result<TunnelHandle> {
    let tls_config = tls
        .client_config()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let thread = thread::Builder::new()
        .name("zikriyon-tunnel".into())
        .spawn(move || run(&app, &settings, tls_config.as_ref(), &flag))?;
    Ok(TunnelHandle { stop, thread })
}

enum Outcome {
    /// Do not retry.
    Fatal(String),
    /// Was connected, then lost the connection.
    Dropped(String),
    /// Could not connect or handshake.
    Failed(String),
}

fn run(app: &Arc<App>, settings: &TunnelSettings, tls: Option<&Arc<ClientConfig>>, stop: &AtomicBool) {
    let mut backoff = Duration::from_secs(1);
    while !stop.load(Ordering::Relaxed) {
        let wait = match session(app, settings, tls, stop) {
            Outcome::Fatal(msg) => {
                eprintln!("zikriyon tunnel: {msg}; not retrying");
                return;
            }
            Outcome::Dropped(msg) => {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                eprintln!("zikriyon tunnel: connection lost ({msg}); reconnecting");
                backoff = Duration::from_secs(1);
                backoff
            }
            Outcome::Failed(msg) => {
                eprintln!("zikriyon tunnel: {msg}; retrying in {}s", backoff.as_secs());
                let w = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                w
            }
        };
        sleep_interruptible(wait, stop);
    }
}

fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(100);
    let mut left = total;
    while left > Duration::ZERO && !stop.load(Ordering::Relaxed) {
        let d = step.min(left);
        thread::sleep(d);
        left -= d;
    }
}

type SharedWriter = Arc<Mutex<TcpStream>>;

fn send(writer: &SharedWriter, frame: &Frame) -> io::Result<()> {
    let mut w = writer.lock().unwrap_or_else(|p| p.into_inner());
    write_frame(&mut *w, frame)
}

fn session(
    app: &Arc<App>,
    s: &TunnelSettings,
    tls: Option<&Arc<ClientConfig>>,
    stop: &AtomicBool,
) -> Outcome {
    let addr = match s.relay.to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => return Outcome::Failed(format!("cannot resolve {}", s.relay)),
    };
    let tcp = match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
        Ok(c) => c,
        Err(e) => return Outcome::Failed(format!("cannot connect to {}: {e}", s.relay)),
    };
    let _ = tcp.set_nodelay(true);

    // With TLS, `reader` is the decrypted side of a bridge; the rest of this
    // function does not care.
    let mut reader = match tls {
        None => tcp,
        Some(config) => {
            let name = match server_name(&s.relay) {
                Ok(n) => n,
                Err(e) => return Outcome::Fatal(e),
            };
            match connect_stream(tcp, Arc::clone(config), name, &s.relay) {
                Ok(stream) => stream,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    return Outcome::Fatal(format!("the relay's TLS identity was refused: {e}"));
                }
                Err(e) => {
                    return Outcome::Failed(format!("TLS connection to {} failed: {e}", s.relay));
                }
            }
        }
    };
    let _ = reader.set_nodelay(true);
    let _ = reader.set_write_timeout(Some(Duration::from_secs(15)));
    let writer: SharedWriter = match reader.try_clone() {
        Ok(w) => Arc::new(Mutex::new(w)),
        Err(e) => return Outcome::Failed(format!("socket error: {e}")),
    };

    // Handshake.
    let hello = Frame {
        kind: FrameType::Hello,
        id: 0,
        payload: encode_hello(&s.subdomain, &s.token),
    };
    if let Err(e) = send(&writer, &hello) {
        return Outcome::Failed(format!("cannot send hello: {e}"));
    }
    let _ = reader.set_read_timeout(Some(Duration::from_secs(10)));
    match read_frame(&mut reader) {
        Ok(Some(f)) if f.kind == FrameType::HelloOk => {
            let url = decode_hello_ok(&f.payload);
            let how = if tls.is_some() { " over TLS" } else { "" };
            if url.is_empty() {
                eprintln!("zikriyon tunnel: connected{how}");
            } else {
                eprintln!("zikriyon tunnel: connected{how}, public address {url}");
            }
        }
        Ok(Some(f)) if f.kind == FrameType::HelloErr => {
            let (msg, fatal) = decode_hello_err(&f.payload);
            return if fatal {
                Outcome::Fatal(format!("the relay refused this server: {msg}"))
            } else {
                Outcome::Failed(format!("the relay is not accepting us: {msg}"))
            };
        }
        Ok(_) => return Outcome::Failed("unexpected reply from the relay".into()),
        Err(e) => return Outcome::Failed(format!("no handshake reply: {e}")),
    }

    // Serve requests.
    let _ = reader.set_read_timeout(Some(READ_POLL));
    let inflight = Arc::new(AtomicUsize::new(0));
    let mut last_rx = Instant::now();
    let mut last_ping = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = reader.shutdown(Shutdown::Both);
            return Outcome::Dropped("stopped".into());
        }
        match read_frame(&mut reader) {
            Ok(Some(frame)) => {
                last_rx = Instant::now();
                match frame.kind {
                    FrameType::Request => dispatch(app, &writer, &inflight, frame),
                    FrameType::Ping => {
                        let pong = Frame {
                            kind: FrameType::Pong,
                            id: frame.id,
                            payload: Vec::new(),
                        };
                        if let Err(e) = send(&writer, &pong) {
                            return Outcome::Dropped(e.to_string());
                        }
                    }
                    FrameType::Pong => {}
                    _ => return Outcome::Dropped("protocol error".into()),
                }
            }
            Ok(None) => return Outcome::Dropped("the relay closed the connection".into()),
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Outcome::Dropped(e.to_string()),
        }
        if last_rx.elapsed() > DEAD_AFTER {
            return Outcome::Dropped("no data from the relay for 60 seconds".into());
        }
        if last_ping.elapsed() >= PING_EVERY {
            last_ping = Instant::now();
            let ping = Frame {
                kind: FrameType::Ping,
                id: 0,
                payload: Vec::new(),
            };
            if let Err(e) = send(&writer, &ping) {
                return Outcome::Dropped(e.to_string());
            }
        }
    }
}

fn error_response(status: u16, code: &str, message: &str) -> TunnelResponse {
    let reply = Reply::error(status, "bad_request", message);
    let body = reply.body.replacen("bad_request", code, 1);
    TunnelResponse {
        status,
        headers: reply.headers,
        body: body.into_bytes(),
    }
}

fn dispatch(app: &Arc<App>, writer: &SharedWriter, inflight: &Arc<AtomicUsize>, frame: Frame) {
    let id = frame.id;
    let respond = |writer: &SharedWriter, resp: &TunnelResponse| {
        let _ = send(
            writer,
            &Frame {
                kind: FrameType::Response,
                id,
                payload: encode_response(resp),
            },
        );
    };
    if inflight.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT {
        inflight.fetch_sub(1, Ordering::SeqCst);
        respond(writer, &error_response(503, "too_busy", "the device is busy"));
        return;
    }
    let (app2, writer2, inflight2) = (Arc::clone(app), Arc::clone(writer), Arc::clone(inflight));
    let spawned = thread::Builder::new()
        .name("zikriyon-tunnel-req".into())
        .spawn(move || {
            let resp = answer(&app2, &frame.payload);
            let _ = send(
                &writer2,
                &Frame {
                    kind: FrameType::Response,
                    id,
                    payload: encode_response(&resp),
                },
            );
            inflight2.fetch_sub(1, Ordering::SeqCst);
        });
    if spawned.is_err() {
        inflight.fetch_sub(1, Ordering::SeqCst);
        respond(writer, &error_response(503, "too_busy", "the device is busy"));
    }
}

fn answer(app: &App, payload: &[u8]) -> TunnelResponse {
    let req = match decode_request(payload) {
        Ok(r) => r,
        Err(e) => return error_response(400, "bad_request", &e),
    };
    let request = Request {
        method: req.method.to_ascii_uppercase(),
        path: req.path,
        headers: req
            .headers
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect(),
        body: req.body,
    };
    let reply = catch_unwind(AssertUnwindSafe(|| app.handle(&request, Instant::now())))
        .unwrap_or_else(|_| Reply::error(500, "internal_error", "internal server error"));
    TunnelResponse {
        status: reply.status,
        headers: reply.headers,
        body: reply.body.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{generate_key, hash_key};
    use crate::config::{ApiKey, Config, Permissions};
    use crate::tls::{fingerprint, server_config};
    use crate::tls_bridge::accept_tls;
    use crate::tunnel_proto::{
        decode_hello, decode_response, encode_hello_err, encode_hello_ok, encode_request,
        TunnelRequest,
    };
    use std::net::TcpListener;
    use std::path::PathBuf;
    use zdb_engine::Database;

    fn app(dir: &std::path::Path, admin: &str) -> Arc<App> {
        let db = Database::create(dir.join("t.zdb")).unwrap();
        let cfg = Config::with_keys(vec![ApiKey {
            name: "admin".into(),
            hash: hash_key(admin),
            permissions: Permissions::Admin,
            rate_per_sec: 0,
            burst: 0,
        }]);
        Arc::new(App::new(cfg, db))
    }

    fn settings(port: u16) -> TunnelSettings {
        TunnelSettings {
            relay: format!("127.0.0.1:{port}"),
            subdomain: "demo".into(),
            token: "tok".into(),
        }
    }

    fn read_until(conn: &mut TcpStream, kind: FrameType) -> Frame {
        loop {
            let f = read_frame(conn).unwrap().unwrap();
            if f.kind == kind {
                return f;
            }
        }
    }

    fn health_request(id: u64) -> Frame {
        let req = TunnelRequest {
            method: "GET".into(),
            path: "/v1/health".into(),
            headers: vec![],
            body: vec![],
        };
        Frame { kind: FrameType::Request, id, payload: encode_request(&req) }
    }

    struct Pki {
        _dir: tempfile::TempDir,
        cert: PathBuf,
        key: PathBuf,
        der: Vec<u8>,
    }

    fn pki() -> Pki {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["relay.test".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cp, kp) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cp, cert.pem()).unwrap();
        std::fs::write(&kp, key_pair.serialize_pem()).unwrap();
        Pki { _dir: dir, cert: cp, key: kp, der: cert.der().to_vec() }
    }

    fn accept_within(l: &TcpListener, secs: u64) -> Option<TcpStream> {
        l.set_nonblocking(true).unwrap();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(secs) {
            match l.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    return Some(s);
                }
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
        None
    }

    #[test]
    fn answers_requests_from_a_fake_relay() {
        let dir = tempfile::tempdir().unwrap();
        let admin = generate_key("sec").unwrap();
        let app = app(dir.path(), &admin);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = spawn(app, settings(port)).unwrap();

        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let hello = read_frame(&mut conn).unwrap().unwrap();
        assert_eq!(hello.kind, FrameType::Hello);
        assert_eq!(decode_hello(&hello.payload).unwrap(), ("demo".into(), "tok".into()));
        write_frame(
            &mut conn,
            &Frame {
                kind: FrameType::HelloOk,
                id: 0,
                payload: encode_hello_ok("https://demo.example"),
            },
        )
        .unwrap();

        write_frame(&mut conn, &health_request(7)).unwrap();
        let f = read_until(&mut conn, FrameType::Response);
        assert_eq!(f.id, 7);
        let r = decode_response(&f.payload).unwrap();
        assert_eq!(r.status, 200);
        assert!(String::from_utf8_lossy(&r.body).contains("\"ok\""));

        let query = TunnelRequest {
            method: "POST".into(),
            path: "/v1/query".into(),
            headers: vec![("Authorization".into(), format!("Bearer {admin}"))],
            body: br#"{"sql":"SELECT 1 + 1"}"#.to_vec(),
        };
        write_frame(&mut conn, &Frame { kind: FrameType::Request, id: 8, payload: encode_request(&query) }).unwrap();
        let f = read_until(&mut conn, FrameType::Response);
        assert_eq!(f.id, 8);
        let r = decode_response(&f.payload).unwrap();
        assert_eq!(r.status, 200);
        assert!(String::from_utf8_lossy(&r.body).contains("[[2]]"));

        let bad = Frame { kind: FrameType::Request, id: 9, payload: b"garbage".to_vec() };
        write_frame(&mut conn, &bad).unwrap();
        let f = read_until(&mut conn, FrameType::Response);
        assert_eq!(decode_response(&f.payload).unwrap().status, 400);

        handle.shutdown();
    }

    #[test]
    fn a_refusal_stops_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path(), "k");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = spawn(app, settings(port)).unwrap();

        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        read_frame(&mut conn).unwrap().unwrap();
        write_frame(
            &mut conn,
            &Frame { kind: FrameType::HelloErr, id: 0, payload: encode_hello_err("bad token", true) },
        )
        .unwrap();

        let start = Instant::now();
        while !handle.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(5), "client should have stopped");
            thread::sleep(Duration::from_millis(50));
        }
        handle.join();
    }

    #[test]
    fn reconnects_after_the_relay_drops() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path(), "k");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = spawn(app, settings(port)).unwrap();

        for _ in 0..2 {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            assert_eq!(read_frame(&mut conn).unwrap().unwrap().kind, FrameType::Hello);
            write_frame(
                &mut conn,
                &Frame { kind: FrameType::HelloOk, id: 0, payload: encode_hello_ok("") },
            )
            .unwrap();
            // dropping `conn` closes the connection; the client must come back
        }
        handle.shutdown();
    }

    #[test]
    fn answers_requests_over_tls_with_a_pinned_certificate() {
        let p = pki();
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path(), "k");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = spawn_with_tls(app, settings(port), TlsMode::Pin(fingerprint(&p.der))).unwrap();

        let (sock, _) = listener.accept().unwrap();
        let mut conn = accept_tls(sock, server_config(&p.cert, &p.key).unwrap()).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let hello = read_frame(&mut conn).unwrap().unwrap();
        assert_eq!(hello.kind, FrameType::Hello);
        write_frame(
            &mut conn,
            &Frame { kind: FrameType::HelloOk, id: 0, payload: encode_hello_ok("https://demo.example") },
        )
        .unwrap();

        write_frame(&mut conn, &health_request(5)).unwrap();
        let f = read_until(&mut conn, FrameType::Response);
        assert_eq!(f.id, 5);
        assert_eq!(decode_response(&f.payload).unwrap().status, 200);
        handle.shutdown();
    }

    #[test]
    fn a_wrong_pin_stops_the_client_for_good() {
        let p = pki();
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path(), "k");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = spawn_with_tls(app, settings(port), TlsMode::Pin([7u8; 32])).unwrap();

        let (sock, _) = listener.accept().unwrap();
        assert!(accept_tls(sock, server_config(&p.cert, &p.key).unwrap()).is_err());

        let start = Instant::now();
        while !handle.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(5), "a pin mismatch must be final");
            thread::sleep(Duration::from_millis(50));
        }
        handle.join();
    }

    #[test]
    fn a_relay_without_tls_is_a_retry_not_a_final_error() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path(), "k");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = spawn_with_tls(app, settings(port), TlsMode::Pin([1u8; 32])).unwrap();

        let first = accept_within(&listener, 5).expect("the client connects");
        drop(first); // a plain relay would just hang up on a TLS hello
        let second = accept_within(&listener, 8);
        assert!(second.is_some(), "the client must retry");
        assert!(!handle.is_finished());
        drop(second);
        handle.shutdown();
    }

    #[test]
    fn unusable_tls_settings_fail_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path(), "k");
        let r = spawn_with_tls(app, settings(1), TlsMode::CaFile(PathBuf::from("/no/such/ca.pem")));
        assert!(r.is_err());
    }
}