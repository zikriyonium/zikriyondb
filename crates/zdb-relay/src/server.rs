// SPDX-License-Identifier: BUSL-1.1
//! Sockets and threads: the public HTTP listener and the tunnel acceptor.
//!
//! With TLS settings, the tunnel port recognises TLS by its first byte
//! (`0x16`) and decrypts through [`zdb_server::tls_bridge`]. Plain
//! connections are accepted too unless TLS is *required*.

use std::io::{self, Read};
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zdb_server::routes::{Reply, Request};
use zdb_server::tls_bridge::ServerConfig;

use crate::config::{Directory, RelayConfig};
use crate::relay::Relay;

/// Connections that have not finished their TLS handshake yet.
const MAX_PREAUTH: usize = 512;

/// TLS for the tunnel port.
#[derive(Clone)]
pub struct TlsSettings {
    /// Certificate and key.
    pub config: Arc<ServerConfig>,
    /// Refuse plain connections.
    pub required: bool,
}

/// A running relay.
pub struct RelayHandle {
    relay: Arc<Relay>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl RelayHandle {
    /// The relay, for inspection.
    pub fn relay(&self) -> &Arc<Relay> {
        &self.relay
    }

    /// Number of devices currently connected.
    pub fn sessions_online(&self) -> usize {
        self.relay.sessions_online()
    }

    /// Stop accepting, disconnect everyone, and wait for the threads.
    pub fn shutdown(self) {
        self.stop.store(true, Ordering::SeqCst);
        self.relay.close_all_sessions();
        for t in self.threads {
            let _ = t.join();
        }
    }

    /// Block until the relay stops (that is, until the process is killed).
    pub fn join(self) {
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// Bind both listeners (no TLS on the tunnel port) and start serving.
pub fn start(cfg: RelayConfig, tunnels_path: PathBuf) -> Result<RelayHandle, String> {
    start_with_tls(cfg, tunnels_path, None)
}

/// Bind both listeners and start serving, with optional TLS on the tunnel port.
pub fn start_with_tls(
    cfg: RelayConfig,
    tunnels_path: PathBuf,
    tls: Option<TlsSettings>,
) -> Result<RelayHandle, String> {
    let public = tiny_http::Server::http(cfg.public_listen.as_str())
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.public_listen))?;
    let public = Arc::new(public);
    let listener = TcpListener::bind(cfg.tunnel_listen.as_str())
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.tunnel_listen))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("socket error: {e}"))?;

    let workers = cfg.workers;
    let relay = Arc::new(Relay::new(cfg, Directory::new(tunnels_path)));

    // The control plane (creating and listing tunnels over HTTP) runs beside
    // the relay on loopback. It only starts when a master key is configured,
    // so a plain `serve` opens no extra port.
    if crate::control_plane::enabled() {
        let relay_clone = Arc::clone(&relay);
        thread::spawn(move || {
            if let Err(e) = crate::control_plane::serve(
                crate::control_plane::DEFAULT_ADDR.to_string(),
                relay_clone,
            ) {
                eprintln!("zikriyon-relay: control plane error: {e}");
            }
        });
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();

    {
        let (relay, stop) = (Arc::clone(&relay), Arc::clone(&stop));
        threads.push(
            thread::Builder::new()
                .name("relay-acceptor".into())
                .spawn(move || accept_loop(&listener, &relay, &stop, tls))
                .map_err(|e| format!("cannot start a thread: {e}"))?,
        );
    }
    for i in 0..workers {
        let (public, relay, stop) = (Arc::clone(&public), Arc::clone(&relay), Arc::clone(&stop));
        threads.push(
            thread::Builder::new()
                .name(format!("relay-public-{i}"))
                .spawn(move || public_worker(&public, &relay, &stop))
                .map_err(|e| format!("cannot start a thread: {e}"))?,
        );
    }
    Ok(RelayHandle {
        relay,
        stop,
        threads,
    })
}

/// Decide how to talk to a new tunnel connection: TLS (decrypted through a
/// bridge) or plain.
fn accept_loop(listener: &TcpListener, relay: &Arc<Relay>, stop: &AtomicBool, tls: Option<TlsSettings>) {
    let preauth = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                // Accepted sockets may inherit the listener's non-blocking mode.
                let _ = stream.set_nonblocking(false);
                if preauth.fetch_add(1, Ordering::SeqCst) >= MAX_PREAUTH {
                    preauth.fetch_sub(1, Ordering::SeqCst);
                    continue; // too many half-open connections: drop this one
                }
                let (relay2, tls2, preauth2) = (Arc::clone(relay), tls.clone(), Arc::clone(&preauth));
                let spawned = thread::Builder::new().name("relay-tunnel".into()).spawn(move || {
                    let prepared = crate::upgrade::prepare_connection(stream, tls2.as_ref());
                    preauth2.fetch_sub(1, Ordering::SeqCst);
                    match prepared {
                        Ok(conn) => relay2.serve_tunnel(conn),
                        Err(e) => {
                            if relay2.config().access_log {
                                eprintln!("zikriyon-relay: tunnel connection refused: {e}");
                            }
                        }
                    }
                });
                if spawned.is_err() {
                    preauth.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn public_worker(server: &tiny_http::Server, relay: &Relay, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => serve_public(relay, req),
            Ok(None) => {}
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn serve_public(relay: &Relay, mut req: tiny_http::Request) {
    let started = Instant::now();
    let peer = req.remote_addr().map(|a| a.ip());
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));

    if path.starts_with("/__relay/") {
        if let Some(reply) = relay.handle_internal(path, query, peer) {
            send(req, reply);
            return;
        }
    }

    let max_body = relay.config().max_body_bytes;
    let method = req.method().to_string().to_ascii_uppercase();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|h| (h.field.to_string().to_ascii_lowercase(), h.value.to_string()))
        .collect();

    let mut body = Vec::new();
    if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        let too_big = || {
            let mut r = Reply::error(413, "body_too_large", "the request body is too large");
            r.headers.push(("Access-Control-Allow-Origin".into(), "*".into()));
            r
        };
        if req.body_length().is_some_and(|n| n > max_body) {
            send(req, too_big());
            return;
        }
        if req.as_reader().take(max_body as u64 + 1).read_to_end(&mut body).is_err() {
            send(req, Reply::error(400, "bad_request", "could not read the request body"));
            return;
        }
        if body.len() > max_body {
            send(req, too_big());
            return;
        }
    }

    let info = Request {
        method,
        path: path.to_string(),
        headers,
        body,
    };
    let reply = catch_unwind(AssertUnwindSafe(|| relay.handle_public(&info, peer, Instant::now())))
        .unwrap_or_else(|_| Reply::error(500, "internal_error", "internal relay error"));
    if relay.config().access_log {
        eprintln!(
            "{} {} {} -> {} ({} ms)",
            info.header("host").unwrap_or("?"),
            info.method,
            info.path,
            reply.status,
            started.elapsed().as_millis()
        );
    }
    send(req, crate::pages::friendly(&info, reply));
}

fn send(req: tiny_http::Request, reply: Reply) {
    let mut response = tiny_http::Response::from_string(reply.body)
        .with_status_code(tiny_http::StatusCode(reply.status));
    for (k, v) in &reply.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            response = response.with_header(h);
        }
    }
    let _ = req.respond(response);
}