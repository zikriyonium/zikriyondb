// SPDX-License-Identifier: BUSL-1.1
//! The threaded HTTP listener (built on `tiny_http`).
//!
//! Worker threads pull requests from one listening socket. Each request is
//! read with a hard body-size limit, handed to [`crate::routes::App`], and
//! answered. A panic inside a handler becomes a `500`, never a dead worker.
//!
//! TLS is not done here: in the cloud, put a reverse proxy (Caddy, nginx)
//! in front. The proxy also provides slow-client (slowloris) protection.

use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zdb_engine::Database;

use crate::config::Config;
use crate::rls::PolicySet;
use crate::routes::{App, Reply, Request};

/// A running server.
pub struct ServerHandle {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    addr: String,
    app: Arc<App>,
}

impl ServerHandle {
    /// The address it listens on, as configured.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// The application, so that other front ends (the tunnel client) can
    /// answer requests with the same database and keys.
    pub fn app(&self) -> Arc<App> {
        Arc::clone(&self.app)
    }

    /// Ask the workers to stop and wait for them.
    pub fn shutdown(self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads {
            let _ = t.join();
        }
    }

    /// Block until the workers exit (that is, until the process is killed).
    pub fn join(self) {
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// Bind the listening socket and start the worker threads (no end-user policies).
pub fn start(cfg: Config, db: Database) -> Result<ServerHandle, String> {
    start_with_policies(cfg, db, PolicySet::default())
}

/// Like [`start`], with row-level security policies for signed-in users.
pub fn start_with_policies(
    cfg: Config,
    db: Database,
    policies: PolicySet,
) -> Result<ServerHandle, String> {
    let server = tiny_http::Server::http(cfg.listen.as_str())
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.listen))?;
    let server = Arc::new(server);
    let addr = cfg.listen.clone();
    let workers = cfg.workers;
    let mut app = App::new(cfg, db);
    app.set_policies(policies);
    let app = Arc::new(app);
    let stop = Arc::new(AtomicBool::new(false));

    let mut threads = Vec::with_capacity(workers);
    for i in 0..workers {
        let (server, app, stop) = (Arc::clone(&server), Arc::clone(&app), Arc::clone(&stop));
        let handle = thread::Builder::new()
            .name(format!("zikriyon-worker-{i}"))
            .spawn(move || worker(&server, &app, &stop))
            .map_err(|e| format!("cannot start a worker thread: {e}"))?;
        threads.push(handle);
    }
    Ok(ServerHandle {
        stop,
        threads,
        addr,
        app,
    })
}

fn worker(server: &tiny_http::Server, app: &App, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => serve_one(app, req),
            Ok(None) => {}
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn serve_one(app: &App, mut req: tiny_http::Request) {
    let started = Instant::now();
    let info = match read_request(&mut req, app.max_body_bytes()) {
        Ok(info) => info,
        Err(reply) => {
            send(req, reply);
            return;
        }
    };
    let reply = catch_unwind(AssertUnwindSafe(|| app.handle(&info, Instant::now())))
        .unwrap_or_else(|_| Reply::error(500, "internal_error", "internal server error"));
    if app.access_log() {
        eprintln!(
            "{} {} -> {} ({} ms)",
            info.method,
            info.path,
            reply.status,
            started.elapsed().as_millis()
        );
    }
    send(req, reply);
}

fn read_request(req: &mut tiny_http::Request, max_body: usize) -> Result<Request, Reply> {
    let method = req.method().to_string().to_ascii_uppercase();
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|h| {
            (
                h.field.to_string().to_ascii_lowercase(),
                h.value.to_string(),
            )
        })
        .collect();

    let mut body = Vec::new();
    if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        if req.body_length().is_some_and(|n| n > max_body) {
            return Err(Reply::error(
                413,
                "body_too_large",
                "the request body is too large",
            ));
        }
        let limit = max_body as u64 + 1;
        if req.as_reader().take(limit).read_to_end(&mut body).is_err() {
            return Err(Reply::error(400, "bad_request", "could not read the request body"));
        }
        if body.len() > max_body {
            return Err(Reply::error(
                413,
                "body_too_large",
                "the request body is too large",
            ));
        }
    }
    Ok(Request {
        method,
        path,
        headers,
        body,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{generate_key, hash_key};
    use crate::config::{ApiKey, Permissions};
    use serde_json::{json, Value as Json};
    use std::io::Write;
    use std::net::TcpStream;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn http(addr: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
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
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap();
        (status, body.to_string())
    }

    #[test]
    fn serves_real_http_requests() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("s.zdb")).unwrap();
        let secret = generate_key("sec").unwrap();
        let port = free_port();
        let mut cfg = Config::with_keys(vec![ApiKey {
            name: "admin".into(),
            hash: hash_key(&secret),
            permissions: Permissions::Admin,
            rate_per_sec: 0,
            burst: 0,
        }]);
        cfg.listen = format!("127.0.0.1:{port}");
        cfg.workers = 2;
        let handle = start(cfg, db).unwrap();
        let addr = handle.addr().to_string();
        let auth = format!("Bearer {secret}");
        let headers = [("Authorization", auth.as_str()), ("Content-Type", "application/json")];

        let (s, body) = http(&addr, "GET", "/v1/health", &[], "");
        assert_eq!(s, 200);
        assert!(body.contains("\"ok\""));

        let (s, _) = http(&addr, "POST", "/v1/query", &[], r#"{"sql":"SELECT 1"}"#);
        assert_eq!(s, 401);

        let (s, _) = http(
            &addr,
            "POST",
            "/v1/query",
            &headers,
            r#"{"sql":"CREATE TABLE t (id INT PRIMARY KEY, name TEXT)"}"#,
        );
        assert_eq!(s, 200);
        let (s, _) = http(
            &addr,
            "POST",
            "/v1/query",
            &headers,
            r#"{"sql":"INSERT INTO t VALUES (?, ?)","params":[1,"Arman"]}"#,
        );
        assert_eq!(s, 200);
        let (s, body) = http(
            &addr,
            "POST",
            "/v1/query",
            &headers,
            r#"{"sql":"SELECT name FROM t WHERE id = ?","params":[1]}"#,
        );
        assert_eq!(s, 200);
        let j: Json = serde_json::from_str(&body).unwrap();
        assert_eq!(j["rows"], json!([["Arman"]]));

        let (s, body) = http(&addr, "OPTIONS", "/v1/query", &[("Origin", "https://x.example")], "");
        assert_eq!(s, 204);
        assert!(body.is_empty());

        handle.shutdown();
    }
}