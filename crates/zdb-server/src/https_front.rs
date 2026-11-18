// SPDX-License-Identifier: BUSL-1.1
//! Native HTTPS for the HTTP API (`zikriyon tls enable`).
//!
//! A TLS front listens on the configured address, finishes the TLS handshake
//! (TLS 1.2 and 1.3, ALPN `http/1.1`, certificate reloaded when the files
//! change) and forwards the decrypted bytes to the ordinary HTTP server on
//! the loopback address. The settings live in `zikriyon-tls.json` next to the
//! configuration file.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::{Connection, ServerConnection};
use serde_json::{json, Value as Json};

use crate::tls::{fingerprint, format_fingerprint, load_certs, server_config};
use crate::tls_bridge::{start, ServerConfig};
use crate::tls_reload::server_config_https_reloading;

/// File name of the HTTPS settings, next to the configuration file.
pub const TLS_FILE: &str = "zikriyon-tls.json";
/// Where the HTTPS front listens unless told otherwise.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:7443";
const MAX_CONNECTIONS: usize = 512;
const IDLE: Duration = Duration::from_secs(60);

/// Contents of `zikriyon-tls.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsSettings {
    /// Address to listen on, for example `0.0.0.0:443`.
    pub listen: String,
    /// Certificate chain (PEM).
    pub cert: String,
    /// Private key (PEM).
    pub key: String,
}

/// Path of the HTTPS settings for a configuration file.
pub fn settings_path(config: &Path) -> PathBuf {
    config.parent().unwrap_or_else(|| Path::new("")).join(TLS_FILE)
}

impl HttpsSettings {
    /// The file contents.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(&json!({"listen": self.listen, "cert": self.cert, "key": self.key}))
            .unwrap_or_default();
        s.push('\n');
        s
    }

    /// Parse the file contents.
    pub fn from_json(text: &str) -> Result<HttpsSettings, String> {
        let j: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let o = j.as_object().ok_or("the file must be a JSON object")?;
        for k in o.keys() {
            if !["listen", "cert", "key"].contains(&k.as_str()) {
                return Err(format!("unknown setting \"{k}\""));
            }
        }
        let text = |k: &str| {
            o.get(k)
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("\"{k}\" must be a non-empty string"))
        };
        let listen = match o.get("listen") {
            None => DEFAULT_LISTEN.to_string(),
            Some(_) => text("listen")?,
        };
        listen
            .parse::<SocketAddr>()
            .map_err(|_| format!("\"listen\" must look like 0.0.0.0:443 (got {listen})"))?;
        Ok(HttpsSettings { listen, cert: text("cert")?, key: text("key")? })
    }

    /// Read the file.
    pub fn load(path: &Path) -> Result<HttpsSettings, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        HttpsSettings::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Write the file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        std::fs::write(path, self.to_json()).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// Certificate and key paths (relative ones are relative to the file's folder).
    pub fn resolve(&self, file: &Path) -> (PathBuf, PathBuf) {
        let base = file.parent().unwrap_or_else(|| Path::new(""));
        (base.join(&self.cert), base.join(&self.key))
    }
}

// ---- the front ------------------------------------------------------------------

fn proxy(plain: TcpStream, backend: SocketAddr) -> io::Result<()> {
    let upstream = TcpStream::connect_timeout(&backend, Duration::from_secs(5))?;
    let _ = upstream.set_nodelay(true);
    plain.set_read_timeout(Some(IDLE))?;
    upstream.set_read_timeout(Some(IDLE))?;
    let (mut client_in, mut client_out) = (plain.try_clone()?, plain);
    let (mut server_in, mut server_out) = (upstream.try_clone()?, upstream);
    let up = thread::spawn(move || {
        let _ = io::copy(&mut client_in, &mut server_out);
        let _ = server_out.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut server_in, &mut client_out);
    let _ = client_out.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

fn handle(sock: TcpStream, cfg: Arc<ServerConfig>, backend: SocketAddr) -> io::Result<()> {
    let conn = ServerConnection::new(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {e}")))?;
    // No ALPN requirement: older clients send none.
    let plain = start(Connection::from(conn), sock, None)?;
    proxy(plain, backend)
}

/// Listen on `listen` and forward decrypted connections to `backend`.
pub fn spawn(listen: &str, cfg: Arc<ServerConfig>, backend: SocketAddr) -> Result<(), String> {
    let listener = TcpListener::bind(listen).map_err(|e| format!("cannot listen on {listen} for HTTPS: {e}"))?;
    thread::Builder::new()
        .name("zikriyon-https".into())
        .spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            for conn in listener.incoming() {
                let Ok(sock) = conn else {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let (cfg, active2) = (Arc::clone(&cfg), Arc::clone(&active));
                let spawned = thread::Builder::new().name("zikriyon-https-conn".into()).spawn(move || {
                    let _ = handle(sock, cfg, backend);
                    active2.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            }
        })
        .map_err(|e| format!("cannot start the HTTPS listener: {e}"))?;
    Ok(())
}

/// Called by `zikriyon serve`: start HTTPS if `zikriyon-tls.json` exists.
/// `backend_addr` is the address of the plain HTTP server (`host:port`).
pub fn start_for_serve(backend_addr: &str, config_path: &Path) -> Result<(), String> {
    let file = settings_path(config_path);
    if !file.exists() {
        return Ok(());
    }
    let settings = HttpsSettings::load(&file)?;
    let (cert, key) = settings.resolve(&file);
    let cfg = server_config_https_reloading(&cert, &key)?;
    let (host, port) = backend_addr
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?)))
        .ok_or_else(|| format!("cannot read the HTTP port from '{backend_addr}'"))?;
    let ip = host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()
        .filter(|i| !i.is_unspecified())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    spawn(&settings.listen, cfg, SocketAddr::new(ip, port))?;
    println!("HTTPS: listening on {} (certificate {}, reloaded automatically)", settings.listen, cert.display());
    if !ip.is_loopback() {
        println!("WARNING: the plain HTTP port ({backend_addr}) is reachable from the network too. Set \"listen\" in zikriyon.json to 127.0.0.1:{port}.");
    }
    Ok(())
}

// ---- command line ---------------------------------------------------------------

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

/// `zikriyon tls enable --cert FILE --key FILE [--listen ADDR] | disable | status  [--config FILE]`
pub fn tls_cmd(args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("usage: zikriyon tls enable --cert FILE --key FILE [--listen 0.0.0.0:443] | disable | status  [--config FILE]".into());
    };
    let flags = parse_flags(rest, &["config", "cert", "key", "listen"])?;
    let config = PathBuf::from(flag(&flags, "config").unwrap_or("zikriyon.json"));
    let file = settings_path(&config);
    match sub.as_str() {
        "enable" => {
            let abs = |p: &str| {
                std::fs::canonicalize(p)
                    .map(|c| c.to_string_lossy().into_owned())
                    .map_err(|e| format!("cannot find {p}: {e}"))
            };
            let settings = HttpsSettings {
                listen: flag(&flags, "listen").unwrap_or(DEFAULT_LISTEN).to_string(),
                cert: abs(flag(&flags, "cert").ok_or("--cert is required")?)?,
                key: abs(flag(&flags, "key").ok_or("--key is required")?)?,
            };
            HttpsSettings::from_json(&settings.to_json())?; // validates the listen address
            let (c, k) = settings.resolve(&file);
            server_config(&c, &k)?; // the files must load and belong together
            settings.save(&file)?;
            let certs = load_certs(&c)?;
            println!("HTTPS enabled on {}", settings.listen);
            println!("  settings    : {}", file.display());
            println!("  fingerprint : {}", format_fingerprint(&fingerprint(certs[0].as_ref())));
            println!("The certificate files are re-read automatically when they change.");
            println!("Restart `zikriyon serve` (or: sudo systemctl restart zikriyondb) to apply it.");
            Ok(())
        }
        "disable" => {
            if !file.exists() {
                return Err(format!("{} does not exist; HTTPS is not enabled", file.display()));
            }
            std::fs::remove_file(&file).map_err(|e| format!("cannot remove {}: {e}", file.display()))?;
            println!("HTTPS settings removed. Restart `zikriyon serve` to apply it.");
            Ok(())
        }
        "status" => {
            if file.exists() {
                let s = HttpsSettings::load(&file)?;
                println!("HTTPS: enabled on {} (certificate {})", s.listen, s.cert);
            } else {
                println!("HTTPS: not enabled (run: zikriyon tls enable --cert FILE --key FILE)");
            }
            Ok(())
        }
        other => Err(format!("unknown tls command '{other}' (use enable, disable or status)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::hash_key;
    use crate::config::{ApiKey, Config, Permissions};
    use crate::tls::{load_certs as load, server_name};
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use std::io::{Read, Write};
    use zdb_engine::Database;

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    struct Fx {
        dir: tempfile::TempDir,
        cert: PathBuf,
        key: PathBuf,
        front: SocketAddr,
        server: crate::server::ServerHandle,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let (cp, kp) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cp, cert.pem()).unwrap();
        std::fs::write(&kp, key_pair.serialize_pem()).unwrap();

        let backend_port = free_port();
        let mut cfg = Config::with_keys(vec![ApiKey {
            name: "admin".into(),
            hash: hash_key("k"),
            permissions: Permissions::Admin,
            rate_per_sec: 0,
            burst: 0,
        }]);
        cfg.listen = format!("127.0.0.1:{backend_port}");
        let db = Database::create(dir.path().join("t.zdb")).unwrap();
        let server = crate::server::start(cfg, db).unwrap();

        let front: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let tls = server_config_https_reloading(&cp, &kp).unwrap();
        spawn(&front.to_string(), tls, format!("127.0.0.1:{backend_port}").parse().unwrap()).unwrap();
        Fx { dir, cert: cp, key: kp, front, server }
    }

    fn client(cert: &Path, tls12: bool) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        for c in load(cert).unwrap() {
            roots.add(c).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let b = ClientConfig::builder_with_provider(provider);
        let b = if tls12 {
            b.with_protocol_versions(&[&rustls::version::TLS12]).unwrap()
        } else {
            b.with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        };
        let mut cfg = b.with_root_certificates(roots).with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    /// One HTTPS request with `Connection: close`; returns the whole response.
    fn https(f: &Fx, cfg: Arc<ClientConfig>, request: &str) -> String {
        let sock = TcpStream::connect(f.front).unwrap();
        let conn = Connection::from(ClientConnection::new(cfg, server_name("localhost:1").unwrap()).unwrap());
        let mut s = start(conn, sock, Some(b"http/1.1")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).to_string()
    }

    const HEALTH: &str = "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    #[test]
    fn the_api_answers_over_https_with_tls_1_3_and_tls_1_2() {
        let f = fx();
        for tls12 in [false, true] {
            let r = https(&f, client(&f.cert, tls12), HEALTH);
            assert!(r.starts_with("HTTP/1.1 200"), "tls12={tls12}: {r}");
            assert!(r.contains("\"ok\"") && r.contains("alter_table"), "{r}");
        }
        f.server.shutdown();
    }

    #[test]
    fn large_bodies_and_keys_pass_through_the_front() {
        let f = fx();
        let sql = format!("SELECT 1 /* {} */", "x".repeat(40_000));
        let body = serde_json::json!({ "sql": sql }).to_string();
        let req = format!(
            "POST /v1/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer k\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let r = https(&f, client(&f.cert, false), &req);
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("[[1]]"), "{}", &r[..r.len().min(300)]);
        let wrong = req.replace("Bearer k", "Bearer wrong");
        assert!(https(&f, client(&f.cert, false), &wrong).starts_with("HTTP/1.1 401"));
        f.server.shutdown();
    }

    #[test]
    fn plain_http_and_untrusted_clients_never_get_an_answer() {
        let f = fx();
        let mut s = TcpStream::connect(f.front).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(HEALTH.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert!(!String::from_utf8_lossy(&out).contains("200 OK"), "plain HTTP must not be served");

        // a client that does not trust the certificate is refused at the handshake
        let other = tempfile::tempdir().unwrap();
        let kp = rcgen::KeyPair::generate().unwrap();
        let stranger = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&kp).unwrap();
        let sp = other.path().join("s.pem");
        std::fs::write(&sp, stranger.pem()).unwrap();
        let sock = TcpStream::connect(f.front).unwrap();
        let conn = Connection::from(ClientConnection::new(client(&sp, false), server_name("localhost:1").unwrap()).unwrap());
        assert!(start(conn, sock, Some(b"http/1.1")).is_err());
        let _ = (&f.key, &f.dir);
        f.server.shutdown();
    }

    #[test]
    fn settings_roundtrip_and_mistakes() {
        let s = HttpsSettings { listen: "0.0.0.0:443".into(), cert: "c.pem".into(), key: "k.pem".into() };
        assert_eq!(HttpsSettings::from_json(&s.to_json()).unwrap(), s);
        let d = HttpsSettings::from_json(r#"{"cert": "c", "key": "k"}"#).unwrap();
        assert_eq!(d.listen, DEFAULT_LISTEN);
        for bad in ["nope", "[]", r#"{"cert": "c"}"#, r#"{"key": "k"}"#, r#"{"cert": "c", "key": "k", "listen": "localhost"}"#,
                    r#"{"cert": "c", "key": "k", "listen": ""}"#, r#"{"cert": "c", "key": "k", "typo": 1}"#] {
            assert!(HttpsSettings::from_json(bad).is_err(), "{bad}");
        }
        let (c, k) = s.resolve(Path::new("/etc/zik/zikriyon-tls.json"));
        assert_eq!((c, k), (PathBuf::from("/etc/zik/c.pem"), PathBuf::from("/etc/zik/k.pem")));
    }

    #[test]
    fn the_command_line_enables_checks_and_disables() {
        let dir = tempfile::tempdir().unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key_pair).unwrap();
        let other = rcgen::KeyPair::generate().unwrap();
        let (c, k, wrong) = (dir.path().join("c.pem"), dir.path().join("k.pem"), dir.path().join("w.pem"));
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key_pair.serialize_pem()).unwrap();
        std::fs::write(&wrong, other.serialize_pem()).unwrap();
        let cfg = dir.path().join("zikriyon.json");
        let args = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (cs, ks, ws, cp) = (c.to_str().unwrap(), k.to_str().unwrap(), wrong.to_str().unwrap(), cfg.to_str().unwrap());

        assert!(tls_cmd(&args(&["enable", "--cert", cs, "--key", ws, "--config", cp])).is_err(), "a key from another certificate");
        assert!(tls_cmd(&args(&["enable", "--cert", cs, "--config", cp])).is_err());
        assert!(tls_cmd(&args(&["enable", "--cert", cs, "--key", ks, "--listen", "nope", "--config", cp])).is_err());
        assert!(!settings_path(&cfg).exists(), "bad input writes nothing");
        tls_cmd(&args(&["enable", "--cert", cs, "--key", ks, "--listen", "127.0.0.1:8443", "--config", cp])).unwrap();
        tls_cmd(&args(&["status", "--config", cp])).unwrap();
        assert_eq!(HttpsSettings::load(&settings_path(&cfg)).unwrap().listen, "127.0.0.1:8443");
        tls_cmd(&args(&["disable", "--config", cp])).unwrap();
        assert!(tls_cmd(&args(&["disable", "--config", cp])).is_err());
        assert!(tls_cmd(&args(&["frobnicate"])).is_err());
        assert!(tls_cmd(&[]).is_err());
    }
}
