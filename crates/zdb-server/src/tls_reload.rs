// SPDX-License-Identifier: BUSL-1.1
//! A server certificate that follows renewals without a restart.
//!
//! The certificate and key files are compared with what is loaded every
//! `check_every`. A changed pair is used only if it loads and the key
//! belongs to the certificate. A half-written replacement (new certificate,
//! old key) is ignored until the pair is complete, so a renewal never causes
//! an outage. Connections already open keep the certificate they started with.

use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock, Weak};
use std::thread;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;

use crate::tls::{load_certs, load_private_key, TUNNEL_ALPN};

/// How often the certificate files are compared with what is loaded.
pub const DEFAULT_CHECK_EVERY: Duration = Duration::from_secs(30);

type Snapshot = (Vec<u8>, Vec<u8>);

fn snapshot(cert: &Path, key: &Path) -> Result<Snapshot, String> {
    let c = fs::read(cert).map_err(|e| format!("cannot read {}: {e}", cert.display()))?;
    let k = fs::read(key).map_err(|e| format!("cannot read {}: {e}", key.display()))?;
    Ok((c, k))
}

fn load_certified(cert: &Path, key: &Path, provider: &CryptoProvider) -> Result<CertifiedKey, String> {
    let chain = load_certs(cert)?;
    let private = load_private_key(key)?;
    let signing = provider
        .key_provider
        .load_private_key(private)
        .map_err(|e| format!("unusable private key: {e}"))?;
    let certified = CertifiedKey::new(chain, signing);
    certified
        .keys_match()
        .map_err(|e| format!("the certificate and key do not match: {e}"))?;
    Ok(certified)
}

#[derive(Debug)]
struct Reloading {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Reloading {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|g| Arc::clone(&g))
    }
}

/// A TLS 1.3 server configuration (ALPN `zikriyon-tunnel/1`) whose
/// certificate is re-read from `cert` and `key` when the files change.
pub fn server_config_reloading(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    server_config_reloading_every(cert, key, DEFAULT_CHECK_EVERY)
}

/// Like [`server_config_reloading`] with an explicit check interval.
pub fn server_config_reloading_every(
    cert: &Path,
    key: &Path,
    check_every: Duration,
) -> Result<Arc<ServerConfig>, String> {
    build_reloading(cert, key, check_every, false)
}

/// A TLS configuration for serving the HTTP API to browsers and web clients: TLS 1.2 and 1.3,
/// ALPN `http/1.1`, certificate reloaded when the files change.
pub fn server_config_https_reloading(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    build_reloading(cert, key, DEFAULT_CHECK_EVERY, true)
}

fn build_reloading(
    cert: &Path,
    key: &Path,
    check_every: Duration,
    https: bool,
) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let first = load_certified(cert, key, &provider)?;
    let mut seen = snapshot(cert, key)?;
    let resolver = Arc::new(Reloading {
        current: RwLock::new(Arc::new(first)),
    });

    let versions: &[&rustls::SupportedProtocolVersion] =
        if https { rustls::ALL_VERSIONS } else { &[&rustls::version::TLS13] };
    let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    cfg.alpn_protocols = if https { vec![b"http/1.1".to_vec()] } else { vec![TUNNEL_ALPN.to_vec()] };

    // The watcher holds only a weak reference: when the configuration is
    // dropped, the thread ends by itself.
    let weak: Weak<Reloading> = Arc::downgrade(&resolver);
    let (cert, key) = (cert.to_path_buf(), key.to_path_buf());
    thread::Builder::new()
        .name("tls-reload".into())
        .spawn(move || {
            let mut last_bad: Option<Snapshot> = None;
            loop {
                thread::sleep(check_every);
                let Some(res) = weak.upgrade() else { return };
                let Ok(now) = snapshot(&cert, &key) else { continue };
                if now == seen || last_bad.as_ref() == Some(&now) {
                    continue;
                }
                match load_certified(&cert, &key, &provider) {
                    Ok(fresh) => {
                        if let Ok(mut w) = res.current.write() {
                            *w = Arc::new(fresh);
                        }
                        seen = now;
                        last_bad = None;
                        eprintln!("zikriyon-relay: loaded the renewed TLS certificate from {}", cert.display());
                    }
                    Err(e) => {
                        eprintln!("zikriyon-relay: the new TLS certificate is not usable yet ({e}); keeping the old one");
                        last_bad = Some(now);
                    }
                }
            }
        })
        .map_err(|e| format!("cannot start the certificate watcher: {e}"))?;

    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{client_config, fingerprint, server_name, ClientTrust};
    use rustls::{ClientConnection, ServerConnection};
    use std::time::Instant;

    struct Material {
        cert_pem: String,
        key_pem: String,
        fp: [u8; 32],
    }

    fn material() -> Material {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["relay.test".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        Material {
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
            fp: fingerprint(cert.der().as_ref()),
        }
    }

    /// A full in-memory handshake in which the client accepts only `fp`.
    fn pin_handshake_ok(cfg: &Arc<ServerConfig>, fp: [u8; 32]) -> bool {
        let cc = client_config(&ClientTrust::Pin(fp)).unwrap();
        let mut c = ClientConnection::new(cc, server_name("relay.test:1").unwrap()).unwrap();
        let mut s = ServerConnection::new(Arc::clone(cfg)).unwrap();
        for _ in 0..16 {
            let mut to_server = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut to_server).unwrap();
            }
            if !to_server.is_empty() {
                let mut rd = &to_server[..];
                while !rd.is_empty() {
                    s.read_tls(&mut rd).unwrap();
                }
                if s.process_new_packets().is_err() {
                    return false;
                }
            }
            let mut to_client = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut to_client).unwrap();
            }
            if !to_client.is_empty() {
                let mut rd = &to_client[..];
                while !rd.is_empty() {
                    c.read_tls(&mut rd).unwrap();
                }
                if c.process_new_packets().is_err() {
                    return false;
                }
            }
            if to_server.is_empty() && to_client.is_empty() {
                break;
            }
        }
        !c.is_handshaking() && !s.is_handshaking()
    }

    fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
        let start = Instant::now();
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {what}");
            thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_renewed_certificate_is_used_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let (a, b) = (material(), material());
        fs::write(&c, &a.cert_pem).unwrap();
        fs::write(&k, &a.key_pem).unwrap();
        let cfg = server_config_reloading_every(&c, &k, Duration::from_millis(100)).unwrap();
        assert!(pin_handshake_ok(&cfg, a.fp));
        assert!(!pin_handshake_ok(&cfg, b.fp));

        fs::write(&k, &b.key_pem).unwrap();
        fs::write(&c, &b.cert_pem).unwrap();
        wait_for("the renewed certificate", || pin_handshake_ok(&cfg, b.fp));
        assert!(!pin_handshake_ok(&cfg, a.fp), "the old certificate is no longer served");
    }

    #[test]
    fn a_half_written_replacement_keeps_the_old_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let (a, b) = (material(), material());
        fs::write(&c, &a.cert_pem).unwrap();
        fs::write(&k, &a.key_pem).unwrap();
        let cfg = server_config_reloading_every(&c, &k, Duration::from_millis(100)).unwrap();

        fs::write(&c, &b.cert_pem).unwrap(); // new certificate, old key: a mismatch
        thread::sleep(Duration::from_millis(600));
        assert!(pin_handshake_ok(&cfg, a.fp), "the old certificate keeps working");
        assert!(!pin_handshake_ok(&cfg, b.fp));

        fs::write(&k, &b.key_pem).unwrap(); // now the pair is complete
        wait_for("the completed pair", || pin_handshake_ok(&cfg, b.fp));
    }

    #[test]
    fn unusable_files_are_refused_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let (a, b) = (material(), material());
        fs::write(&c, &a.cert_pem).unwrap();
        fs::write(&k, &b.key_pem).unwrap();
        assert!(server_config_reloading(&c, &k).is_err(), "key from another certificate");
        assert!(server_config_reloading(&c, &dir.path().join("missing.pem")).is_err());
        fs::write(&k, "not a key").unwrap();
        assert!(server_config_reloading(&c, &k).is_err());
    }
}