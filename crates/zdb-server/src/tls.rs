// SPDX-License-Identifier: BUSL-1.1
//! TLS building blocks for the tunnel: rustls with the `ring` provider,
//! **TLS 1.3 only**, ALPN `zikriyon-tunnel/1`.
//!
//! The device (client) decides whom to trust:
//!
//! * [`ClientTrust::WebPki`]: certificates from public authorities (Let's Encrypt, ...)
//! * [`ClientTrust::CaFile`]: your own CA or a self-signed certificate file
//! * [`ClientTrust::Pin`]: exactly one certificate, identified by its SHA-256
//!   fingerprint. The handshake signature is still verified, so knowing the
//!   fingerprint is not enough to impersonate the relay. Expiry and host
//!   name are not checked in this mode (re-pin when you renew the certificate).

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::auth::{ct_eq, hex};

/// The application protocol name negotiated for tunnel connections.
pub const TUNNEL_ALPN: &[u8] = b"zikriyon-tunnel/1";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Read every certificate from a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: invalid certificate PEM: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{} contains no certificate", path.display()));
    }
    Ok(certs)
}

/// Read a private key (PKCS#8, PKCS#1 or SEC1) from a PEM file.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .map_err(|e| format!("{}: invalid key PEM: {e}", path.display()))?
        .ok_or_else(|| format!("{} contains no private key", path.display()))
}

/// SHA-256 of a certificate's DER encoding.
pub fn fingerprint(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// `sha256:<64 hex digits>`.
pub fn format_fingerprint(fp: &[u8; 32]) -> String {
    format!("sha256:{}", hex(fp))
}

/// Parse a fingerprint. Accepts an optional `sha256:` prefix, upper or lower
/// case, and `:` separators between bytes (as printed by many tools).
pub fn parse_fingerprint(s: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    let t = t.strip_prefix("sha256:").unwrap_or(t);
    let clean: String = t
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("a fingerprint must be 64 hex digits (SHA-256)".into());
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "a fingerprint must be 64 hex digits (SHA-256)".to_string())?;
    }
    Ok(out)
}

/// The name to put in the TLS handshake for a relay address (`host:port`).
pub fn server_name(relay_addr: &str) -> Result<ServerName<'static>, String> {
    let host = relay_addr.rsplit_once(':').map_or(relay_addr, |(h, _)| h);
    ServerName::try_from(host.to_string()).map_err(|_| format!("'{host}' is not a valid server name"))
}

/// A TLS configuration for the relay (the server side).
pub fn server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("the certificate and key do not match, or are invalid: {e}"))?;
    cfg.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// Whom the device trusts as the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientTrust {
    /// Certificates from public authorities.
    WebPki,
    /// Certificates in this PEM file are the trust anchors.
    CaFile(PathBuf),
    /// Exactly the certificate with this SHA-256 fingerprint.
    Pin([u8; 32]),
}

/// A TLS configuration for the device (the client side).
pub fn client_config(trust: &ClientTrust) -> Result<Arc<ClientConfig>, String> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS setup failed: {e}"))?;
    let mut cfg = match trust {
        ClientTrust::WebPki => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        ClientTrust::CaFile(path) => {
            let mut roots = RootCertStore::empty();
            for cert in load_certs(path)? {
                roots
                    .add(cert)
                    .map_err(|e| format!("{}: unusable certificate: {e}", path.display()))?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        ClientTrust::Pin(fp) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                pin: *fp,
                provider: provider(),
            }))
            .with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// Accepts exactly one certificate (by fingerprint) but still checks the
/// handshake signature with it.
#[derive(Debug)]
struct PinnedVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(end_entity.as_ref());
        if ct_eq(&got, &self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the relay's certificate does not match the pinned fingerprint".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};
    use std::io::{Read, Write};

    struct Pem {
        _dir: tempfile::TempDir,
        cert: PathBuf,
        key: PathBuf,
        der: Vec<u8>,
    }

    fn make(names: &[&str], expired: bool) -> Pem {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        if expired {
            params.not_before = rcgen::date_time_ymd(1999, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let cert = params.self_signed(&key_pair).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cp, kp) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cp, cert.pem()).unwrap();
        std::fs::write(&kp, key_pair.serialize_pem()).unwrap();
        Pem {
            _dir: dir,
            cert: cp,
            key: kp,
            der: cert.der().to_vec(),
        }
    }

    fn connect(srv: &Pem, trust: ClientTrust, host: &str) -> (ClientConnection, ServerConnection) {
        let sc = server_config(&srv.cert, &srv.key).unwrap();
        let cc = client_config(&trust).unwrap();
        (
            ClientConnection::new(cc, server_name(host).unwrap()).unwrap(),
            ServerConnection::new(sc).unwrap(),
        )
    }

    /// Move bytes between the two ends until nothing more happens.
    fn pump(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), rustls::Error> {
        for _ in 0..32 {
            let mut to_server = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut to_server).unwrap();
            }
            if !to_server.is_empty() {
                let mut rd = &to_server[..];
                while !rd.is_empty() {
                    s.read_tls(&mut rd).unwrap();
                }
                s.process_new_packets()?;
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
                c.process_new_packets()?;
            }
            if to_server.is_empty() && to_client.is_empty() {
                break;
            }
        }
        Ok(())
    }

    fn handshake_ok(c: &mut ClientConnection, s: &mut ServerConnection) -> bool {
        pump(c, s).is_ok() && !c.is_handshaking() && !s.is_handshaking()
    }

    #[test]
    fn certificates_and_keys_load_and_must_match() {
        let a = make(&["relay.test"], false);
        let b = make(&["relay.test"], false);
        assert_eq!(load_certs(&a.cert).unwrap().len(), 1);
        load_private_key(&a.key).unwrap();
        server_config(&a.cert, &a.key).unwrap();
        assert!(server_config(&a.cert, &b.key).is_err(), "a key from another certificate");

        let junk = a.cert.with_file_name("junk.pem");
        std::fs::write(&junk, "not a pem file").unwrap();
        assert!(load_certs(&junk).is_err());
        assert!(load_private_key(&junk).is_err());
        assert!(load_certs(Path::new("/no/such/file.pem")).is_err());
        assert!(server_config(&junk, &a.key).is_err());
    }

    #[test]
    fn fingerprints_roundtrip_and_accept_common_spellings() {
        let a = make(&["relay.test"], false);
        let fp = fingerprint(&a.der);
        let text = format_fingerprint(&fp);
        assert!(text.starts_with("sha256:") && text.len() == 7 + 64);
        assert_eq!(parse_fingerprint(&text).unwrap(), fp);
        assert_eq!(parse_fingerprint(&text[7..]).unwrap(), fp);
        let colons: Vec<String> = text.as_bytes()[7..]
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).to_uppercase())
            .collect();
        assert_eq!(parse_fingerprint(&colons.join(":")).unwrap(), fp);
        for bad in ["", "sha256:", "abcd", &"g".repeat(64), &"a".repeat(63)] {
            assert!(parse_fingerprint(bad).is_err(), "{bad:?}");
        }
        let other = fingerprint(&make(&["relay.test"], false).der);
        assert_ne!(fp, other);
    }

    #[test]
    fn server_names_come_from_relay_addresses() {
        assert!(server_name("relay.example.com:7861").is_ok());
        assert!(server_name("127.0.0.1:7861").is_ok());
        assert!(server_name("relay.example.com").is_ok());
        assert!(server_name("bad name:1").is_err());
    }

    #[test]
    fn a_trusted_certificate_gives_an_encrypted_tls13_connection() {
        let srv = make(&["relay.test"], false);
        let (mut c, mut s) = connect(&srv, ClientTrust::CaFile(srv.cert.clone()), "relay.test:7861");
        assert!(handshake_ok(&mut c, &mut s));
        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(c.alpn_protocol(), Some(TUNNEL_ALPN));
        assert_eq!(s.alpn_protocol(), Some(TUNNEL_ALPN));

        c.writer().write_all(b"hello tunnel").unwrap();
        pump(&mut c, &mut s).unwrap();
        let mut buf = [0u8; 64];
        let n = s.reader().read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello tunnel");

        s.writer().write_all(b"and back").unwrap();
        pump(&mut c, &mut s).unwrap();
        let n = c.reader().read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"and back");
    }

    #[test]
    fn pinning_accepts_only_the_pinned_certificate() {
        let srv = make(&["relay.test"], false);
        let good = ClientTrust::Pin(fingerprint(&srv.der));
        // any host name works: the pin is the identity
        let (mut c, mut s) = connect(&srv, good, "anything.example:7861");
        assert!(handshake_ok(&mut c, &mut s));

        let other = make(&["relay.test"], false);
        let wrong = ClientTrust::Pin(fingerprint(&other.der));
        let (mut c, mut s) = connect(&srv, wrong, "relay.test:7861");
        assert!(!handshake_ok(&mut c, &mut s), "a different certificate must be refused");
    }

    #[test]
    fn untrusted_certificates_are_refused() {
        let srv = make(&["relay.test"], false);

        let (mut c, mut s) = connect(&srv, ClientTrust::WebPki, "relay.test:7861");
        assert!(!handshake_ok(&mut c, &mut s), "a self-signed certificate is not publicly trusted");

        let stranger = make(&["relay.test"], false);
        let (mut c, mut s) = connect(&srv, ClientTrust::CaFile(stranger.cert.clone()), "relay.test:7861");
        assert!(!handshake_ok(&mut c, &mut s), "trusting a different certificate");

        let (mut c, mut s) = connect(&srv, ClientTrust::CaFile(srv.cert.clone()), "other.test:7861");
        assert!(!handshake_ok(&mut c, &mut s), "the certificate is for another host name");
    }

    #[test]
    fn expired_certificates_are_refused() {
        let srv = make(&["relay.test"], true);
        let (mut c, mut s) = connect(&srv, ClientTrust::CaFile(srv.cert.clone()), "relay.test:7861");
        assert!(!handshake_ok(&mut c, &mut s));
    }

    #[test]
    fn the_server_rejects_non_tls_traffic() {
        let srv = make(&["relay.test"], false);
        let mut s = ServerConnection::new(server_config(&srv.cert, &srv.key).unwrap()).unwrap();
        let mut data = &b"GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n"[..];
        while !data.is_empty() {
            if s.read_tls(&mut data).unwrap() == 0 {
                break;
            }
        }
        assert!(s.process_new_packets().is_err());
    }
}