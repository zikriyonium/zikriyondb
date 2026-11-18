// SPDX-License-Identifier: BUSL-1.1
//! The tunnel over HTTPS (port 443), for networks that block unusual ports.
//!
//! The device connects with ordinary TLS (ALPN `http/1.1`) to the relay's
//! public HTTPS address, where a reverse proxy (Caddy) holds the public
//! certificate, and sends one request:
//!
//! ```text
//! GET /zikriyon-tunnel HTTP/1.1
//! Host: relay.example.com
//! Connection: Upgrade
//! Upgrade: zikriyon-tunnel/1
//! ```
//!
//! The proxy forwards it to the relay, which answers `101 Switching
//! Protocols`. From then on both sides speak the normal tunnel frames.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection};

use crate::tls_bridge::{connect_tls, start, ClientConfig};

/// Path of the upgrade request.
pub const UPGRADE_PATH: &str = "/zikriyon-tunnel";
/// Protocol name in the `Upgrade` header.
pub const UPGRADE_PROTOCOL: &str = "zikriyon-tunnel/1";
/// Largest HTTP head (request or response) accepted.
pub const MAX_HEAD: usize = 8 * 1024;

const HTTP_ALPN: &[u8] = b"http/1.1";

/// `true` if a relay address (`host:port`) means "tunnel over HTTPS": port 443.
pub fn uses_https_transport(relay_addr: &str) -> bool {
    relay_addr.rsplit_once(':').is_some_and(|(_, port)| port == "443")
}

/// The upgrade request for `host`.
pub fn upgrade_request(host: &str) -> String {
    format!(
        "GET {UPGRADE_PATH} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n\
         Upgrade: {UPGRADE_PROTOCOL}\r\nUser-Agent: zikriyon\r\n\r\n"
    )
}

/// Read an HTTP head (up to and including the empty line), byte by byte, so
/// that nothing after it is consumed.
pub fn read_head<R: Read>(r: &mut R, max: usize) -> io::Result<String> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection closed before the HTTP head ended",
                ))
            }
            Ok(_) => head.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() >= max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the HTTP head is too large"));
        }
    }
    String::from_utf8(head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the HTTP head is not valid text"))
}

fn status_of(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// Connect with TLS and switch to the tunnel protocol over HTTP. Returns the
/// decrypted stream, positioned right after the `101` answer.
pub fn connect_upgrade(
    sock: TcpStream,
    cfg: Arc<ClientConfig>,
    name: ServerName<'static>,
    host: &str,
) -> io::Result<TcpStream> {
    let mut config = (*cfg).clone();
    config.alpn_protocols = vec![HTTP_ALPN.to_vec()];
    let conn = ClientConnection::new(Arc::new(config), name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {e}")))?;
    let mut stream = start(Connection::from(conn), sock, Some(HTTP_ALPN))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream
        .write_all(upgrade_request(host).as_bytes())
        .map_err(|e| io::Error::other(format!("cannot send the upgrade request: {e}")))?;
    let head = read_head(&mut stream, MAX_HEAD)
        .map_err(|e| io::Error::other(format!("no answer to the upgrade request: {e}")))?;
    match status_of(&head) {
        Some(101) => Ok(stream),
        Some(code) => Err(io::Error::other(format!(
            "the relay answered HTTP {code} instead of switching protocols \
             (is the proxy forwarding {UPGRADE_PATH} to the relay?)"
        ))),
        None => Err(io::Error::other("the answer to the upgrade request is not HTTP")),
    }
}

/// Connect the way the relay address asks: HTTPS upgrade for port 443,
/// native tunnel TLS otherwise.
pub fn connect_stream(
    sock: TcpStream,
    cfg: Arc<ClientConfig>,
    name: ServerName<'static>,
    relay_addr: &str,
) -> io::Result<TcpStream> {
    if uses_https_transport(relay_addr) {
        let host = relay_addr.rsplit_once(':').map_or(relay_addr, |(h, _)| h);
        connect_upgrade(sock, cfg, name, host)
    } else {
        connect_tls(sock, cfg, name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{client_config, server_config, server_name, ClientTrust};
    use crate::tls_bridge::ServerConfig;
    use rustls::ServerConnection;
    use std::net::{SocketAddr, TcpListener};
    use std::path::PathBuf;
    use std::thread;

    struct Pki {
        _dir: tempfile::TempDir,
        cert: PathBuf,
        key: PathBuf,
    }

    fn pki() -> Pki {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["relay.test".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cp, kp) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cp, cert.pem()).unwrap();
        std::fs::write(&kp, key_pair.serialize_pem()).unwrap();
        Pki { _dir: dir, cert: cp, key: kp }
    }

    /// A TLS server that behaves like a proxy: reads the head, sends `reply`,
    /// and after a 101 echoes five bytes.
    fn fake_proxy(p: &Pki, reply: &'static str) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg: ServerConfig = (*server_config(&p.cert, &p.key).unwrap()).clone();
        cfg.alpn_protocols = vec![HTTP_ALPN.to_vec()];
        let cfg = Arc::new(cfg);
        let handle = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let conn = Connection::from(ServerConnection::new(cfg).unwrap());
            let mut s = start(conn, sock, Some(HTTP_ALPN)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let head = read_head(&mut s, MAX_HEAD).unwrap();
            s.write_all(reply.as_bytes()).unwrap();
            if reply.starts_with("HTTP/1.1 101") {
                let mut b = [0u8; 5];
                s.read_exact(&mut b).unwrap();
                s.write_all(&b).unwrap();
            }
            head
        });
        (addr, handle)
    }

    fn client(p: &Pki, addr: SocketAddr) -> io::Result<TcpStream> {
        let sock = TcpStream::connect(addr).unwrap();
        let cfg = client_config(&ClientTrust::CaFile(p.cert.clone())).unwrap();
        connect_upgrade(sock, cfg, server_name("relay.test:443").unwrap(), "relay.test")
    }

    #[test]
    fn port_443_means_https_transport() {
        assert!(uses_https_transport("relay.example.com:443"));
        assert!(uses_https_transport("[::1]:443"));
        assert!(!uses_https_transport("relay.example.com:7861"));
        assert!(!uses_https_transport("relay.example.com"));
        assert!(!uses_https_transport("relay.example.com:4430"));
    }

    #[test]
    fn heads_are_read_exactly_and_bounded() {
        let mut data = &b"GET / HTTP/1.1\r\nA: b\r\n\r\nFRAME"[..];
        let head = read_head(&mut data, 1024).unwrap();
        assert!(head.ends_with("\r\n\r\n"));
        assert_eq!(data, b"FRAME", "nothing after the head is consumed");

        let mut big = vec![b'a'; 5000];
        assert!(read_head(&mut &big[..], 1024).is_err());
        big.clear();
        assert!(read_head(&mut &b"GET / HTTP/1.1\r\n"[..], 1024).is_err(), "unfinished head");
        assert_eq!(status_of("HTTP/1.1 101 Switching Protocols\r\n\r\n"), Some(101));
        assert_eq!(status_of("nonsense\r\n\r\n"), None);
    }

    #[test]
    fn the_request_names_the_protocol() {
        let r = upgrade_request("relay.test");
        assert!(r.starts_with("GET /zikriyon-tunnel HTTP/1.1\r\n"));
        assert!(r.contains("Host: relay.test\r\n") && r.ends_with("\r\n\r\n"));
    }

    #[test]
    fn the_upgrade_switches_to_raw_bytes_after_the_101() {
        let p = pki();
        let (addr, server) = fake_proxy(
            &p,
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n",
        );
        let mut s = client(&p, addr).unwrap();
        s.write_all(b"hello").unwrap();
        let mut got = [0u8; 5];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");
        let head = server.join().unwrap();
        assert!(head.starts_with("GET /zikriyon-tunnel HTTP/1.1\r\n"));
        assert!(head.contains("Host: relay.test\r\n"));
        assert!(head.contains("Upgrade: zikriyon-tunnel/1\r\n"));
        assert!(head.contains("Connection: Upgrade\r\n"));
    }

    #[test]
    fn other_answers_are_retryable_errors_not_identity_errors() {
        let p = pki();
        let (addr, server) = fake_proxy(&p, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        let err = client(&p, addr).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::InvalidData, "must not be treated as a rejected certificate");
        assert!(err.to_string().contains("502"), "{err}");
        server.join().unwrap();

        let (addr, server) = fake_proxy(&p, "garbage\r\n\r\n");
        let err = client(&p, addr).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }
}
