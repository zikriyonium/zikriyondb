// SPDX-License-Identifier: BUSL-1.1
//! How the relay talks to a new tunnel connection. The first byte decides:
//!
//! * `0x16`: a TLS handshake (decrypted through `zdb_server::tls_bridge`);
//! * `G`: an HTTP upgrade (`GET /zikriyon-tunnel ...`), accepted only from
//!   this machine, where a reverse proxy (Caddy) has already terminated TLS;
//! * anything else: plain tunnel frames (refused when TLS is required).

use std::io::{self, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use zdb_server::tls_bridge::accept_tls;
use zdb_server::tunnel_http::{read_head, MAX_HEAD, UPGRADE_PATH, UPGRADE_PROTOCOL};

use crate::server::TlsSettings;

fn refuse(kind: io::ErrorKind, msg: &str) -> io::Error {
    io::Error::new(kind, msg.to_string())
}

/// Decide how to talk to a new tunnel connection and return the stream that
/// carries tunnel frames.
pub fn prepare_connection(stream: TcpStream, tls: Option<&TlsSettings>) -> io::Result<TcpStream> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut first = [0u8; 1];
    if stream.peek(&mut first)? == 0 {
        return Err(refuse(io::ErrorKind::UnexpectedEof, "closed before sending anything"));
    }
    match first[0] {
        0x16 => match tls {
            Some(t) => accept_tls(stream, Arc::clone(&t.config)),
            None => Err(refuse(io::ErrorKind::PermissionDenied, "TLS is not enabled on this relay")),
        },
        b'G' => {
            let local = stream.peer_addr().map(|a| a.ip().is_loopback()).unwrap_or(false);
            if !local {
                return Err(refuse(
                    io::ErrorKind::PermissionDenied,
                    "HTTP tunnel upgrades are accepted only from a local proxy",
                ));
            }
            accept_upgrade(stream)
        }
        _ if tls.is_some_and(|t| t.required) => Err(refuse(
            io::ErrorKind::PermissionDenied,
            "plain connections are not accepted (TLS is required)",
        )),
        _ => {
            stream.set_read_timeout(None)?;
            Ok(stream)
        }
    }
}

fn valid_upgrade(head: &str) -> bool {
    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return false;
    };
    let mut parts = request_line.split(' ');
    if parts.next() != Some("GET")
        || parts.next() != Some(UPGRADE_PATH)
        || parts.next() != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        return false;
    }
    let (mut upgrade, mut connection) = (false, false);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "upgrade" => upgrade |= value.eq_ignore_ascii_case(UPGRADE_PROTOCOL),
            "connection" => {
                connection |= value.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
            }
            _ => {}
        }
    }
    upgrade && connection
}

fn accept_upgrade(mut stream: TcpStream) -> io::Result<TcpStream> {
    let head = read_head(&mut stream, MAX_HEAD)?;
    if !valid_upgrade(&head) {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        return Err(refuse(io::ErrorKind::InvalidData, "not a valid tunnel upgrade request"));
    }
    stream.write_all(
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {UPGRADE_PROTOCOL}\r\n\r\n"
        )
        .as_bytes(),
    )?;
    stream.set_read_timeout(None)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_upgrade_request_is_valid() {
        let good = "GET /zikriyon-tunnel HTTP/1.1\r\nHost: r\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n";
        assert!(valid_upgrade(good));
        // header names and tokens are case-insensitive, extra headers are fine
        assert!(valid_upgrade(
            "GET /zikriyon-tunnel HTTP/1.1\r\nconnection: keep-alive, UPGRADE\r\nUPGRADE: Zikriyon-Tunnel/1\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n"
        ));
        for bad in [
            "POST /zikriyon-tunnel HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n",
            "GET /other HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n",
            "GET /zikriyon-tunnel?x=1 HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n",
            "GET /zikriyon-tunnel HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n",
            "GET /zikriyon-tunnel HTTP/1.1\r\nUpgrade: zikriyon-tunnel/1\r\n\r\n",
            "GET /zikriyon-tunnel HTTP/1.1\r\nConnection: Upgrade\r\n\r\n",
            "GET /zikriyon-tunnel HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            "",
        ] {
            assert!(!valid_upgrade(bad), "{bad:?}");
        }
    }
}
