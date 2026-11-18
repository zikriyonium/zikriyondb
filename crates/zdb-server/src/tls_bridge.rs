// SPDX-License-Identifier: BUSL-1.1
//! TLS bridges: wrap a TCP connection in TLS and hand back the *decrypted*
//! stream as an ordinary local `TcpStream`.
//!
//! The TLS handshake is completed before the function returns, so a peer
//! with a bad certificate, the wrong application protocol (ALPN), or plain
//! text instead of TLS is rejected here and never reaches the application.
//! Afterwards three small threads move bytes:
//!
//! * TLS socket to local stream (decrypting),
//! * local stream to TLS socket (encrypting),
//! * a writer that puts encrypted records on the socket in order.
//!
//! When either side closes, everything is torn down.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

pub use rustls::{ClientConfig, ServerConfig};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection, ServerConnection};

use crate::tls::TUNNEL_ALPN;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CHUNK: usize = 16 * 1024;
/// Encrypted bytes allowed to wait for the socket before the sender is slowed down.
const MAX_PENDING_OUT: usize = 1024 * 1024;

fn io_err(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}

fn tls_err(e: rustls::Error) -> io::Error {
    io_err(io::ErrorKind::InvalidData, format!("TLS error: {e}"))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn is_retry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Two connected local sockets. Only a connection that really came from our
/// own `connect` is accepted (another local process cannot slip in).
fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let client = TcpStream::connect(addr)?;
    let expected = client.local_addr()?;
    for _ in 0..8 {
        let (server, peer) = listener.accept()?;
        if peer == expected {
            return Ok((client, server));
        }
    }
    Err(io_err(
        io::ErrorKind::PermissionDenied,
        "unexpected connection to the local bridge",
    ))
}

/// Run the TLS handshake to completion (or fail within the timeout).
fn handshake(conn: &mut Connection, sock: &mut TcpStream) -> io::Result<()> {
    sock.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    sock.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    while conn.is_handshaking() {
        if Instant::now() > deadline {
            return Err(io_err(io::ErrorKind::TimedOut, "the TLS handshake timed out"));
        }
        while conn.wants_write() {
            conn.write_tls(sock)?;
        }
        if conn.is_handshaking() && conn.wants_read() {
            if conn.read_tls(sock)? == 0 {
                return Err(io_err(
                    io::ErrorKind::UnexpectedEof,
                    "the connection closed during the TLS handshake",
                ));
            }
            if let Err(e) = conn.process_new_packets() {
                let _ = conn.write_tls(sock); // let the peer see the alert
                return Err(tls_err(e));
            }
        }
    }
    while conn.wants_write() {
        conn.write_tls(sock)?;
    }
    Ok(())
}

/// Encrypted bytes headed for the socket, in order.
#[derive(Clone)]
struct Out {
    tx: Sender<Vec<u8>>,
    pending: Arc<AtomicUsize>,
}

/// Move everything the connection wants to send into the writer's queue.
/// Must be called while holding the connection lock, so that record order
/// is the order of generation.
fn flush_locked(conn: &mut Connection, out: &Out) -> bool {
    let mut buf = Vec::new();
    while conn.wants_write() {
        if conn.write_tls(&mut buf).is_err() {
            return false;
        }
    }
    if buf.is_empty() {
        return true;
    }
    let n = buf.len();
    out.pending.fetch_add(n, Ordering::SeqCst);
    if out.tx.send(buf).is_err() {
        out.pending.fetch_sub(n, Ordering::SeqCst);
        return false;
    }
    true
}

fn socket_writer(mut sock: TcpStream, rx: Receiver<Vec<u8>>, pending: Arc<AtomicUsize>, ctl: TcpStream) {
    for chunk in rx {
        let n = chunk.len();
        let ok = sock.write_all(&chunk).is_ok();
        pending.fetch_sub(n, Ordering::SeqCst);
        if !ok {
            break;
        }
    }
    let _ = ctl.shutdown(Shutdown::Both);
}

fn tls_to_plain(
    conn: Arc<Mutex<Connection>>,
    mut sock: TcpStream,
    mut plain: TcpStream,
    out: Out,
    app_closed: Arc<AtomicBool>,
) {
    let mut raw = vec![0u8; CHUNK];
    let mut plaintext = vec![0u8; CHUNK];
    loop {
        let n = match sock.read(&mut raw) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if is_retry(&e) => {
                if app_closed.load(Ordering::SeqCst) {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        let mut delivered: Vec<u8> = Vec::new();
        let mut closed = false;
        {
            let mut c = lock(&conn);
            let mut rd = &raw[..n];
            while !rd.is_empty() {
                match c.read_tls(&mut rd) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => {
                        closed = true;
                        break;
                    }
                }
                if c.process_new_packets().is_err() {
                    closed = true;
                    break;
                }
                loop {
                    match c.reader().read(&mut plaintext) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(k) => delivered.extend_from_slice(&plaintext[..k]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            closed = true;
                            break;
                        }
                    }
                }
                if closed {
                    break;
                }
            }
            // alerts, key updates and close_notify replies
            if !flush_locked(&mut c, &out) {
                closed = true;
            }
        }
        if !delivered.is_empty() && plain.write_all(&delivered).is_err() {
            break;
        }
        if closed {
            break;
        }
    }
    let _ = plain.shutdown(Shutdown::Both);
}

fn plain_to_tls(
    conn: Arc<Mutex<Connection>>,
    mut plain: TcpStream,
    ctl: TcpStream,
    out: Out,
    app_closed: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        // Back-pressure: do not queue unlimited encrypted data.
        let mut waited = 0u32;
        while out.pending.load(Ordering::SeqCst) > MAX_PENDING_OUT && waited < 30_000 {
            thread::sleep(Duration::from_millis(1));
            waited += 1;
        }
        let n = match plain.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut c = lock(&conn);
        if c.writer().write_all(&buf[..n]).is_err() || !flush_locked(&mut c, &out) {
            break;
        }
    }
    app_closed.store(true, Ordering::SeqCst);
    {
        let mut c = lock(&conn);
        c.send_close_notify();
        let _ = flush_locked(&mut c, &out);
    }
    // Give the writer a moment to send close_notify, then half-close.
    let start = Instant::now();
    while out.pending.load(Ordering::SeqCst) > 0 && start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(5));
    }
    let _ = ctl.shutdown(Shutdown::Write);
}

pub(crate) fn start(mut conn: Connection, mut sock: TcpStream, alpn: Option<&[u8]>) -> io::Result<TcpStream> {
    let _ = sock.set_nodelay(true);
    handshake(&mut conn, &mut sock)?;
    if alpn.is_some_and(|want| conn.alpn_protocol() != Some(want)) {
        return Err(io_err(
            io::ErrorKind::InvalidData,
            "the peer does not speak the zikriyon tunnel protocol (ALPN mismatch)",
        ));
    }
    sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    sock.set_write_timeout(Some(Duration::from_secs(30)))?;

    let (app_end, bridge_end) = loopback_pair()?;
    let _ = app_end.set_nodelay(true);
    let _ = bridge_end.set_nodelay(true);
    // Plaintext that arrived together with the last handshake messages is
    // already inside rustls. No later socket read would ever bring it out,
    // so deliver it now (otherwise a fast first request is silently lost).
    let mut early = Vec::new();
    let mut peer_closed = false;
    let mut scratch = vec![0u8; CHUNK];
    loop {
        match conn.reader().read(&mut scratch) {
            Ok(0) => {
                peer_closed = true;
                break;
            }
            Ok(n) => early.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    if !early.is_empty() {
        (&bridge_end).write_all(&early)?;
    }
    if peer_closed {
        let _ = bridge_end.shutdown(Shutdown::Write);
    }

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let pending = Arc::new(AtomicUsize::new(0));
    let app_closed = Arc::new(AtomicBool::new(false));
    let conn = Arc::new(Mutex::new(conn));
    let out = Out {
        tx,
        pending: Arc::clone(&pending),
    };

    let writer_sock = sock.try_clone()?;
    let writer_ctl = sock.try_clone()?;
    let pump_ctl = sock.try_clone()?;
    let plain_for_reader = bridge_end.try_clone()?;

    thread::Builder::new().name("tls-writer".into()).spawn({
        let pending = Arc::clone(&pending);
        move || socket_writer(writer_sock, rx, pending, writer_ctl)
    })?;
    thread::Builder::new().name("tls-read".into()).spawn({
        let (conn, out, app_closed) = (Arc::clone(&conn), out.clone(), Arc::clone(&app_closed));
        move || tls_to_plain(conn, sock, plain_for_reader, out, app_closed)
    })?;
    thread::Builder::new()
        .name("tls-write".into())
        .spawn(move || plain_to_tls(conn, bridge_end, pump_ctl, out, app_closed))?;
    Ok(app_end)
}

/// Serve TLS on an accepted connection. Returns the decrypted stream.
pub fn accept_tls(sock: TcpStream, cfg: Arc<ServerConfig>) -> io::Result<TcpStream> {
    let conn = ServerConnection::new(cfg).map_err(tls_err)?;
    start(Connection::from(conn), sock, Some(TUNNEL_ALPN))
}

/// Start TLS on an outgoing connection. Returns the decrypted stream.
pub fn connect_tls(
    sock: TcpStream,
    cfg: Arc<ClientConfig>,
    name: ServerName<'static>,
) -> io::Result<TcpStream> {
    let conn = ClientConnection::new(cfg, name).map_err(tls_err)?;
    start(Connection::from(conn), sock, Some(TUNNEL_ALPN))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{client_config, fingerprint, server_config, server_name, ClientTrust};
    use std::net::SocketAddr;
    use std::path::PathBuf;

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
        Pki {
            _dir: dir,
            cert: cp,
            key: kp,
            der: cert.der().to_vec(),
        }
    }

    /// An echo server behind `accept_tls`. Every finished connection reports
    /// `Ok(())` (clean end) or `Err(reason)` (the handshake was refused).
    fn echo_server(p: &Pki) -> (SocketAddr, mpsc::Receiver<Result<(), String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = server_config(&p.cert, &p.key).unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else { continue };
                let (cfg, tx) = (Arc::clone(&cfg), tx.clone());
                thread::spawn(move || match accept_tls(sock, cfg) {
                    Ok(mut app) => {
                        let mut buf = [0u8; 8192];
                        loop {
                            match app.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if app.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = tx.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                    }
                });
            }
        });
        (addr, rx)
    }

    fn connect(addr: SocketAddr, trust: ClientTrust) -> io::Result<TcpStream> {
        let sock = TcpStream::connect(addr)?;
        let stream = connect_tls(
            sock,
            client_config(&trust).unwrap(),
            server_name("relay.test:1").unwrap(),
        )?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        Ok(stream)
    }

    fn payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
    }

    #[test]
    fn bytes_flow_both_ways_through_the_bridge() {
        let p = pki();
        let (addr, _rx) = echo_server(&p);
        let mut c = connect(addr, ClientTrust::CaFile(p.cert.clone())).unwrap();
        c.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        c.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn large_payloads_arrive_intact_in_both_directions() {
        let p = pki();
        let (addr, _rx) = echo_server(&p);
        let mut c = connect(addr, ClientTrust::CaFile(p.cert.clone())).unwrap();
        let data = payload(3 * 1024 * 1024, 7);

        let mut w = c.try_clone().unwrap();
        let sent = data.clone();
        let writer = thread::spawn(move || w.write_all(&sent).unwrap());
        let mut got = vec![0u8; data.len()];
        c.read_exact(&mut got).unwrap();
        writer.join().unwrap();
        assert!(got == data, "the echoed data differs from what was sent");
    }

    #[test]
    fn closing_the_client_ends_the_server_side() {
        let p = pki();
        let (addr, rx) = echo_server(&p);
        let mut c = connect(addr, ClientTrust::CaFile(p.cert.clone())).unwrap();
        c.write_all(b"x").unwrap();
        let mut b = [0u8; 1];
        c.read_exact(&mut b).unwrap();
        drop(c);
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), Ok(()));
    }

    #[test]
    fn many_connections_at_once_do_not_mix_up_their_data() {
        let p = pki();
        let (addr, _rx) = echo_server(&p);
        let cert = p.cert.clone();
        let handles: Vec<_> = (0..16u8)
            .map(|i| {
                let cert = cert.clone();
                thread::spawn(move || {
                    let mut c = connect(addr, ClientTrust::CaFile(cert)).unwrap();
                    let data = payload(20_000, i);
                    c.write_all(&data).unwrap();
                    let mut got = vec![0u8; data.len()];
                    c.read_exact(&mut got).unwrap();
                    assert!(got == data, "connection {i} received foreign data");
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn a_wrong_pin_fails_on_both_sides() {
        let p = pki();
        let (addr, rx) = echo_server(&p);
        assert!(connect(addr, ClientTrust::Pin([0u8; 32])).is_err());
        assert!(rx.recv_timeout(Duration::from_secs(10)).unwrap().is_err());

        // the right pin works
        let ok = connect(addr, ClientTrust::Pin(fingerprint(&p.der)));
        assert!(ok.is_ok());
    }

    #[test]
    fn plain_text_clients_never_reach_the_application() {
        let p = pki();
        let (addr, rx) = echo_server(&p);
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n").unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(10)).unwrap().is_err());
    }

    #[test]
    fn the_tunnel_protocol_name_is_required() {
        let p = pki();
        let (addr, rx) = echo_server(&p);
        let mut cfg = (*client_config(&ClientTrust::CaFile(p.cert.clone())).unwrap()).clone();
        cfg.alpn_protocols.clear();
        let sock = TcpStream::connect(addr).unwrap();
        let result = connect_tls(sock, Arc::new(cfg), server_name("relay.test:1").unwrap());
        assert!(result.is_err(), "the client refuses a peer without ALPN agreement");
        assert!(rx.recv_timeout(Duration::from_secs(10)).unwrap().is_err());
    }

    #[test]
    fn data_sent_right_after_the_handshake_is_not_lost() {
        let p = pki();
        let (addr, _rx) = echo_server(&p);
        for i in 0..40u8 {
            let mut c = connect(addr, ClientTrust::CaFile(p.cert.clone())).unwrap();
            let data = payload(300, i);
            c.write_all(&data).unwrap();
            let mut got = vec![0u8; data.len()];
            c.read_exact(&mut got).unwrap();
            assert!(got == data, "round {i}");
        }
    }

}
