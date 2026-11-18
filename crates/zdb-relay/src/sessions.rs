// SPDX-License-Identifier: BUSL-1.1
//! Live tunnel connections and request forwarding.

use std::collections::HashMap;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zdb_server::tunnel_proto::{
    encode_request, write_frame, Frame, FrameType, TunnelRequest, TunnelResponse, MAX_FRAME_BYTES,
};

/// Why a request could not be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardError {
    /// The device is not connected (or just disconnected).
    Offline,
    /// The device did not answer in time.
    Timeout,
    /// Too many requests are already waiting on this device.
    Busy,
    /// The request does not fit in a frame.
    TooLarge,
}

/// One connected device.
pub struct Session {
    /// Unique per connection.
    pub id: u64,
    /// The device's subdomain.
    pub subdomain: String,
    writer: Mutex<TcpStream>,
    /// A separate handle used only to shut the socket down.
    control: TcpStream,
    pending: Mutex<HashMap<u64, Sender<TunnelResponse>>>,
    next_request: AtomicU64,
    closed: AtomicBool,
    max_inflight: usize,
}

impl Session {
    /// Wrap an accepted, authenticated connection.
    pub fn new(id: u64, subdomain: String, stream: &TcpStream, max_inflight: usize) -> io::Result<Session> {
        Ok(Session {
            id,
            subdomain,
            writer: Mutex::new(stream.try_clone()?),
            control: stream.try_clone()?,
            pending: Mutex::new(HashMap::new()),
            next_request: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            max_inflight,
        })
    }

    /// `true` once the connection is gone.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Send one frame to the device.
    pub fn send_frame(&self, frame: &Frame) -> io::Result<()> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        write_frame(&mut *w, frame)
    }

    /// Close the connection and fail every waiting request.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.control.shutdown(Shutdown::Both);
        // Dropping the senders wakes every waiter with "disconnected".
        self.pending.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    /// Hand a response to whoever is waiting for request `id`.
    pub fn deliver(&self, id: u64, response: TunnelResponse) {
        let tx = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
        if let Some(tx) = tx {
            let _ = tx.send(response);
        }
    }

    /// Forward a request and wait for the device's answer.
    pub fn forward(&self, req: &TunnelRequest, timeout: Duration) -> Result<TunnelResponse, ForwardError> {
        if self.is_closed() {
            return Err(ForwardError::Offline);
        }
        let payload = encode_request(req);
        if payload.len() > MAX_FRAME_BYTES {
            return Err(ForwardError::TooLarge);
        }
        let (tx, rx) = mpsc::channel();
        let id = {
            let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if p.len() >= self.max_inflight {
                return Err(ForwardError::Busy);
            }
            let id = self.next_request.fetch_add(1, Ordering::SeqCst);
            p.insert(id, tx);
            id
        };
        let sent = self.send_frame(&Frame {
            kind: FrameType::Request,
            id,
            payload,
        });
        if sent.is_err() {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            self.close();
            return Err(ForwardError::Offline);
        }
        match rx.recv_timeout(timeout) {
            Ok(resp) => Ok(resp),
            Err(RecvTimeoutError::Timeout) => {
                self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                Err(ForwardError::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(ForwardError::Offline),
        }
    }
}

/// All connected devices, by subdomain.
#[derive(Default)]
pub struct Sessions {
    map: Mutex<HashMap<String, Arc<Session>>>,
    next_id: AtomicU64,
}

impl Sessions {
    /// An empty registry.
    pub fn new() -> Sessions {
        Sessions::default()
    }

    /// A fresh session id.
    pub fn next_session_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Register a session; returns the one it replaced, if any.
    pub fn insert(&self, s: Arc<Session>) -> Option<Arc<Session>> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(s.subdomain.clone(), s)
    }

    /// The live session for `subdomain`.
    pub fn get(&self, subdomain: &str) -> Option<Arc<Session>> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(subdomain)
            .filter(|s| !s.is_closed())
            .cloned()
    }

    /// Remove `subdomain`, but only if it still points at session `id`
    /// (a newer connection may have replaced it).
    pub fn remove_if(&self, subdomain: &str, id: u64) {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if m.get(subdomain).is_some_and(|s| s.id == id) {
            m.remove(subdomain);
        }
    }

    /// Number of registered sessions.
    pub fn count(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Close every session (used at shutdown).
    pub fn close_all(&self) {
        let all: Vec<Arc<Session>> = self
            .map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for s in all {
            s.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use zdb_server::tunnel_proto::read_frame;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    fn req() -> TunnelRequest {
        TunnelRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![],
            body: vec![],
        }
    }

    fn ok(body: &str) -> TunnelResponse {
        TunnelResponse {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn forward_gets_the_matching_answer() {
        let (relay_side, mut device) = pair();
        let session = Arc::new(Session::new(1, "demo".into(), &relay_side, 4).unwrap());
        let s2 = Arc::clone(&session);
        let waiter = thread::spawn(move || s2.forward(&req(), Duration::from_secs(5)));

        let f = read_frame(&mut device).unwrap().unwrap();
        assert_eq!(f.kind, FrameType::Request);
        session.deliver(f.id, ok("hi"));
        assert_eq!(waiter.join().unwrap().unwrap().body, b"hi");
    }

    #[test]
    fn unanswered_requests_time_out_and_clean_up() {
        let (relay_side, _device) = pair();
        let session = Session::new(1, "demo".into(), &relay_side, 4).unwrap();
        assert_eq!(
            session.forward(&req(), Duration::from_millis(100)).unwrap_err(),
            ForwardError::Timeout
        );
        assert!(session.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn closing_fails_waiters_and_blocks_new_requests() {
        let (relay_side, _device) = pair();
        let session = Arc::new(Session::new(1, "demo".into(), &relay_side, 4).unwrap());
        let s2 = Arc::clone(&session);
        let waiter = thread::spawn(move || s2.forward(&req(), Duration::from_secs(5)));
        thread::sleep(Duration::from_millis(100));
        session.close();
        assert_eq!(waiter.join().unwrap().unwrap_err(), ForwardError::Offline);
        assert_eq!(session.forward(&req(), Duration::from_secs(1)).unwrap_err(), ForwardError::Offline);
        assert!(session.is_closed());
    }

    #[test]
    fn in_flight_requests_are_capped_per_device() {
        let (relay_side, _device) = pair();
        let session = Arc::new(Session::new(1, "demo".into(), &relay_side, 2).unwrap());
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let s = Arc::clone(&session);
            waiters.push(thread::spawn(move || s.forward(&req(), Duration::from_millis(600))));
        }
        thread::sleep(Duration::from_millis(150));
        assert_eq!(
            session.forward(&req(), Duration::from_secs(1)).unwrap_err(),
            ForwardError::Busy
        );
        for w in waiters {
            assert_eq!(w.join().unwrap().unwrap_err(), ForwardError::Timeout);
        }
    }

    #[test]
    fn registry_replaces_and_removes_carefully() {
        let sessions = Sessions::new();
        let (a, _a2) = pair();
        let (b, _b2) = pair();
        let first = Arc::new(Session::new(sessions.next_session_id(), "demo".into(), &a, 4).unwrap());
        let second = Arc::new(Session::new(sessions.next_session_id(), "demo".into(), &b, 4).unwrap());
        assert!(sessions.insert(Arc::clone(&first)).is_none());
        let replaced = sessions.insert(Arc::clone(&second)).unwrap();
        assert_eq!(replaced.id, first.id);
        assert_eq!(sessions.count(), 1);

        // The old session's cleanup must not remove the new one.
        sessions.remove_if("demo", first.id);
        assert_eq!(sessions.get("demo").unwrap().id, second.id);
        sessions.remove_if("demo", second.id);
        assert!(sessions.get("demo").is_none());
        assert_eq!(sessions.count(), 0);

        sessions.insert(Arc::clone(&first));
        sessions.close_all();
        assert!(sessions.get("demo").is_none(), "closed sessions are not served");
    }
}