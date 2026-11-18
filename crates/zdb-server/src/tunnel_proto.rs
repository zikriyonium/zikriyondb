// SPDX-License-Identifier: BUSL-1.1
//! The wire protocol between a Zikriyon server (for example on a phone) and
//! the relay. One long-lived TCP connection carries many requests.
//!
//! ```text
//! frame = type (1 byte) | id (8 bytes, big endian) | length (4 bytes) | payload
//! ```
//!
//! | Type | Direction | Payload |
//! |---|---|---|
//! | `Hello` | server → relay | JSON `{v, subdomain, token}` |
//! | `HelloOk` | relay → server | JSON `{public_url}` |
//! | `HelloErr` | relay → server | JSON `{message, fatal}` |
//! | `Request` | relay → server | HTTP request (see [`encode_request`]) |
//! | `Response` | server → relay | HTTP response, same `id` as the request |
//! | `Ping` / `Pong` | either | empty |

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};

/// Protocol version carried in `Hello`.
pub const PROTOCOL_VERSION: u32 = 1;
/// Largest payload either side will accept.
pub const MAX_FRAME_BYTES: usize = 18 * 1024 * 1024;
/// Largest `Hello` payload.
pub const MAX_HELLO_BYTES: usize = 4096;

const HEADER_LEN: usize = 13;
const MAX_HEAD_JSON: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
const FRAME_DEADLINE: Duration = Duration::from_secs(30);

/// The kind of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    /// First frame from the server.
    Hello = 1,
    /// The relay accepted the server.
    HelloOk = 2,
    /// The relay refused the server.
    HelloErr = 3,
    /// An HTTP request to answer.
    Request = 4,
    /// The answer to a request.
    Response = 5,
    /// Keep-alive probe.
    Ping = 6,
    /// Answer to a ping.
    Pong = 7,
}

impl FrameType {
    fn from_u8(b: u8) -> Option<FrameType> {
        Some(match b {
            1 => FrameType::Hello,
            2 => FrameType::HelloOk,
            3 => FrameType::HelloErr,
            4 => FrameType::Request,
            5 => FrameType::Response,
            6 => FrameType::Ping,
            7 => FrameType::Pong,
            _ => return None,
        })
    }
}

/// One protocol frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// What the frame is.
    pub kind: FrameType,
    /// Request id (0 for connection-level frames).
    pub id: u64,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn is_retry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Write one frame (a single `write_all`, then flush).
pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err(invalid("frame is too large"));
    }
    let mut buf = Vec::with_capacity(HEADER_LEN + frame.payload.len());
    buf.push(frame.kind as u8);
    buf.extend_from_slice(&frame.id.to_be_bytes());
    buf.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&frame.payload);
    w.write_all(&buf)?;
    w.flush()
}

/// Fill `buf`, retrying through read timeouts, but not forever.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<()> {
    let deadline = Instant::now() + FRAME_DEADLINE;
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed in the middle of a frame",
                ))
            }
            Ok(n) => got += n,
            Err(e) if is_retry(&e) => {
                if Instant::now() > deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out in the middle of a frame",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read one frame whose payload is at most `max_payload` bytes.
///
/// * `Ok(None)`: the peer closed the connection cleanly between frames.
/// * `Err` with kind `WouldBlock`/`TimedOut`: nothing arrived before the
///   socket's read timeout (no data was consumed).
///
/// Once the first byte of a frame arrives, the whole frame is read (or the
/// connection is reported broken), so the stream never goes out of step.
pub fn read_frame_max<R: Read>(r: &mut R, max_payload: usize) -> io::Result<Option<Frame>> {
    let mut first = [0u8; 1];
    loop {
        match r.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let mut rest = [0u8; HEADER_LEN - 1];
    read_full(r, &mut rest)?;
    let kind = FrameType::from_u8(first[0]).ok_or_else(|| invalid("unknown frame type"))?;
    let mut id = [0u8; 8];
    id.copy_from_slice(&rest[0..8]);
    let len = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]) as usize;
    if len > max_payload.min(MAX_FRAME_BYTES) {
        return Err(invalid("frame is too large"));
    }
    let mut payload = vec![0u8; len];
    read_full(r, &mut payload)?;
    Ok(Some(Frame {
        kind,
        id: u64::from_be_bytes(id),
        payload,
    }))
}

/// [`read_frame_max`] with the protocol's largest allowed payload.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Frame>> {
    read_frame_max(r, MAX_FRAME_BYTES)
}

/// `true` if the error only means "no data yet".
pub fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

// ---- HTTP request / response payloads -----------------------------------------------

/// An HTTP request carried through the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRequest {
    /// `GET`, `POST`, ...
    pub method: String,
    /// Path without the query string.
    pub path: String,
    /// Header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// Raw body.
    pub body: Vec<u8>,
}

/// An HTTP response carried back through the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelResponse {
    /// Status code (100 to 599).
    pub status: u16,
    /// Header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// Raw body.
    pub body: Vec<u8>,
}

fn headers_json(h: &[(String, String)]) -> Json {
    Json::Array(h.iter().map(|(k, v)| json!([k, v])).collect())
}

fn headers_from(j: Option<&Json>) -> Result<Vec<(String, String)>, String> {
    let arr = j
        .and_then(Json::as_array)
        .ok_or("\"headers\" must be a list")?;
    if arr.len() > MAX_HEADERS {
        return Err("too many headers".into());
    }
    arr.iter()
        .map(|p| {
            let pair = p
                .as_array()
                .filter(|a| a.len() == 2)
                .ok_or("each header must be a [name, value] pair")?;
            match (pair[0].as_str(), pair[1].as_str()) {
                (Some(k), Some(v)) => Ok((k.to_string(), v.to_string())),
                _ => Err("header names and values must be strings".to_string()),
            }
        })
        .collect()
}

fn pack(head: &Json, body: &[u8]) -> Vec<u8> {
    let h = head.to_string();
    let mut out = Vec::with_capacity(4 + h.len() + body.len());
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(body);
    out
}

fn unpack(payload: &[u8]) -> Result<(Json, &[u8]), String> {
    if payload.len() < 4 {
        return Err("payload is too short".into());
    }
    let n = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if n > MAX_HEAD_JSON || payload.len() < 4 + n {
        return Err("invalid header length".into());
    }
    let head = serde_json::from_slice(&payload[4..4 + n])
        .map_err(|e| format!("invalid header JSON: {e}"))?;
    Ok((head, &payload[4 + n..]))
}

/// Serialize a request: `u32 header_len | header JSON | body`.
pub fn encode_request(r: &TunnelRequest) -> Vec<u8> {
    pack(
        &json!({ "method": r.method, "path": r.path, "headers": headers_json(&r.headers) }),
        &r.body,
    )
}

/// Parse a request payload.
pub fn decode_request(payload: &[u8]) -> Result<TunnelRequest, String> {
    let (head, body) = unpack(payload)?;
    let method = head["method"].as_str().ok_or("missing method")?.to_string();
    let path = head["path"].as_str().ok_or("missing path")?.to_string();
    if method.is_empty() || method.len() > 16 || !path.starts_with('/') {
        return Err("invalid method or path".into());
    }
    Ok(TunnelRequest {
        method,
        path,
        headers: headers_from(head.get("headers"))?,
        body: body.to_vec(),
    })
}

/// Serialize a response: `u32 header_len | header JSON | body`.
pub fn encode_response(r: &TunnelResponse) -> Vec<u8> {
    pack(
        &json!({ "status": r.status, "headers": headers_json(&r.headers) }),
        &r.body,
    )
}

/// Parse a response payload.
pub fn decode_response(payload: &[u8]) -> Result<TunnelResponse, String> {
    let (head, body) = unpack(payload)?;
    let status = head["status"]
        .as_u64()
        .filter(|s| (100..=599).contains(s))
        .ok_or("invalid status")? as u16;
    Ok(TunnelResponse {
        status,
        headers: headers_from(head.get("headers"))?,
        body: body.to_vec(),
    })
}

// ---- handshake payloads --------------------------------------------------------------

/// The `Hello` payload.
pub fn encode_hello(subdomain: &str, token: &str) -> Vec<u8> {
    json!({ "v": PROTOCOL_VERSION, "subdomain": subdomain, "token": token })
        .to_string()
        .into_bytes()
}

/// Parse a `Hello` payload into `(subdomain, token)`.
pub fn decode_hello(payload: &[u8]) -> Result<(String, String), String> {
    let j: Json = serde_json::from_slice(payload).map_err(|e| format!("invalid hello: {e}"))?;
    if j["v"].as_u64() != Some(u64::from(PROTOCOL_VERSION)) {
        return Err("unsupported protocol version".into());
    }
    let sub = j["subdomain"].as_str().ok_or("missing subdomain")?;
    let token = j["token"].as_str().ok_or("missing token")?;
    Ok((sub.to_string(), token.to_string()))
}

/// The `HelloOk` payload.
pub fn encode_hello_ok(public_url: &str) -> Vec<u8> {
    json!({ "public_url": public_url }).to_string().into_bytes()
}

/// The public URL announced in `HelloOk` (empty if absent).
pub fn decode_hello_ok(payload: &[u8]) -> String {
    serde_json::from_slice::<Json>(payload)
        .ok()
        .and_then(|j| j["public_url"].as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The `HelloErr` payload. `fatal` means "do not retry".
pub fn encode_hello_err(message: &str, fatal: bool) -> Vec<u8> {
    json!({ "message": message, "fatal": fatal })
        .to_string()
        .into_bytes()
}

/// Parse a `HelloErr` payload into `(message, fatal)`.
pub fn decode_hello_err(payload: &[u8]) -> (String, bool) {
    let j: Json = serde_json::from_slice(payload).unwrap_or(Json::Null);
    (
        j["message"].as_str().unwrap_or("refused").to_string(),
        j["fatal"].as_bool().unwrap_or(false),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(kind: FrameType, id: u64, payload: &[u8]) -> Frame {
        Frame {
            kind,
            id,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn frames_roundtrip() {
        let frames = [
            frame(FrameType::Request, u64::MAX, b"hello"),
            frame(FrameType::Ping, 0, b""),
            frame(FrameType::Response, 7, &[0u8; 100_000]),
        ];
        let mut wire = Vec::new();
        for f in &frames {
            write_frame(&mut wire, f).unwrap();
        }
        let mut cur = Cursor::new(wire);
        for f in &frames {
            assert_eq!(&read_frame(&mut cur).unwrap().unwrap(), f);
        }
        assert!(read_frame(&mut cur).unwrap().is_none(), "clean EOF between frames");
    }

    #[test]
    fn broken_streams_are_reported() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame(FrameType::Request, 1, b"abcdef")).unwrap();

        let mut cut = Cursor::new(wire[..wire.len() - 2].to_vec());
        assert!(read_frame(&mut cut).is_err(), "truncated payload");
        let mut cut = Cursor::new(wire[..5].to_vec());
        assert!(read_frame(&mut cut).is_err(), "truncated header");

        let mut bad = wire.clone();
        bad[0] = 99;
        assert!(read_frame(&mut Cursor::new(bad)).is_err(), "unknown type");
    }

    #[test]
    fn size_limits_are_enforced_before_allocating() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame(FrameType::Hello, 0, &[1u8; 5000])).unwrap();
        assert!(read_frame_max(&mut Cursor::new(wire.clone()), MAX_HELLO_BYTES).is_err());
        assert!(read_frame(&mut Cursor::new(wire)).is_ok());

        // A header that claims 4 GiB must be rejected without allocating it.
        let mut huge = vec![FrameType::Request as u8];
        huge.extend_from_slice(&1u64.to_be_bytes());
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(read_frame(&mut Cursor::new(huge)).is_err());

        let too_big = frame(FrameType::Request, 1, &vec![0u8; MAX_FRAME_BYTES + 1]);
        assert!(write_frame(&mut Vec::new(), &too_big).is_err());
    }

    #[test]
    fn request_and_response_codecs() {
        let body: Vec<u8> = (0..=255).collect();
        let req = TunnelRequest {
            method: "POST".into(),
            path: "/v1/query".into(),
            headers: vec![("authorization".into(), "Bearer x".into()), ("x-a".into(), "ü".into())],
            body: body.clone(),
        };
        assert_eq!(decode_request(&encode_request(&req)).unwrap(), req);
        let resp = TunnelResponse {
            status: 201,
            headers: vec![("content-type".into(), "application/json".into())],
            body,
        };
        assert_eq!(decode_response(&encode_response(&resp)).unwrap(), resp);
    }

    #[test]
    fn malformed_payloads_are_rejected() {
        assert!(decode_request(b"").is_err());
        assert!(decode_request(&[0, 0, 0, 200, 1]).is_err(), "header longer than payload");
        assert!(decode_request(&pack(&json!({"method": "GET"}), b"")).is_err());
        assert!(decode_request(&pack(&json!({"method": "GET", "path": "x", "headers": []}), b"")).is_err());
        assert!(decode_request(&pack(&json!({"method": "GET", "path": "/", "headers": [["a"]]}), b"")).is_err());
        let many: Vec<Json> = (0..101).map(|i| json!(["h", i.to_string()])).collect();
        assert!(decode_request(&pack(&json!({"method": "GET", "path": "/", "headers": many}), b"")).is_err());
        assert!(decode_response(&pack(&json!({"status": 99, "headers": []}), b"")).is_err());
        assert!(decode_response(&pack(&json!({"status": 600, "headers": []}), b"")).is_err());
    }

    #[test]
    fn handshake_payloads() {
        assert_eq!(
            decode_hello(&encode_hello("myshop", "tok")).unwrap(),
            ("myshop".to_string(), "tok".to_string())
        );
        assert!(decode_hello(br#"{"v": 99, "subdomain": "a", "token": "b"}"#).is_err());
        assert!(decode_hello(br#"{"v": 1, "token": "b"}"#).is_err());
        assert!(decode_hello(b"nope").is_err());
        assert_eq!(decode_hello_ok(&encode_hello_ok("https://a.b")), "https://a.b");
        assert_eq!(decode_hello_ok(b"garbage"), "");
        assert_eq!(decode_hello_err(&encode_hello_err("no", true)), ("no".to_string(), true));
        assert_eq!(decode_hello_err(b"garbage"), ("refused".to_string(), false));
    }
}