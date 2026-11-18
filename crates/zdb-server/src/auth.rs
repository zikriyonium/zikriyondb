// SPDX-License-Identifier: BUSL-1.1
//! API keys: generation, hashing and checking.
//!
//! Only the SHA-256 hash of a key is ever stored. Keys are 256 bits of
//! randomness, so a plain hash (no salt or slow KDF) is appropriate.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::config::ApiKey;

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// SHA-256 of the key, as lowercase hex.
pub fn hash_key(key: &str) -> String {
    hex(&Sha256::digest(key.as_bytes()))
}

/// Cryptographically secure random bytes from the operating system.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("cannot open /dev/urandom: {e}"))?;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf)
            .map_err(|e| format!("cannot read random bytes: {e}"))?;
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        // Windows: BCryptGenRandom through getrandom, the same source ring uses.
        let mut buf = vec![0u8; n];
        getrandom::getrandom(&mut buf).map_err(|e| format!("cannot read random bytes: {e}"))?;
        Ok(buf)
    }
}

/// A new random key such as `zk_pub_<64 hex chars>`. `kind` is cosmetic
/// (`sec` for server-side keys, `pub` for keys that appear in web pages).
pub fn generate_key(kind: &str) -> Result<String, String> {
    Ok(format!("zk_{kind}_{}", hex(&random_bytes(32)?)))
}

/// Compare two byte strings without stopping at the first difference.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Looks keys up by their hash.
#[derive(Debug)]
pub struct Authenticator {
    keys: Vec<ApiKey>,
}

impl Authenticator {
    /// Build from the configured keys.
    pub fn new(keys: Vec<ApiKey>) -> Self {
        Authenticator { keys }
    }

    /// The key whose hash matches `token`, if any. Every configured key is
    /// compared, so timing does not reveal which one was close.
    pub fn authenticate(&self, token: &str) -> Option<&ApiKey> {
        let h = hash_key(token);
        let mut found = None;
        for k in &self.keys {
            if ct_eq(k.hash.as_bytes(), h.as_bytes()) {
                found = Some(k);
            }
        }
        found
    }
}

/// The API key from request headers (names already lower-cased):
/// `Authorization: Bearer <key>` or `X-Zikriyon-Key: <key>`.
pub fn bearer_token(headers: &[(String, String)]) -> Option<String> {
    for (name, value) in headers {
        if name == "authorization" {
            let v = value.trim();
            if v.len() > 7 && v[..7].eq_ignore_ascii_case("bearer ") {
                return Some(v[7..].trim().to_string());
            }
        } else if name == "x-zikriyon-key" {
            let v = value.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Permissions;

    fn key(name: &str, secret: &str) -> ApiKey {
        ApiKey {
            name: name.to_string(),
            hash: hash_key(secret),
            permissions: Permissions::Admin,
            rate_per_sec: 0,
            burst: 0,
        }
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hash_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn generated_keys_look_right_and_differ() {
        let a = generate_key("pub").unwrap();
        let b = generate_key("pub").unwrap();
        assert!(a.starts_with("zk_pub_"));
        assert_eq!(a.len(), "zk_pub_".len() + 64);
        assert_ne!(a, b);
        assert!(a["zk_pub_".len()..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn authenticator_finds_the_right_key() {
        let auth = Authenticator::new(vec![key("one", "secret-1"), key("two", "secret-2")]);
        assert_eq!(auth.authenticate("secret-2").unwrap().name, "two");
        assert_eq!(auth.authenticate("secret-1").unwrap().name, "one");
        assert!(auth.authenticate("secret-3").is_none());
        assert!(auth.authenticate("").is_none());
    }

    #[test]
    fn token_extraction() {
        let h = |n: &str, v: &str| vec![(n.to_string(), v.to_string())];
        assert_eq!(bearer_token(&h("authorization", "Bearer abc")).as_deref(), Some("abc"));
        assert_eq!(bearer_token(&h("authorization", "bearer  abc ")).as_deref(), Some("abc"));
        assert_eq!(bearer_token(&h("x-zikriyon-key", "abc")).as_deref(), Some("abc"));
        assert_eq!(bearer_token(&h("authorization", "Basic abc")), None);
        assert_eq!(bearer_token(&h("authorization", "Bearer")), None);
        assert_eq!(bearer_token(&[]), None);
    }
}