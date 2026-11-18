// SPDX-License-Identifier: BUSL-1.1
//! Password hashing: PBKDF2-HMAC-SHA256 with a random salt per password.
//!
//! Stored form: `pbkdf2-sha256$<iterations>$<salt hex>$<hash hex>`. The
//! iteration count is part of the string, so it can be raised later without
//! invalidating existing passwords.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::auth::{ct_eq, hex, random_bytes};

/// Iterations used for new passwords.
pub const DEFAULT_ITERATIONS: u32 = 150_000;
const MAX_ITERATIONS: u32 = 10_000_000;

static ITERATIONS: AtomicU32 = AtomicU32::new(DEFAULT_ITERATIONS);

/// Change the iteration count for new passwords (tests use a small value).
pub fn set_iterations(n: u32) {
    ITERATIONS.store(n.clamp(1, MAX_ITERATIONS), Ordering::Relaxed);
}

/// HMAC-SHA256 with the key schedule computed once.
struct HmacKey {
    inner: Sha256,
    outer: Sha256,
}

impl HmacKey {
    fn new(key: &[u8]) -> HmacKey {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        let mut outer = Sha256::new();
        outer.update(opad);
        HmacKey { inner, outer }
    }

    fn mac(&self, msg: &[u8]) -> [u8; 32] {
        let mut i = self.inner.clone();
        i.update(msg);
        let inner_hash = i.finalize();
        let mut o = self.outer.clone();
        o.update(inner_hash);
        o.finalize().into()
    }
}

/// PBKDF2-HMAC-SHA256 producing one 32-byte block.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let key = HmacKey::new(password);
    let mut first = salt.to_vec();
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = key.mac(&first);
    let mut t = u;
    for _ in 1..iterations {
        u = key.mac(&u);
        for i in 0..32 {
            t[i] ^= u[i];
        }
    }
    t
}

/// Hash a password for storage.
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = random_bytes(16)?;
    let iterations = ITERATIONS.load(Ordering::Relaxed);
    let hash = pbkdf2_sha256(password.as_bytes(), &salt, iterations);
    Ok(format!("pbkdf2-sha256${iterations}${}${}", hex(&salt), hex(&hash)))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
   if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Check a password against a stored hash (constant-time comparison).
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return false;
    }
    let (Some(salt), Some(want)) = (unhex(parts[2]), unhex(parts[3])) else {
        return false;
    };
    let got = pbkdf2_sha256(password.as_bytes(), &salt, iterations);
    ct_eq(&got, &want)
}

/// Spend the time of one verification (used when the account does not
/// exist, so that response time does not reveal which emails are registered).
pub fn burn_time(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash_password("not-a-real-password").unwrap_or_default());
    let _ = verify_password(password, dummy);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231() {
        let mac = HmacKey::new(b"Jefe").mac(b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // keys longer than the block size are hashed first
        let long = [0xaau8; 131];
        let mac = HmacKey::new(&long).mac(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex(&mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn pbkdf2_matches_known_vectors() {
        let v = |iters| hex(&pbkdf2_sha256(b"password", b"salt", iters));
        assert_eq!(v(1), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        assert_eq!(v(2), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
        assert_eq!(v(4096), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }

    #[test]
    fn hashes_verify_and_differ_per_salt() {
        set_iterations(1000);
        let a = hash_password("correct horse").unwrap();
        let b = hash_password("correct horse").unwrap();
        assert_ne!(a, b, "every hash has its own salt");
        assert!(a.starts_with("pbkdf2-sha256$"));
        assert!(verify_password("correct horse", &a));
        assert!(verify_password("correct horse", &b));
        assert!(!verify_password("correct horsf", &a));
        assert!(!verify_password("", &a));
    }

    #[test]
    fn malformed_stored_hashes_never_verify() {
        for bad in [
            "",
            "plaintext",
            "pbkdf2-sha256$1000$aa",
            "pbkdf2-sha256$0$aa$bb",
            "pbkdf2-sha256$99999999999$aa$bb",
            "pbkdf2-sha256$x$aa$bb",
            "pbkdf2-sha256$1000$zz$bb",
            "pbkdf2-sha256$1000$abc$bb",
            "md5$1000$aa$bb",
        ] {
            assert!(!verify_password("x", bad), "{bad:?}");
        }
    }

    #[test]
    fn burn_time_does_not_panic() {
        set_iterations(1000);
        burn_time("whatever");
    }
}