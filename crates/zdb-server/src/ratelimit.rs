// SPDX-License-Identifier: BUSL-1.1
//! Per-key token-bucket rate limiting.

use std::collections::HashMap;
use std::time::{Duration, Instant};

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Token buckets keyed by API key name.
#[derive(Default)]
pub struct RateLimiter {
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    /// An empty limiter.
    pub fn new() -> Self {
        RateLimiter::default()
    }

    /// Take one token for `key`. `rate_per_sec == 0` means unlimited.
    /// On refusal, returns how long to wait before retrying.
    pub fn check(
        &mut self,
        key: &str,
        rate_per_sec: u32,
        burst: u32,
        now: Instant,
    ) -> Result<(), Duration> {
        if rate_per_sec == 0 {
            return Ok(());
        }
        let rate = f64::from(rate_per_sec);
        let capacity = f64::from(burst.max(1));
        let bucket = self.buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) / rate))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_keys_always_pass() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..1000 {
            assert!(rl.check("k", 0, 0, t).is_ok());
        }
    }

    #[test]
    fn burst_then_refill() {
        let mut rl = RateLimiter::new();
        let t0 = Instant::now();
        assert!(rl.check("k", 2, 3, t0).is_ok());
        assert!(rl.check("k", 2, 3, t0).is_ok());
        assert!(rl.check("k", 2, 3, t0).is_ok());
        let wait = rl.check("k", 2, 3, t0).unwrap_err();
        assert!(wait > Duration::ZERO && wait <= Duration::from_millis(500));

        // Half a second later one token has come back, but only one.
        let t1 = t0 + Duration::from_millis(500);
        assert!(rl.check("k", 2, 3, t1).is_ok());
        assert!(rl.check("k", 2, 3, t1).is_err());

        // Tokens never exceed the burst size.
        let t2 = t1 + Duration::from_secs(60);
        for _ in 0..3 {
            assert!(rl.check("k", 2, 3, t2).is_ok());
        }
        assert!(rl.check("k", 2, 3, t2).is_err());
    }

    #[test]
    fn keys_are_independent() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        assert!(rl.check("a", 1, 1, t).is_ok());
        assert!(rl.check("a", 1, 1, t).is_err());
        assert!(rl.check("b", 1, 1, t).is_ok());
    }
}