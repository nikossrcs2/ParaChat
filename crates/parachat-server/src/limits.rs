use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// In-memory token bucket limiter. Good enough for a single relay process; a
/// multi-process deployment relies on the reverse proxy for a shared limit.
pub struct RateLimiter {
    inner: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Refill `per_period` tokens over a period; `capacity` is the burst size.
    pub fn check(&self, key: &str, capacity: u32, period: Duration) -> bool {
        let capacity = capacity.max(1) as f64;
        let rate = capacity / period.as_secs_f64().max(1.0);
        let now = Instant::now();
        let mut map = match self.inner.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        if map.len() > 20_000 {
            map.retain(|_, bucket| now.duration_since(bucket.last) < Duration::from_secs(900));
        }
        let bucket = map.entry(key.to_string()).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn check_per_min(&self, key: &str, per_min: u32) -> bool {
        self.check(key, per_min, Duration::from_secs(60))
    }

    pub fn check_per_hour(&self, key: &str, per_hour: u32) -> bool {
        self.check(key, per_hour, Duration::from_secs(3600))
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}
