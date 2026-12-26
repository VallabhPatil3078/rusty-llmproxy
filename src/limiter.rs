use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);

/// Thread-safe sliding 60-second window rate limiter (requests per minute).
///
/// Cheap to clone via `Arc`. Uses `std::time::Instant`, so it is immune to
/// system clock jumps and works identically across operating systems.
#[derive(Clone)]
pub struct RateLimiter {
    max_rpm: u32,
    timestamps: Arc<Mutex<VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_rpm: u32) -> Self {
        Self {
            max_rpm,
            timestamps: Arc::new(Mutex::new(VecDeque::with_capacity(max_rpm as usize))),
        }
    }

    /// Check whether a request is allowed right now and record it if so.
    /// Returns `Err(retry_after_secs)` when the limit is currently exceeded.
    pub fn check_and_record(&self) -> Result<(), u64> {
        self.check_and_record_at(Instant::now())
    }

    /// Deterministic helper for unit tests using an explicit timestamp.
    pub fn check_and_record_at(&self, now: Instant) -> Result<(), u64> {
        let mut guard = self
            .timestamps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        while let Some(&oldest) = guard.front() {
            if now.saturating_duration_since(oldest) >= WINDOW {
                guard.pop_front();
            } else {
                break;
            }
        }

        if guard.len() >= self.max_rpm as usize {
            let retry_after_secs = guard
                .front()
                .map(|&oldest| {
                    let elapsed = now.saturating_duration_since(oldest);
                    let remaining = WINDOW.saturating_sub(elapsed);
                    let ceil_secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
                    ceil_secs.max(1)
                })
                .unwrap_or(1);
            return Err(retry_after_secs);
        }

        guard.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_sliding_window_and_allows_after_expiry() {
        let limiter = RateLimiter::new(2);
        let t0 = Instant::now();

        assert_eq!(limiter.check_and_record_at(t0), Ok(()));
        assert_eq!(
            limiter.check_and_record_at(t0 + Duration::from_secs(10)),
            Ok(())
        );

        // Third request within 60s is denied with a positive Retry-After hint.
        let retry = limiter
            .check_and_record_at(t0 + Duration::from_secs(20))
            .expect_err("3rd request in 60s should be rate limited");
        assert!((1..=60).contains(&retry));

        // Once the first request ages past 60s, a new slot opens up.
        assert_eq!(
            limiter.check_and_record_at(t0 + Duration::from_secs(60)),
            Ok(())
        );
    }
}
