use std::sync::{Arc, Mutex};

/// Tracks the estimated cost of requests that are still running, so a burst of parallel
/// requests cannot all pass the daily cap before the first one has been recorded.
#[derive(Debug, Clone, Default)]
pub struct BudgetTracker {
    in_flight_usd: Arc<Mutex<f64>>,
}

/// Holds part of the budget until the request's real cost is recorded, then releases it.
#[derive(Debug)]
pub struct Reservation {
    tracker: BudgetTracker,
    usd: f64,
}

impl BudgetTracker {
    /// Reserve `usd` and return the amount other running requests had already reserved.
    pub fn reserve(&self, usd: f64) -> (Reservation, f64) {
        let mut total = self.lock();
        let before = *total;
        *total += usd;
        let reservation = Reservation {
            tracker: self.clone(),
            usd,
        };
        (reservation, before)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, f64> {
        self.in_flight_usd
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut total = self.tracker.lock();
        // Clamp so floating-point drift can never leave a negative balance.
        *total = (*total - self.usd).max(0.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_accumulate_and_release_on_drop() {
        let tracker = BudgetTracker::default();
        let (first, before_first) = tracker.reserve(0.3);
        let (second, before_second) = tracker.reserve(0.2);
        assert_eq!((before_first, before_second), (0.0, 0.3));
        drop(first);
        drop(second);
        assert!(tracker.reserve(0.0).1 < 1e-9);
    }
}
