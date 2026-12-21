//! The `Clock` of a debug run (ADR-114, D10): `DebugTicket` reads it
//! before and after each measured job, and the difference is the job's
//! duration against the budget (ADR-002, D3).
//!
//! It is `std::time::Instant`, which Rust's standard library builds on
//! `clock_gettime(CLOCK_MONOTONIC)` on Linux: a clock that no wall clock
//! step, NTP slew of the date or operator's `date -s` moves back. The port
//! asks its review to check that source (`boneli_app::Clock`), since no
//! test can prove a clock monotonic. `CLOCK_MONOTONIC` does not count a
//! suspend; a run whose host sleeps is charged the time it was awake,
//! which is the time its jobs could run.

use std::time::Instant;

use boneli_app::Clock;

/// Milliseconds since the clock was made.
#[derive(Debug)]
pub struct Monotonic {
    origin: Instant,
}

impl Monotonic {
    /// A clock whose origin is now.
    pub fn new() -> Monotonic {
        Monotonic {
            origin: Instant::now(),
        }
    }
}

impl Default for Monotonic {
    fn default() -> Monotonic {
        Monotonic::new()
    }
}

impl Clock for Monotonic {
    /// Whole milliseconds since the origin, saturating at `u64::MAX`
    /// (about 584 million years). `Instant::duration_since` saturates at
    /// zero, so a reading is never below the origin.
    fn now_ms(&self) -> u64 {
        let elapsed = Instant::now().duration_since(self.origin);
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plan's edge case: 10,000 readings never decrease, and the first
    /// is under 1,000 ms. The real proof is the source, at review.
    #[test]
    fn monotonic_clock_never_goes_back() {
        let clock = Monotonic::new();
        let first = clock.now_ms();
        assert!(first < 1_000, "{first}");
        let mut last = first;
        for _ in 0..10_000 {
            let now = clock.now_ms();
            assert!(now >= last, "{now} after {last}");
            last = now;
        }
        boneli_app::contract::clock::run(&clock).expect("the Clock contract");
    }
}
