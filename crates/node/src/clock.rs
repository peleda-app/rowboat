use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

/// Where the node reads the time for its own decisions: draft times, the `Date` of composed
/// messages, the overlay's expiry. Skein's engine keeps its own clock.
pub trait Clock: Send + Sync {
    /// Milliseconds since the epoch.
    fn now_ms(&self) -> i64;
}

/// The system clock (in tests, the paused tokio clock moves it: see `baton-core`'s
/// `tokio-clock`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        baton_core::Timestamp::now().0
    }
}

/// A clock tests move by hand; clones share the time.
#[derive(Debug, Clone, Default)]
pub struct ManualClock(Arc<AtomicI64>);

impl ManualClock {
    /// A clock at `ms`.
    pub fn at(ms: i64) -> Self {
        Self(Arc::new(AtomicI64::new(ms)))
    }

    /// Moves the clock forward by `ms`.
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The process's monotonic clock: milliseconds since it was made. Never goes back, whatever the
/// wall clock does. Read through tokio, so a test's paused clock moves it.
#[derive(Debug, Clone, Copy)]
pub struct MonotonicClock(tokio::time::Instant);

impl MonotonicClock {
    /// A clock reading zero now.
    pub fn new() -> Self {
        Self(tokio::time::Instant::now())
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now_ms(&self) -> i64 {
        i64::try_from(self.0.elapsed().as_millis()).unwrap_or(i64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn near(got: i64, want: i64) -> bool {
        (got - want).abs() <= 1
    }

    #[tokio::test(start_paused = true)]
    async fn every_clock_follows_a_paused_tokio_clock_and_nothing_else() {
        let wall = SystemClock;
        let mono = MonotonicClock::new();
        let w0 = wall.now_ms();
        let m0 = mono.now_ms();
        let b0 = baton_core::Timestamp::now().0;
        let s0 = skein_core::Timestamp::now().0;
        std::thread::sleep(Duration::from_millis(40));
        assert!(near(wall.now_ms(), w0), "real time alone moves nothing");
        assert_eq!(mono.now_ms(), m0);

        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(near(wall.now_ms(), w0 + 3_600_000));
        assert_eq!(mono.now_ms(), m0 + 3_600_000);
        assert!(near(baton_core::Timestamp::now().0, b0 + 3_600_000));
        assert!(near(skein_core::Timestamp::now().0, s0 + 3_600_000));
        let blocking = tokio::task::spawn_blocking(|| baton_core::Timestamp::now().0)
            .await
            .unwrap();
        assert!(
            near(blocking, b0 + 3_600_000),
            "a blocking thread reads the same time"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_paused_clock_advanced_to_a_deadline_reads_it_exactly() {
        let wall = SystemClock;
        let start = wall.now_ms();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1_500);
        tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
        assert!(near(wall.now_ms(), start + 1_499));
        tokio::time::sleep_until(deadline).await;
        assert!(near(wall.now_ms(), start + 1_500));
    }

    #[tokio::test]
    async fn without_a_pause_the_system_clock_is_the_system_time() {
        let system = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        };
        let before = system();
        let read = SystemClock.now_ms();
        let after = system();
        assert!((before..=after).contains(&read), "{before} {read} {after}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(SystemClock.now_ms() >= read + 20);
    }
}
