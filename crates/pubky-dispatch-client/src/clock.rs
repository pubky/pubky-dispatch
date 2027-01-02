//! The client's clock. The core reads no clock; the client takes every time it signs or
//! compares from a [`Clock`], so tests can fix it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// A source of the current time in Unix milliseconds.
pub trait Clock: Send + Sync {
    /// The current wall time in Unix milliseconds.
    fn now_ms(&self) -> u64;
}

/// The samples of one app and its host. A backwards sample ends every observation
/// made on the previous run of its wall clock.
pub(crate) struct AppClock {
    source: Arc<dyn Clock>,
    last: Mutex<ClockSample>,
}

#[derive(Clone)]
pub(crate) struct ClockSample {
    pub(crate) at_ms: u64,
    run: Arc<()>,
    id: u64,
}

impl ClockSample {
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.run, &other.run)
    }
}

impl AppClock {
    pub(crate) fn new(source: Arc<dyn Clock>) -> Self {
        Self {
            source,
            last: Mutex::new(ClockSample {
                at_ms: 0,
                run: Arc::new(()),
                id: 0,
            }),
        }
    }

    // Read the host clock under the same lock as its predecessor. Concurrent callers
    // cannot insert an older sample after a later one by acquiring the lock out of order.
    fn observe(&self) -> MutexGuard<'_, ClockSample> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.source.now_ms();
        if now < last.at_ms {
            last.run = Arc::new(());
        }
        last.at_ms = now;
        last
    }

    pub(crate) fn sample(&self) -> ClockSample {
        let mut last = self.observe();
        last.id = last.id.wrapping_add(1);
        last.clone()
    }

    pub(crate) fn elapsed(&self, start: &ClockSample) -> Option<u64> {
        let now = self.observe();
        Arc::ptr_eq(&now.run, &start.run).then(|| now.at_ms - start.at_ms)
    }
}

impl Clock for AppClock {
    fn now_ms(&self) -> u64 {
        self.observe().at_ms
    }
}

/// The system's wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        // A clock set before 1970 reads as 0 on native targets; in a browser `web_time`
        // itself panics on one. A clock past `u64` milliseconds saturates.
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }
}

/// A clock that moves only when told to. Test builds only (`test-support`).
#[cfg(feature = "test-support")]
#[derive(Debug)]
pub struct TestClock {
    now: std::sync::atomic::AtomicU64,
}

#[cfg(feature = "test-support")]
impl TestClock {
    /// A clock at `now_ms`.
    pub fn new(now_ms: u64) -> Self {
        Self {
            now: std::sync::atomic::AtomicU64::new(now_ms),
        }
    }

    /// Set the time, forward or back.
    pub fn set_ms(&self, now_ms: u64) {
        self.now.store(now_ms, std::sync::atomic::Ordering::SeqCst);
    }

    /// Move forward by `ms`, saturating.
    pub fn advance_ms(&self, ms: u64) {
        let now = self.now_ms().saturating_add(ms);
        self.set_ms(now);
    }

    /// Wait until the clock was moved forward by `ms`, as a timer that goes by it. It looks
    /// again each time it is polled, and asks for that itself.
    pub async fn sleep(self: Arc<Self>, ms: u64) {
        let until = self.now_ms().saturating_add(ms);
        std::future::poll_fn(|cx| {
            if self.now_ms() >= until {
                return std::task::Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        })
        .await;
    }
}

#[cfg(feature = "test-support")]
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_clock_reads_after_2026() {
        // 2026-01-01T00:00:00Z.
        assert!(SystemClock.now_ms() > 1_767_225_600_000);
    }

    #[test]
    fn test_test_clock_moves_only_when_told() {
        let clock = TestClock::new(1_000);
        assert_eq!(clock.now_ms(), 1_000);
        clock.advance_ms(500);
        assert_eq!(clock.now_ms(), 1_500);
        clock.set_ms(10);
        assert_eq!(clock.now_ms(), 10);
        clock.set_ms(u64::MAX);
        clock.advance_ms(1);
        assert_eq!(clock.now_ms(), u64::MAX);
    }
}
