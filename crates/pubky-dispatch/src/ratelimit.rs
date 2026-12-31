//! Rate limits in fixed one-minute windows (Dispatch wire 9.4).
//!
//! A limit of n a minute takes n requests in a window and refuses the next; the refusal's
//! `retry_after` is the seconds to the next window. Windows are fixed minutes of a time the
//! caller passes in: the time base for the failed-authentication limit, kept across
//! accounts (Dispatch wire 7.2), and an account's service time for the limits of one account.
//! Only the current minute is kept.

use std::{collections::HashMap, hash::Hash};

use parking_lot::Mutex;

use crate::http::source::NetworkSource;

/// A minute in milliseconds.
const MINUTE_MS: u64 = 60_000;

/// Maximum distinct keys tracked in a single rate-limit map to bound memory under high
/// source cardinality while preserving limits for already-tracked keys.
const MAX_WINDOW_KEYS: usize = 65_536;

/// Counts per key in the current fixed minute.
#[derive(Debug)]
pub struct MinuteWindows<K> {
    state: Mutex<Window<K>>,
    max_keys: usize,
}

#[derive(Debug)]
struct Window<K> {
    minute: u64,
    counts: HashMap<K, u32>,
    /// Shared count for keys arriving after `counts` reaches `max_keys`.
    overflow: u32,
}

impl<K: Eq + Hash> Default for MinuteWindows<K> {
    fn default() -> Self {
        Self::with_cap(MAX_WINDOW_KEYS)
    }
}

impl<K: Eq + Hash> MinuteWindows<K> {
    fn with_cap(max_keys: usize) -> Self {
        Self {
            state: Mutex::new(Window {
                minute: 0,
                counts: HashMap::new(),
                overflow: 0,
            }),
            max_keys,
        }
    }
}

/// The seconds from `now_ms` to the end of window number `window` of `window_ms` each, at
/// least 1. By the window that refuses, which may be later than the one of `now_ms`.
fn retry_after_s(window: u64, window_ms: u64, now_ms: u64) -> u64 {
    let next = window.saturating_add(1).saturating_mul(window_ms);
    next.saturating_sub(now_ms).div_ceil(1000).max(1)
}

impl<K: Eq + Hash> MinuteWindows<K> {
    /// The window, moved to the minute of `now_ms`. A time earlier than the window's minute
    /// counts in the window, so a clock that steps back can't open a fresh one.
    fn at(&self, now_ms: u64) -> parking_lot::MutexGuard<'_, Window<K>> {
        let mut window = self.state.lock();
        let minute = now_ms / MINUTE_MS;
        if minute > window.minute {
            window.minute = minute;
            window.counts.clear();
            window.overflow = 0;
        }
        window
    }

    /// The count of `key` in the current minute.
    pub fn count(&self, key: &K, now_ms: u64) -> u32 {
        self.at(now_ms).counts.get(key).copied().unwrap_or(0)
    }

    /// Count one for `key`, and return its count in the current minute.
    pub fn hit(&self, key: K, now_ms: u64) -> u32 {
        let mut window = self.at(now_ms);
        if window.counts.len() >= self.max_keys && !window.counts.contains_key(&key) {
            window.overflow = window.overflow.saturating_add(1);
            return window.overflow;
        }
        let count = window.counts.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    fn hit_capped(&self, key: K, cap: usize, now_ms: u64) {
        let mut window = self.at(now_ms);
        let cap = cap.min(self.max_keys);
        if window.counts.len() >= cap && !window.counts.contains_key(&key) {
            return;
        }
        let count = window.counts.entry(key).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Whether `key` has one of `limit` left in the current minute, taking none: refused
    /// with the seconds to the next window.
    pub fn check(&self, key: &K, limit: u32, now_ms: u64) -> Result<(), u64> {
        let window = self.at(now_ms);
        let count = match window.counts.get(key).copied() {
            Some(count) => count,
            None if window.counts.len() >= self.max_keys => window.overflow,
            None => 0,
        };
        if count >= limit {
            return Err(retry_after_s(window.minute, MINUTE_MS, now_ms));
        }
        Ok(())
    }

    /// Take one of `limit` for `key` in the current minute, or refuse with the seconds to
    /// the next window; a refusal doesn't count.
    pub fn take(&self, key: K, limit: u32, now_ms: u64) -> Result<(), u64> {
        let window = &mut *self.at(now_ms);
        if let Some(count) = window.counts.get_mut(&key) {
            if *count >= limit {
                return Err(retry_after_s(window.minute, MINUTE_MS, now_ms));
            }
            *count += 1;
            return Ok(());
        }
        if limit == 0 {
            return Err(retry_after_s(window.minute, MINUTE_MS, now_ms));
        }
        if window.counts.len() >= self.max_keys {
            if window.overflow >= limit {
                return Err(retry_after_s(window.minute, MINUTE_MS, now_ms));
            }
            window.overflow += 1;
            return Ok(());
        }
        window.counts.insert(key, 1);
        Ok(())
    }

    /// Forget every count whose key matches `remove`, as an erasure does.
    pub fn forget(&self, remove: impl Fn(&K) -> bool) {
        self.state.lock().counts.retain(|key, _| !remove(key));
    }

    /// How many keys matching `matching` are counted.
    pub fn counted(&self, matching: impl Fn(&K) -> bool) -> usize {
        self.state
            .lock()
            .counts
            .keys()
            .filter(|key| matching(key))
            .count()
    }

    /// Keys counted in the current window.
    pub fn len(&self) -> usize {
        self.state.lock().counts.len()
    }

    /// Whether nothing is counted in the current window.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Counts per key, each in the fixed window of its own time, a minute unless made
/// [`KeyedWindows::hours`]: for limits whose windows are an account's service time, which
/// differs between accounts (Dispatch wire 6.4, 9.4). One account's time, stamped ahead, moves
/// only its own window.
#[derive(Debug)]
pub struct KeyedWindows<K> {
    state: Mutex<Keyed<K>>,
    window_ms: u64,
    max_keys: usize,
}

#[derive(Debug)]
struct Keyed<K> {
    windows: HashMap<K, (u64, u32)>,
    /// The window of the last prune.
    pruned: u64,
    /// Shared window and count for keys arriving after `windows` reaches `max_keys`.
    overflow: (u64, u32),
}

impl<K: Eq + Hash> Default for KeyedWindows<K> {
    fn default() -> Self {
        Self::with_cap(MINUTE_MS, MAX_WINDOW_KEYS)
    }
}

/// Keys kept before the windows of earlier minutes are dropped.
const KEYED_PRUNE_AT: usize = 4096;

impl<K: Eq + Hash> KeyedWindows<K> {
    fn with_cap(window_ms: u64, max_keys: usize) -> Self {
        Self {
            state: Mutex::new(Keyed {
                windows: HashMap::new(),
                pruned: 0,
                overflow: (0, 0),
            }),
            window_ms,
            max_keys,
        }
    }

    /// Windows of an hour (Dispatch wire 9.2 `uploads_per_app_per_hour`).
    pub fn hours() -> Self {
        Self::with_cap(60 * MINUTE_MS, MAX_WINDOW_KEYS)
    }

    /// Take one of `limit` for `key` in the window of `now_ms`, or refuse with the seconds
    /// to the next one; a refusal doesn't count. A time earlier than the key's window counts
    /// in that window, so a clock that steps back can't open a fresh one.
    pub fn take(&self, key: K, limit: u32, now_ms: u64) -> Result<(), u64> {
        let minute = now_ms / self.window_ms;
        let mut state = self.state.lock();
        if state.windows.len() >= KEYED_PRUNE_AT && minute > state.pruned {
            // Windows two or more behind this time are almost always over: accounts' times
            // all follow the time base. One dropped early only opens its key a fresh window,
            // never refuses it.
            state.pruned = minute;
            state
                .windows
                .retain(|_, (at, _)| at.saturating_add(1) >= minute);
        }
        if let Some((at, count)) = state.windows.get_mut(&key) {
            if minute > *at {
                *at = minute;
                *count = 0;
            }
            if *count >= limit {
                return Err(retry_after_s(*at, self.window_ms, now_ms));
            }
            *count += 1;
            return Ok(());
        }
        if limit == 0 {
            return Err(retry_after_s(minute, self.window_ms, now_ms));
        }
        if state.windows.len() >= self.max_keys && minute > state.pruned {
            state.pruned = minute;
            state
                .windows
                .retain(|_, (at, _)| at.saturating_add(1) >= minute);
        }
        if state.windows.len() >= self.max_keys {
            let (at, count) = &mut state.overflow;
            if minute > *at {
                *at = minute;
                *count = 0;
            }
            if *count >= limit {
                return Err(retry_after_s(*at, self.window_ms, now_ms));
            }
            *count += 1;
            return Ok(());
        }
        state.windows.insert(key, (minute, 1));
        Ok(())
    }

    /// Keys counted.
    pub fn len(&self) -> usize {
        self.state.lock().windows.len()
    }

    /// Forget every count whose key matches `remove`, as an erasure does.
    pub fn forget(&self, remove: impl Fn(&K) -> bool) {
        self.state.lock().windows.retain(|key, _| !remove(key));
    }

    /// How many keys matching `matching` are counted.
    pub fn counted(&self, matching: impl Fn(&K) -> bool) -> usize {
        self.state
            .lock()
            .windows
            .keys()
            .filter(|key| matching(key))
            .count()
    }

    /// Whether nothing is counted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A claimed caller: the account, and the `Dispatch-Identity` and `Dispatch-App` a request
/// claimed. Counted for monitoring only.
pub type ClaimedCaller = (String, String, Option<String>);

/// The bounded monitoring sample of claimed callers; per-source enforcement is separate.
const CLAIMED_CALLER_CAP: usize = 256;

/// The failed-authentication limit (Dispatch wire 7.2, 9.4).
///
/// Every answer `401` counts against the request's network source, at all accounts
/// together. Once a source has `limit` failures in the current minute of the time base,
/// every further authenticating request from it in that minute is refused with
/// `429 rate_limited` before any signature work. Failures are also counted per claimed
/// caller, for the operator's monitoring, but never refuse a request: anyone can claim any
/// App ID, so such a refusal would let a stranger lock a victim app out.
#[derive(Debug)]
pub struct FailedAuthentications {
    limit: u32,
    per_source: MinuteWindows<NetworkSource>,
    per_claimed: MinuteWindows<ClaimedCaller>,
}

impl FailedAuthentications {
    /// A limit of `limit` failures per source per minute
    /// (`auth_failures_per_source_per_min`).
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            per_source: MinuteWindows::default(),
            per_claimed: MinuteWindows::default(),
        }
    }

    /// Check `source` before any signature work: `Err` with the seconds to the next window
    /// once it has used up its failures this minute. A request whose source the service
    /// can't tell isn't limited here.
    pub fn check(&self, source: Option<NetworkSource>, base_ms: u64) -> Result<(), u64> {
        source.map_or(Ok(()), |source| {
            self.per_source.check(&source, self.limit, base_ms)
        })
    }

    /// Count a failed authentication of a request from `source`, claiming `caller`.
    pub fn record(&self, source: Option<NetworkSource>, caller: ClaimedCaller, base_ms: u64) {
        if let Some(source) = source {
            self.per_source.hit(source, base_ms);
        }
        self.per_claimed
            .hit_capped(caller, CLAIMED_CALLER_CAP, base_ms);
        metrics::counter!("pubky_dispatch_failed_authentications_total").increment(1);
    }

    /// Failures this minute claiming `caller`, for monitoring.
    pub fn claimed(&self, caller: &ClaimedCaller, base_ms: u64) -> u32 {
        self.per_claimed.count(caller, base_ms)
    }

    /// How many claimed callers at `account` are counted.
    pub fn counted_at(&self, account: &str) -> usize {
        self.per_claimed.counted(|(at, _, _)| at == account)
    }

    /// Forget the counts at `account`, as its erasure does (Dispatch wire 7.4.16).
    pub fn forget_account(&self, account: &str) {
        self.per_claimed.forget(|(at, _, _)| at == account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const T0: u64 = 1_767_225_600_000;

    fn source(last: u8) -> Option<NetworkSource> {
        Some(NetworkSource::V4(Ipv4Addr::new(203, 0, 113, last)))
    }

    fn caller(app: &str) -> ClaimedCaller {
        ("account".into(), "identity".into(), Some(app.into()))
    }

    #[test]
    fn test_minute_windows_take_n_and_refuse_the_next() {
        let windows = MinuteWindows::default();
        for _ in 0..3 {
            assert_eq!(windows.take("k", 3, T0 + 10_000), Ok(()));
        }
        assert_eq!(windows.take("k", 3, T0 + 10_000), Err(50));
        // The refusal didn't count, and another key has its own budget.
        assert_eq!(windows.count(&"k", T0 + 10_000), 3);
        assert_eq!(windows.take("other", 3, T0 + 10_000), Ok(()));
        // The next fixed minute starts afresh.
        assert_eq!(windows.take("k", 3, T0 + 60_000), Ok(()));
        assert_eq!(windows.count(&"k", T0 + 60_000), 1);
    }

    #[test]
    fn test_minute_windows_time_going_back_stays_in_window() {
        let windows = MinuteWindows::default();
        assert_eq!(windows.take("k", 1, T0 + 120_000), Ok(()));
        // An earlier time doesn't open a fresh window, and waits for the end of the one it
        // counts in, not of its own minute.
        for (earlier, seconds) in [(119_900, 61), (60_000, 120)] {
            assert_eq!(windows.take("k", 1, T0 + earlier), Err(seconds));
            assert_eq!(windows.check(&"k", 1, T0 + earlier), Err(seconds));
        }
    }

    #[test]
    fn test_minute_windows_retry_after_rounds_up_to_the_next_minute() {
        let windows = MinuteWindows::default();
        assert_eq!(windows.check(&"k", 1, T0), Ok(()));
        assert_eq!(windows.take("k", 1, T0), Ok(()));
        for (into, seconds) in [(0, 60), (30_500, 30), (59_001, 1), (59_999, 1)] {
            assert_eq!(windows.take("k", 1, T0 + into), Err(seconds));
            assert_eq!(windows.check(&"k", 1, T0 + into), Err(seconds));
        }
    }

    #[test]
    fn test_failed_authentications_refuse_the_source_past_the_limit() {
        let limiter = FailedAuthentications::new(60);
        for _ in 0..60 {
            assert_eq!(limiter.check(source(1), T0), Ok(()));
            limiter.record(source(1), caller("a"), T0);
        }
        // With the default 60, the 61st is refused, until the next minute.
        assert_eq!(limiter.check(source(1), T0 + 1_000), Err(59));
        assert_eq!(limiter.check(source(2), T0 + 1_000), Ok(()));
        assert_eq!(limiter.check(source(1), T0 + 60_000), Ok(()));
    }

    #[test]
    fn test_failed_authentications_claimed_caller_only_monitors() {
        let limiter = FailedAuthentications::new(2);
        // Failures from many sources claiming one victim app.
        for last in 0..10 {
            limiter.record(source(last), caller("victim"), T0);
        }
        assert_eq!(limiter.claimed(&caller("victim"), T0), 10);
        // The victim, from its own source, isn't refused.
        assert_eq!(limiter.check(source(200), T0), Ok(()));
        limiter.forget_account("account");
        assert_eq!(limiter.claimed(&caller("victim"), T0), 0);
    }

    #[test]
    fn test_failed_authentications_claimed_caller_cap_keeps_source_limits() {
        let limiter = FailedAuthentications::new(1);
        for app in 0..256 {
            limiter.record(None, caller(&format!("app-{app}")), T0);
        }
        limiter.record(source(2), caller("app-0"), T0);
        limiter.record(source(3), caller("overflow"), T0);

        assert_eq!(limiter.per_claimed.len(), 256);
        assert_eq!(limiter.claimed(&caller("app-0"), T0), 2);
        assert_eq!(limiter.claimed(&caller("overflow"), T0), 0);
        assert_eq!(limiter.check(source(2), T0), Err(60));
        assert_eq!(limiter.check(source(3), T0), Err(60));
    }

    #[test]
    fn test_failed_authentications_unknown_source_is_not_limited() {
        let limiter = FailedAuthentications::new(1);
        limiter.record(None, caller("a"), T0);
        limiter.record(None, caller("a"), T0);
        assert_eq!(limiter.check(None, T0), Ok(()));
    }

    #[test]
    fn test_keyed_minutes_follow_each_keys_own_time() {
        let minute = |m: u64| m * MINUTE_MS;
        let windows = KeyedWindows::default();
        // One account's time, stamped ahead, doesn't move another's minute.
        assert!(windows.take("ahead", 1, minute(100)).is_ok());
        assert!(windows.take("behind", 1, minute(50)).is_ok());
        assert_eq!(windows.take("behind", 1, minute(50) + 1_000), Err(59));
        assert!(windows.take("behind", 1, minute(51)).is_ok());
        // A time stepping back counts in the key's minute, and waits for its end.
        assert_eq!(windows.take("ahead", 1, minute(99)), Err(120));
    }

    #[test]
    fn test_keyed_windows_of_an_hour() {
        let hour = 60 * MINUTE_MS;
        let windows = KeyedWindows::hours();
        assert!(windows.take("app", 2, hour).is_ok());
        assert!(windows.take("app", 2, hour + 59 * MINUTE_MS).is_ok());
        // The third in the hour waits for the next one.
        assert_eq!(windows.take("app", 2, hour + 59 * MINUTE_MS), Err(60));
        assert!(windows.take("app", 2, 2 * hour).is_ok());
    }

    #[test]
    fn test_minute_windows_cap_bounds_memory_and_limits_overflow() {
        let windows = MinuteWindows::with_cap(2);
        assert_eq!(windows.take("a", 1, T0), Ok(()));
        assert_eq!(windows.take("b", 1, T0), Ok(()));
        // A third key past the cap is accounted in the shared overflow bucket, not inserted.
        assert_eq!(windows.take("c", 1, T0), Ok(()));
        assert_eq!(windows.len(), 2);
        assert_eq!(windows.count(&"c", T0), 0);
        // Further untracked keys hit the shared overflow limit rather than bypassing limits.
        assert_eq!(windows.take("c", 1, T0 + 1_000), Err(59));
        assert_eq!(windows.check(&"d", 1, T0 + 1_000), Err(59));
        // Existing tracked keys still enforce their own limits.
        assert_eq!(windows.take("a", 1, T0 + 1_000), Err(59));
        // Advancing the minute clears the window and overflow counter.
        assert_eq!(windows.take("c", 1, T0 + 60_000), Ok(()));
        assert_eq!(windows.len(), 1);
    }

    #[test]
    fn test_keyed_windows_cap_prunes_stale_and_limits_overflow() {
        let minute = |m: u64| m * MINUTE_MS;
        let windows = KeyedWindows::with_cap(MINUTE_MS, 2);
        assert_eq!(windows.take("old", 1, minute(10)), Ok(()));
        assert_eq!(windows.take("current", 1, minute(12)), Ok(()));
        // At minute 12, "old" (minute 10) is two windows behind and pruned once at cap,
        // freeing room for "fresh".
        assert_eq!(windows.take("fresh", 1, minute(12)), Ok(()));
        assert_eq!(windows.len(), 2);
        assert_eq!(windows.take("current", 1, minute(12) + 1_000), Err(59));
        // When all tracked keys are active, new keys use the bounded shared overflow bucket.
        assert_eq!(windows.take("overflow", 1, minute(12)), Ok(()));
        assert_eq!(windows.len(), 2);
        assert_eq!(windows.take("overflow", 1, minute(12) + 1_000), Err(59));
        assert_eq!(windows.take("overflow", 1, minute(13)), Ok(()));
    }
}
