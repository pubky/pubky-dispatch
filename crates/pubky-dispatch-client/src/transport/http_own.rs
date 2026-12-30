//! The connections to the own Dispatch.
//!
//! Where the server offers HTTP/2, all requests there share one connection, the long poll too. A
//! request beside another opens none of its own, and one that is given up ends its stream, not the
//! connection. So nothing closes a connection that died without a word, as when a phone changed
//! its network, and each request on it would wait for its whole limit. After one that got no
//! answer, later requests therefore open a new connection. So does the first one after the device
//! slept for as long as an unused connection is kept.

use std::sync::{Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Instant, SystemTime};

use super::*;

/// How long a connection that no request uses is kept: what reqwest does by default. That count
/// stands still while a device sleeps, as its timers do.
pub(super) const UNUSED: Duration = Duration::from_secs(90);

/// The client later requests to the own Dispatch use, and how to begin with a new one, which holds
/// connections of its own.
pub(super) struct Own {
    build: Box<dyn Fn() -> reqwest::ClientBuilder + Send + Sync>,
    now: RwLock<Arc<reqwest::Client>>,
    /// When a request last began or was answered, by the clock that goes on while the device
    /// sleeps.
    used: Mutex<SystemTime>,
}

impl Own {
    pub(super) fn new(
        build: impl Fn() -> reqwest::ClientBuilder + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        let build = move || build().pool_idle_timeout(UNUSED);
        let now = built(build())?;
        Ok(Self {
            build: Box::new(build),
            now: RwLock::new(Arc::new(now)),
            used: Mutex::new(SystemTime::now()),
        })
    }

    pub(super) fn now(&self) -> Arc<reqwest::Client> {
        Arc::clone(&self.now.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(super) fn used(&self) -> MutexGuard<'_, SystemTime> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A request of `class` that begins now.
    pub(super) fn ask(&self, class: TimeoutClass) -> Asked<'_> {
        self.leave_after_sleep();
        let wait_s = match class {
            TimeoutClass::LongPoll { wait_s } => wait_s,
            TimeoutClass::Ordinary | TimeoutClass::Bulk => 0,
        };
        Asked {
            own: self,
            client: self.now(),
            since: Instant::now(),
            due: Duration::from_secs(wait_s.into()).saturating_add(Duration::from_millis(TURN_MS)),
            ended: false,
        }
    }

    /// Notes that a request begins. Leaves the connections if they weren't used for longer than an
    /// unused one is kept: while the device is awake they are closed by then, so only a sleep
    /// leaves any.
    fn leave_after_sleep(&self) {
        let mut used = self.used();
        let now = SystemTime::now();
        if now.duration_since(*used).is_ok_and(|since| since > UNUSED) {
            self.leave(&self.now());
        }
        *used = now;
    }

    /// Lets later requests open a new connection. Those that still wait on one of `client` keep
    /// it. Over HTTP/1.1 too: another connection there may have died with it.
    fn leave(&self, client: &Arc<reqwest::Client>) {
        let mut now = self.now.write().unwrap_or_else(PoisonError::into_inner);
        if Arc::ptr_eq(&now, client)
            && let Ok(new) = built((self.build)())
        {
            *now = Arc::new(new);
        }
    }
}

/// A request to the own Dispatch. One that ran into its limit leaves its connection, and so does
/// one that is given up after it waited for longer than a turn, beyond the time the service may
/// hold it.
pub(super) struct Asked<'a> {
    own: &'a Own,
    pub(super) client: Arc<reqwest::Client>,
    since: Instant,
    due: Duration,
    ended: bool,
}

impl Asked<'_> {
    pub(super) fn ended<T>(mut self, with: &Result<T, TransportError>) {
        self.ended = true;
        match with {
            Ok(_) => *self.own.used() = SystemTime::now(),
            Err(TransportError::Timeout) => self.own.leave(&self.client),
            Err(_) => {}
        }
    }
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        if !self.ended && self.since.elapsed() >= self.due {
            self.own.leave(&self.client);
        }
    }
}
