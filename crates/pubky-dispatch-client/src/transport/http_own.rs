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
    /// When a request last began, by the clock that stands still while the device sleeps and by the
    /// one that goes on.
    began: Mutex<(Instant, SystemTime)>,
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
            began: Mutex::new((Instant::now(), SystemTime::now())),
        })
    }

    pub(super) fn now(&self) -> Arc<reqwest::Client> {
        Arc::clone(&self.now.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(super) fn began(&self) -> MutexGuard<'_, (Instant, SystemTime)> {
        self.began.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Notes that a request begins. Leaves the connections if the device slept since the last one
    /// began for longer than an unused one is kept. An answer that came in between, as from another
    /// server, says nothing of them.
    fn leave_after_sleep(&self) {
        let mut began = self.began();
        let now = (Instant::now(), SystemTime::now());
        let awake = now.0.duration_since(began.0);
        let since = now.1.duration_since(began.1);
        if since.is_ok_and(|since| since > awake + UNUSED) {
            self.leave(&self.now());
        }
        *began = now;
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
        if matches!(with, Err(TransportError::Timeout)) {
            self.own.leave(&self.client);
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
