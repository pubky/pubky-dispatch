//! The connections to the own Dispatch.
//!
//! Where the server offers HTTP/2, all requests there share one connection, the long poll too. A
//! request beside another opens none of its own, and one that is given up ends its stream, not the
//! connection. So nothing closes a connection that died without a word, as when a phone changed
//! its network, and each request on it would wait for its whole limit. After one that got no
//! answer, later requests therefore open a new connection.

use std::sync::{PoisonError, RwLock};
use std::time::Instant;

use super::*;

/// The client later requests to the own Dispatch use, and how to begin with a new one, which holds
/// connections of its own.
pub(super) struct Own {
    build: Box<dyn Fn() -> reqwest::ClientBuilder + Send + Sync>,
    now: RwLock<Arc<reqwest::Client>>,
}

impl Own {
    pub(super) fn new(
        build: impl Fn() -> reqwest::ClientBuilder + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        let now = built(build())?;
        Ok(Self {
            build: Box::new(build),
            now: RwLock::new(Arc::new(now)),
        })
    }

    pub(super) fn now(&self) -> Arc<reqwest::Client> {
        Arc::clone(&self.now.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// A request of `class` that begins now.
    pub(super) fn ask(&self, class: TimeoutClass) -> Asked<'_> {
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
