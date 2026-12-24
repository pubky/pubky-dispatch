//! Requests to other people's servers, made without the app.
//!
//! A counterparty's server may be slow, silent or gone, and that delays only what concerns
//! that counterparty. So such a request is a value: a call on the app gives a [`PeerAsk`],
//! the host makes it while the app is free for its other calls, and a later call takes the
//! [`PeerAnswer`]. The one request made so far is the read of a counterparty's
//! `identity.json` from its Homeserver (Dispatch spec 4.3).
//!
//! At most one request of a kind is under way for a counterparty: whoever wants the same
//! meanwhile gets the same one ([`App::ask_identity`]). The app knows it only for as long as
//! somebody holds the ask or its answer, so a host that drops one never keeps the
//! counterparty from being asked again. Nothing of a request is stored.

use std::collections::HashMap;
use std::sync::Arc;

use futures_util::FutureExt;
use futures_util::future::{Shared, WeakShared};
use pubky_dispatch_core::records::IdentityDoc;

use super::App;
use super::identity;
use crate::transport::BoxFuture;

type SharedRead = Shared<BoxFuture<'static, IdentityRead>>;

/// A request to a counterparty's server ([`App::recipient_lookup`]): owned, `Send` and
/// `'static`, so the app stays free for other calls while [`PeerAsk::ask`] waits for a
/// server that doesn't answer. It holds the host's reader and whom to ask, and no secret.
/// Dropping it changes nothing: the app asks again when the answer is still wanted.
pub struct PeerAsk {
    read: SharedRead,
}

impl std::fmt::Debug for PeerAsk {
    // Not whom the user writes to.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerAsk")
    }
}

impl PeerAsk {
    /// Make the request, which takes as long as the host's reader allows. Two asks for the
    /// same make it once, and both get its answer.
    pub async fn ask(self) -> PeerAnswer {
        let read = self.read.clone().await;
        PeerAnswer {
            read,
            _open: self.read,
        }
    }
}

/// What a [`PeerAsk`] came to, for the app to take ([`App::take_recipient`]): the document
/// verified with its identity's key, which still goes through the version floor and the
/// equivocation check there, or that it couldn't be read.
pub struct PeerAnswer {
    pub(super) read: IdentityRead,
    /// Keeps the request known to the app until the answer is taken.
    _open: SharedRead,
}

impl std::fmt::Debug for PeerAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerAnswer")
    }
}

/// One read of a counterparty's `identity.json` from its Homeserver.
#[derive(Clone)]
pub(super) struct IdentityRead {
    pub(super) pubky: [u8; 32],
    /// When the read began and ended, app clock.
    pub(super) began_ms: u64,
    pub(super) ended_ms: u64,
    /// `None` when it couldn't be read or there is none.
    pub(super) copy: Option<IdentityDoc>,
}

/// What the app keeps in memory of its requests to others.
#[derive(Default)]
pub(super) struct PeerRequests {
    /// The last read of each counterparty's `identity.json` made, while somebody holds it.
    open: HashMap<[u8; 32], WeakShared<BoxFuture<'static, IdentityRead>>>,
}

impl App {
    /// The read of `pubky`'s `identity.json`, the one place the app asks for one: that under
    /// way, or a new one.
    pub(super) fn ask_identity(&mut self, pubky: &[u8; 32]) -> PeerAsk {
        let open = &mut self.peer_requests.open;
        open.retain(|_, read| read.upgrade().is_some());
        // An answer that came and wasn't taken yet may be of any age.
        if let Some(read) = open.get(pubky).and_then(WeakShared::upgrade)
            && read.peek().is_none()
        {
            return PeerAsk { read };
        }
        let homeserver = Arc::clone(&self.env.homeserver);
        let clock = Arc::clone(&self.env.clock);
        let pubky = *pubky;
        let read: BoxFuture<'static, IdentityRead> = Box::pin(async move {
            let began_ms = clock.now_ms();
            let read = identity::read_homeserver(homeserver.as_ref(), &pubky).await;
            IdentityRead {
                pubky,
                began_ms,
                ended_ms: clock.now_ms(),
                copy: read.ok().flatten(),
            }
        });
        let read = read.shared();
        open.extend(read.downgrade().map(|weak| (pubky, weak)));
        PeerAsk { read }
    }
}
