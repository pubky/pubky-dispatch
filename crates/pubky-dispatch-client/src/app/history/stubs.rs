//! What the feed showed only as stubs.

use std::cmp::Ordering;

use super::super::chain::ChainView;
use super::super::feed::received_order;
use super::super::{App, AppState, FeedPosition};
use super::absences::later;

/// The part of the feed in which the app may lack a write. A superseded write comes as a stub,
/// which names no record (Dispatch wire 7.5). The write in its place comes later, up to the head
/// that the service signed with the stub. In between, any record that the app holds may be an
/// earlier one, and one that it knows nothing of may have been there.
///
/// In memory only: an app that starts takes the feed as if it had stopped in such a part, up to the
/// newest head that it keeps. A stub and its head are never later than that one, which is stored
/// before the app's place in the feed passes the stub.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::app) struct Stubs(Option<Span>);

#[derive(Clone, Copy, Debug)]
struct Span {
    /// The first stub, `None` where the app may have read it before it started.
    from: Option<FeedPosition>,
    /// The latest head that came with a stub.
    until: FeedPosition,
}

impl Stubs {
    /// Of an app that starts with what it keeps of the feed.
    pub(in crate::app) fn at_start(chain: Option<&ChainView>) -> Self {
        let newest = chain.and_then(|chain| chain.newest);
        Self(newest.map(|head| Span {
            from: None,
            until: FeedPosition {
                generation: head.generation,
                seq: head.seq,
            },
        }))
    }

    /// Up to where the app has had every write, once it was told of the feed up to `told`.
    pub(super) fn complete_through(&self, state: &AppState, told: FeedPosition) -> FeedPosition {
        let Some(Span { from, until }) = self.0.filter(|span| !span.is_past(state, told)) else {
            return told;
        };
        match from {
            Some(from) if received_order(state, told, from) == Some(Ordering::Less) => told,
            Some(from) => FeedPosition {
                seq: from.seq.saturating_sub(1),
                ..from
            },
            None => FeedPosition { seq: 0, ..until },
        }
    }
}

impl Span {
    /// Whether an app that was told of the feed up to `told` has had the writes in the place of
    /// the stubs.
    fn is_past(&self, state: &AppState, told: FeedPosition) -> bool {
        let order = received_order(state, self.until, told);
        matches!(order, Some(Ordering::Less | Ordering::Equal))
    }
}

impl App {
    /// Note that the feed showed the operation at `at` as a stub, on a page with the head `head`.
    pub(in crate::app) fn note_stub(&mut self, at: FeedPosition, head: FeedPosition) {
        let names = self.protocols.names();
        let told = names.iter().map(|name| self.told(name));
        let told: Vec<_> = told
            .map(|(generation, seq)| FeedPosition { generation, seq })
            .collect();
        let state = &self.state;
        let open = state.stubs.0;
        let open = open.filter(|span| !told.iter().all(|told| span.is_past(state, *told)));
        self.state.stubs = Stubs(Some(match open {
            // A page read again can show a stub earlier than the first one.
            Some(Span { from, until }) => Span {
                from: from.map(|from| match received_order(state, at, from) {
                    Some(Ordering::Less) => at,
                    _ => from,
                }),
                until: later(state, until, head),
            },
            None => Span {
                from: Some(at),
                until: head,
            },
        }));
    }
}
