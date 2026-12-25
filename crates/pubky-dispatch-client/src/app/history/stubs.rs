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

    /// Up to where the app has had every write, once it was told of the feed up to `told`: never
    /// later than that. Where nothing says how far, it is the start of the sequence of `told`.
    pub(super) fn complete_through(&self, state: &AppState, told: FeedPosition) -> FeedPosition {
        let Some(Span { from, .. }) = self.0.filter(|span| !span.is_past(state, told)) else {
            return told;
        };
        let order = from.and_then(|from| received_order(state, told, from));
        match (from, order) {
            (_, Some(Ordering::Less)) => told,
            (Some(from), Some(_)) => FeedPosition {
                seq: from.seq.saturating_sub(1),
                ..from
            },
            _ => FeedPosition { seq: 0, ..told },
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
    ///
    /// It joins the part the app is still in as far as the store knows ([`App::end_stubs`]): the
    /// read under way may have passed that one, but if it fails, the app hasn't.
    pub(in crate::app) fn note_stub(&mut self, at: FeedPosition, head: FeedPosition) {
        let state = &self.state;
        self.state.stubs = Stubs(Some(match state.stubs.0 {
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

    /// Forget the part whose end every protocol was told of, once a page is saved or the state is
    /// loaded: while a page is read, the app's place in the feed is ahead of the store.
    pub(in crate::app) fn end_stubs(&mut self) {
        let Some(span) = self.state.stubs.0 else {
            return;
        };
        let names = self.protocols.names();
        let mut told = names.iter().map(|name| self.told(name));
        if told.all(|(generation, seq)| span.is_past(&self.state, FeedPosition { generation, seq }))
        {
            self.state.stubs = Stubs::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::World;

    /// After a move and two losses, over every order of a stub, its head and what the app was told
    /// of: the app never has more than it was told of, and never what comes from a stub on.
    #[tokio::test]
    async fn test_stubs_say_the_app_has_no_more_than_it_was_told_of() {
        let world = World::new();
        let mut app = world.join("reader").await;
        let doc = world.signer.sign_next(|body| {
            body.generation = 4;
            body.recovery_from = Some(2);
        });
        app.state.own_doc = doc.unwrap();
        let state = &app.state;
        let at = |generation, seq| FeedPosition { generation, seq };
        let all: Vec<_> = (1..=4)
            .flat_map(|generation| (1..=4).map(move |seq| at(generation, seq)))
            .collect();
        let up_to = |a, b| {
            let order = received_order(state, a, b);
            matches!(order, Some(Ordering::Less | Ordering::Equal))
        };
        for told in all.iter().copied() {
            assert_eq!(Stubs::default().complete_through(state, told), told);
            for until in all.iter().copied() {
                let known = |from| Stubs(Some(Span { from, until })).complete_through(state, told);
                let case = format!("{told:?} {until:?}");
                assert!(up_to(known(None), told), "{case}");
                for from in all.iter().copied().filter(|from| up_to(*from, until)) {
                    let known = known(Some(from));
                    assert!(up_to(known, told), "{from:?} {case}");
                    let is_past = up_to(until, told);
                    assert_eq!(up_to(from, known), is_past, "{from:?} {case}");
                }
            }
        }
    }
}
