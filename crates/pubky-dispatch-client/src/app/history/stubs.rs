//! What the feed showed only as stubs.

use std::cmp::Ordering;

use super::super::FeedPosition;
use super::super::chain::ChainView;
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
    pub(super) fn complete_through(
        &self,
        told: FeedPosition,
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) -> FeedPosition {
        let Some(Span { from, .. }) = self.0.filter(|span| !span.is_past(told, &order)) else {
            return told;
        };
        let pos_order = from.and_then(|from| order(told, from));
        match (from, pos_order) {
            (_, Some(Ordering::Less)) => told,
            (Some(from), Some(_)) => FeedPosition {
                seq: from.seq.saturating_sub(1),
                ..from
            },
            _ => FeedPosition { seq: 0, ..told },
        }
    }

    /// Extend the stub span with a stub at `at` seen on a page with head `head`.
    pub(super) fn with_stub(
        self,
        at: FeedPosition,
        head: FeedPosition,
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) -> Self {
        Self(Some(match self.0 {
            // A page read again can show a stub earlier than the first one.
            Some(Span { from, until }) => Span {
                from: from.map(|from| match order(at, from) {
                    Some(Ordering::Less) => at,
                    Some(Ordering::Equal | Ordering::Greater) | None => from,
                }),
                until: later(until, head, &order),
            },
            None => Span {
                from: Some(at),
                until: head,
            },
        }))
    }

    /// Clear the stub span once every protocol's `told` position has passed its end.
    pub(super) fn cleared_if_past(
        self,
        mut told: impl Iterator<Item = FeedPosition>,
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) -> Self {
        let Some(span) = self.0 else {
            return self;
        };
        if told.all(|pos| span.is_past(pos, &order)) {
            Self::default()
        } else {
            self
        }
    }
}

impl Span {
    /// Whether an app that was told of the feed up to `told` has had the writes in the place of
    /// the stubs.
    fn is_past(
        &self,
        told: FeedPosition,
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) -> bool {
        let pos_order = order(self.until, told);
        matches!(pos_order, Some(Ordering::Less | Ordering::Equal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::World;

    #[test]
    fn test_stubs_with_stub_complete_through_and_cleared_if_past() {
        let pos = |seq| FeedPosition { generation: 1, seq };
        let order = |a: FeedPosition, b: FeedPosition| Some(a.seq.cmp(&b.seq));

        let stubs = Stubs::default()
            .with_stub(pos(10), pos(20), order)
            .with_stub(pos(8), pos(25), order);
        assert_eq!(stubs.complete_through(pos(7), order), pos(7));
        assert_eq!(stubs.complete_through(pos(12), order), pos(7));
        assert_eq!(stubs.complete_through(pos(25), order), pos(25));

        // Remains active until every protocol has passed `until` (25).
        let kept = stubs.cleared_if_past([pos(24), pos(30)].into_iter(), order);
        assert_eq!(kept.complete_through(pos(12), order), pos(7));
        let cleared = stubs.cleared_if_past([pos(25), pos(30)].into_iter(), order);
        assert_eq!(cleared.complete_through(pos(12), order), pos(12));
    }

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
        let order = |a, b| state.received_order(a, b);
        let at = |generation, seq| FeedPosition { generation, seq };
        let all: Vec<_> = (1..=4)
            .flat_map(|generation| (1..=4).map(move |seq| at(generation, seq)))
            .collect();
        let up_to = |a, b| {
            let order = state.received_order(a, b);
            matches!(order, Some(Ordering::Less | Ordering::Equal))
        };
        for told in all.iter().copied() {
            assert_eq!(Stubs::default().complete_through(told, order), told);
            for until in all.iter().copied() {
                let known = |from| Stubs(Some(Span { from, until })).complete_through(told, order);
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
