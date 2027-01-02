//! Receive walk scheduling, page progress, and listing turns
//! (Dispatch spec 8.2, 8.3; Dispatch wire 7.4.4).
//!
//! Pure scheduling state machines independent of [`super::App`], storage, and network I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::ops::Position;

use super::super::error::AppError;
use super::super::order::{FeedEpoch, KeptAhead, ProtocolOrder};
use super::super::records::{ListedBefore, Listing};
use super::super::state::Tx;
use super::super::wait::{NextWait, WaitFrom};
use super::{FEED_AT, HeldCursor, ReceiveReport};

/// Where a read that stopped with more to do went on to, kept so the next read goes on from
/// there rather than from the cursor, past the entries held behind it (`feed_at`, `STATE.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct FeedAt {
    pub(super) generation: u64,
    pub(super) after: u64,
    pub(super) blocked: Option<u64>,
}

/// Whether a chain checkpoint gap requires a collection listing before processing the
/// page's items: true when `gap` is present and no listing completed earlier in this read
/// already covered the checkpoint position (Dispatch spec 8.2, 8.3).
pub(super) fn needs_checkpoint_relist(
    epoch: FeedEpoch,
    cursor_generation: u64,
    gap: Option<(u64, u64)>,
    listed: Option<ListedBefore>,
) -> bool {
    let checkpoint_order =
        gap.map(|(_, checkpoint_seq)| epoch.order(cursor_generation, checkpoint_seq));
    let listed_since_order = listed
        .and_then(|listed| listed.since)
        .map(|(generation, seq)| epoch.order(generation, seq));
    checkpoint_order
        .is_some_and(|checkpoint| listed_since_order.is_none_or(|listed| listed < checkpoint))
}

/// What is still due after reopening records, before retiring keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AfterFeed {
    Done,
    PublishWithoutFeed,
    Reread { publish: bool },
}

/// Where a wait may start, and what the final page can establish (Dispatch spec 8.3).
/// Upkeep may still change the generation, stop the read or leave more work.
pub(super) enum FeedEnd {
    /// The initial listing prevented even the first owed call (Dispatch spec 8.2).
    ListingUnfinished,
    /// The initial listing waited for a scope key before the walk began (Dispatch spec 3.5, 8.2).
    ListingWaitsForKey,
    /// No listing is due and no protocol can continue the walk.
    Incomplete,
    /// The feed or a gap listing has work the next read can do now.
    More,
    /// The read cannot go past an entry or an owed call.
    Stopped,
    /// A gap listing waited for a scope key after the walk had begun.
    WaitsForKey,
    Reached {
        through: Position,
        /// A kept page gives a position to wait from, but no new coverage.
        head: Option<SignedHead>,
    },
}

impl FeedEnd {
    /// At a gap the walk has already begun. A remaining protocol may still advance
    /// even when another waits for its listing (Dispatch wire 7.4.4).
    pub(super) fn at_gap(
        listing: Option<Listing>,
        any_in_step: impl FnOnce() -> bool,
    ) -> ControlFlow<Self> {
        match listing {
            Some(Listing::Listed { .. }) => ControlFlow::Continue(()),
            None | Some(Listing::Unfinished { .. }) => ControlFlow::Break(Self::More),
            Some(Listing::NotDue { .. }) if any_in_step() => ControlFlow::Continue(()),
            Some(Listing::WaitsForKey | Listing::NotDue { waiting: true }) => {
                ControlFlow::Break(Self::WaitsForKey)
            }
            Some(Listing::NotDue { waiting: false }) => ControlFlow::Break(Self::Incomplete),
        }
    }

    /// Whether an own directory entry that did not verify may be gone on over now that
    /// a fresh final page reached the end of the feed (Dispatch spec 4.2, 12.4).
    pub(super) fn should_recover_held_record(&self, page_kept: bool, has_alarm: bool) -> bool {
        match self {
            Self::Reached { .. } => !page_kept && !has_alarm,
            Self::ListingUnfinished
            | Self::ListingWaitsForKey
            | Self::Incomplete
            | Self::More
            | Self::Stopped
            | Self::WaitsForKey => false,
        }
    }

    /// When the initial listing prevents the walk, publication cannot use the
    /// feed as evidence that the app is current (Dispatch spec 4.2). A listing
    /// at a gap leaves the normal rereads in place.
    pub(super) fn upkeep(&self, report: &ReceiveReport, published: bool) -> AfterFeed {
        match self {
            Self::ListingUnfinished | Self::ListingWaitsForKey => {
                if published {
                    AfterFeed::Done
                } else {
                    AfterFeed::PublishWithoutFeed
                }
            }
            Self::Incomplete
            | Self::More
            | Self::Stopped
            | Self::WaitsForKey
            | Self::Reached { .. } => {
                if report.stopped {
                    AfterFeed::Done
                } else {
                    AfterFeed::Reread {
                        publish: !published && !report.page_kept,
                    }
                }
            }
        }
    }

    /// An unfinished listing also leaves the feed unread. Pending writes alone do not defer rotation.
    pub(super) fn feed_left(&self) -> bool {
        match self {
            Self::More | Self::ListingUnfinished => true,
            Self::ListingWaitsForKey
            | Self::Incomplete
            | Self::Stopped
            | Self::WaitsForKey
            | Self::Reached { .. } => false,
        }
    }

    pub(super) fn report(&self, page_kept: bool, kept_left: bool) -> ReceiveReport {
        let stopped = match self {
            Self::Stopped => true,
            Self::ListingUnfinished
            | Self::ListingWaitsForKey
            | Self::Incomplete
            | Self::More
            | Self::WaitsForKey
            | Self::Reached { .. } => false,
        };
        ReceiveReport {
            page_kept,
            more: self.feed_left() || kept_left,
            stopped,
            ..ReceiveReport::default()
        }
    }

    pub(super) fn next_wait(&self, cursor_generation: u64, again: bool) -> NextWait {
        match self {
            Self::WaitsForKey | Self::ListingWaitsForKey => NextWait::Later,
            Self::Reached { through, .. } if through.generation == cursor_generation => {
                NextWait::From(WaitFrom {
                    position: *through,
                    again,
                })
            }
            Self::Incomplete
            | Self::More
            | Self::ListingUnfinished
            | Self::Stopped
            | Self::Reached { .. } => NextWait::Cursor,
        }
    }

    pub(super) fn covering_page(
        &self,
        generation: u64,
        report: &ReceiveReport,
    ) -> Option<(Position, SignedHead)> {
        let Self::Reached {
            through,
            head: Some(head),
        } = *self
        else {
            return None;
        };
        (!report.stopped
            && !report.more
            && through.generation == generation
            && head.generation == through.generation
            && through.seq >= head.seq
            && matches!(report.held_cursor, Some(HeldCursor::Clean)))
        .then_some((through, head))
    }

    /// Whether the provider-loss list step may run after this pass (Dispatch spec 12.6 step 3).
    /// A read held by a protocol at a deny gap or key wait still runs it, whereas a read with
    /// unread feed pages or a short read waits for a pass that reads on.
    pub(super) fn allows_loss_list_step(&self, report: &ReceiveReport, read_short: bool) -> bool {
        match self {
            Self::ListingUnfinished => false,
            Self::ListingWaitsForKey
            | Self::Incomplete
            | Self::More
            | Self::Stopped
            | Self::WaitsForKey
            | Self::Reached { .. } => !report.more && !report.page_kept && !read_short,
        }
    }
}

/// What the walk needs after a committed page (Dispatch wire 7.4.4).
pub(super) enum AfterPage {
    Next,
    List { before_any_item: bool },
    End(FeedEnd),
}

/// The next page starts after the last item read, even when an earlier held
/// entry keeps the shared cursor behind (Dispatch spec 8.2, 8.3).
pub(super) struct PageProgress {
    /// Only the caller advances this after a page. Processing the page can change its holds.
    pub(super) after: u64,
    /// The first item holding the shared cursor, saved alongside `after` in `feed_at`.
    pub(super) blocked: Option<u64>,
    /// Items still ahead that hold their owners back. Each read rebuilds these
    /// from the retained calls and listings, including those carried by a restore.
    pub(super) ahead: BTreeMap<u64, KeptAhead>,
}

impl PageProgress {
    /// Compute the walk's starting position before applying `feed_at` resume and protocol
    /// rewind: when blocked only by a put-back floor and every held entry is already seen,
    /// start from `furthest_told` instead of repeating already-seen items.
    pub(super) fn initial_from(
        mut cursor: Position,
        put_back_blocked: Option<u64>,
        all_held_seen: bool,
        furthest_told: u64,
    ) -> Position {
        if put_back_blocked.is_some() && all_held_seen {
            cursor.seq = furthest_told;
        }
        cursor
    }

    /// Resume a saved walk so held entries need not use up every read's budget.
    /// A page cap, time limit or unfinished listing can leave a checkpoint.
    /// A different generation or a checkpoint behind the start cannot resume this walk.
    pub(super) fn resume(
        from: Position,
        blocked: Option<u64>,
        saved: Option<FeedAt>,
        ahead: BTreeMap<u64, KeptAhead>,
    ) -> Self {
        let (after, blocked) = match saved {
            Some(at) if at.generation == from.generation && at.after >= from.seq => {
                (at.after, at.blocked)
            }
            _ => (from.seq, blocked),
        };
        Self {
            after,
            blocked,
            ahead,
        }
    }

    /// Stage persisting `feed_at` progress together with protocol order into `tx`.
    pub(super) fn stage_feed_at(
        &self,
        generation: u64,
        order: &mut ProtocolOrder,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let at = FeedAt {
            generation,
            after: self.after,
            blocked: self.blocked,
        };
        tx.put(FEED_AT, &at)?;
        order.stage(tx)
    }

    /// A protocol behind the walk must see its next item. Revisit any
    /// hold past that point when the walk reaches it again.
    pub(super) fn rewind(&mut self, start: u64) {
        if start < self.after {
            self.after = start;
            self.blocked = self.blocked.filter(|held| *held <= start);
        }
    }

    /// A checkpoint may follow the committed cursor past a budget stop, but
    /// never past a listing owed at a gap. A final page supplies a wait
    /// position, not a checkpoint for the next read (Dispatch spec 8.3).
    pub(super) fn after_page(
        &mut self,
        ended: Option<PageEnd>,
        scanned: Position,
        cursor: u64,
        fresh_head: Option<SignedHead>,
    ) -> AfterPage {
        match ended {
            Some(PageEnd::Read { more: true }) => {
                self.after = self.after.max(scanned.seq).max(cursor);
                AfterPage::Next
            }
            Some(PageEnd::Read { more: false }) => AfterPage::End(FeedEnd::Reached {
                through: Position {
                    seq: self.after.max(scanned.seq),
                    ..scanned
                },
                head: fresh_head.filter(|_| scanned.seq >= self.after),
            }),
            Some(PageEnd::Budget(through)) => {
                self.after = self.after.max(through).max(cursor);
                AfterPage::End(FeedEnd::More)
            }
            Some(PageEnd::ListFirst(through)) => {
                let before_any_item = through <= self.after;
                self.after = self.after.max(through);
                AfterPage::List { before_any_item }
            }
            Some(PageEnd::StoppedBefore(_)) | None => AfterPage::End(FeedEnd::Stopped),
        }
    }

    /// Take the retained items the walk reaches in feed order. Stopping at a deny
    /// change leaves the rest untouched.
    pub(super) fn reached(&mut self, through: u64) -> impl Iterator<Item = (u64, KeptAhead)> {
        self.ahead.extract_if(..=through, |_, _| true)
    }

    /// Inspect retained items up to `seq` before walking item `seq`, stepping per-protocol
    /// progress through each strictly earlier retained position and stopping immediately after
    /// the first earlier retained deny change or when no protocol can advance into `seq`
    /// (Dispatch spec 8.3).
    pub(super) fn before_item<C>(
        &mut self,
        seq: u64,
        ctx: &mut C,
        mut step: impl FnMut(&mut C, u64, BTreeSet<String>),
        has_eligible: impl FnOnce(&C) -> bool,
    ) -> BeforeItem {
        let mut held_after = false;
        let mut kept_call = false;
        let mut left = Vec::new();
        for (k, kept) in self.reached(seq) {
            if k == seq {
                held_after = kept.deny;
                left = kept.names;
                kept_call = kept.call;
            } else {
                step(ctx, k, kept.names.into_iter().collect());
                if kept.deny {
                    return BeforeItem::Stop(k.saturating_add(1));
                }
            }
        }
        if !kept_call && !has_eligible(ctx) {
            return BeforeItem::Stop(seq);
        }
        BeforeItem::Continue {
            left,
            kept_call,
            held_after,
        }
    }

    /// A retained call or listing can fall in a stretch the page scanned without
    /// showing an item. Leave its owners just before it. The first deny change
    /// stops every protocol there, including on the final page (Dispatch spec 8.3).
    /// Use the read's current hold. The saved hold still belongs to the previous page.
    pub(super) fn finish(
        &mut self,
        end: PageEnd,
        scanned: u64,
        blocked: Option<u64>,
        mut step: impl FnMut(u64, BTreeSet<String>),
    ) -> PageCompletion {
        let cursor = |last: u64| blocked.map_or(last, |seq| last.min(seq.saturating_sub(1)));
        let stopped_before = |stop: u64| PageCompletion {
            end: PageEnd::StoppedBefore(stop),
            cursor: cursor(stop.saturating_sub(1)),
            through: None,
        };
        let through = match end {
            PageEnd::Read { .. } => scanned,
            PageEnd::ListFirst(seq) | PageEnd::Budget(seq) => seq,
            PageEnd::StoppedBefore(stop) => return stopped_before(stop),
        };
        for (seq, kept) in self.reached(through) {
            step(seq, kept.names.into_iter().collect());
            if kept.deny {
                return stopped_before(seq.saturating_add(1));
            }
        }
        PageCompletion {
            end,
            cursor: cursor(through),
            through: Some(through),
        }
    }
}

/// Decision from inspecting retained ahead items before walking a feed item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum BeforeItem {
    /// Continue walking the item, applying any retained owners and deny hold at its position.
    Continue {
        left: Vec<String>,
        kept_call: bool,
        held_after: bool,
    },
    /// Stop the page walk before this sequence (`PageEnd::StoppedBefore(stop_at)`).
    Stop(u64),
}

/// Advance the shared cursor first. Protocols still in step may then move
/// beyond a held entry. On a stop each keeps its own progress.
pub(super) struct PageCompletion {
    pub(super) end: PageEnd,
    pub(super) cursor: u64,
    pub(super) through: Option<u64>,
}

/// A read can finish one listing (Dispatch spec 8.2, wire 7.4.4). A partial set of
/// protocols spends that turn too, but cannot cover a gap for everyone on the next page.
pub(super) enum ReadListing {
    Available { pages: u32, wait_told: bool },
    Made(Option<ListedBefore>),
}

impl ReadListing {
    /// Whether calls can start, and whether to request the key and tell the host.
    /// A partial wait allows the other protocols to proceed (Dispatch spec 8.2, 8.3).
    pub(super) fn start(listing: Listing, pages: u32) -> (ControlFlow<FeedEnd, Self>, bool) {
        match listing {
            Listing::WaitsForKey => (ControlFlow::Break(FeedEnd::ListingWaitsForKey), true),
            Listing::Unfinished { .. } => (ControlFlow::Break(FeedEnd::ListingUnfinished), false),
            Listing::NotDue { .. } | Listing::Listed { .. } => {
                let mut turn = Self::Available {
                    pages,
                    wait_told: false,
                };
                let tell = turn.finish(listing, true);
                (ControlFlow::Continue(turn), tell)
            }
        }
    }

    /// Only an unused turn can spend more pages, including on retries after a key fetch.
    pub(super) fn pages(&mut self) -> Option<&mut u32> {
        match self {
            Self::Available { pages, .. } => Some(pages),
            Self::Made(_) => None,
        }
    }

    /// Whether to tell the host for the first time that one protocol still waits for a key.
    pub(super) fn finish(&mut self, listing: Listing, before_any_item: bool) -> bool {
        let Self::Available { wait_told, .. } = self else {
            return false;
        };
        let tell = listing.one_waits() && !*wait_told;
        if tell {
            *wait_told = true;
        }
        if let Listing::Listed { every, .. } = listing {
            *self = Self::Made(every.filter(|_| before_any_item));
        }
        tell
    }

    pub(super) fn take_for_page(&mut self) -> Option<ListedBefore> {
        match self {
            Self::Available { .. } => None,
            Self::Made(before) => before.take(),
        }
    }
}

/// How far the walk through a page got (Dispatch spec 8.3, wire 7.4.4).
/// A freeze, an unresolved gap or a pause can end the read outside the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PageEnd {
    /// Processed to its end; whether the feed has more.
    Read { more: bool },
    /// Processed through the `missed` item at this `seq`, or up to the page's first item
    /// after a gap: a listing of the collections is owed, made before any later item is
    /// processed (Dispatch wire 7.4.4).
    ListFirst(u64),
    /// Processed through the item at this `seq`, and stopped there on the call's time
    /// budget, or for a call that waits: the next read goes on after it.
    Budget(u64),
    /// No protocol can advance further on this read. The item at this position
    /// isn't covered, even if a previous item owed a listing.
    StoppedBefore(u64),
}

impl PageEnd {
    /// A listing already owed takes precedence when the budget runs out.
    pub(super) fn on_budget(self, last: u64) -> Self {
        match self {
            Self::Read { .. } => Self::Budget(last),
            Self::ListFirst(_) | Self::Budget(_) | Self::StoppedBefore(_) => self,
        }
    }

    /// Decide whether the next item past `start` may proceed under this walk state and
    /// batch-boundary budget gate, returning `ControlFlow::Break(end)` to stop before the
    /// item (Dispatch spec 8.3, wire 7.4.4).
    pub(super) fn before_batch_item(
        self,
        is_missed: bool,
        processed: Option<(u64, Option<[u8; 16]>)>,
        batch_id: Option<[u8; 16]>,
        budget_spent: impl FnOnce() -> bool,
    ) -> ControlFlow<Self> {
        if matches!(self, Self::StoppedBefore(_)) {
            return ControlFlow::Break(self);
        }
        if matches!(self, Self::ListFirst(_)) && !is_missed {
            return ControlFlow::Break(self);
        }
        if let Some((last, last_batch)) = processed
            && (last_batch.is_none() || last_batch != batch_id)
            && budget_spent()
        {
            return ControlFlow::Break(self.on_budget(last));
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::app::state::Reader;
    use crate::store::{MemoryStore, StateStore, StoreHandle};

    #[test]
    fn test_listing_before_the_feed_and_at_a_gap_leave_different_work() {
        for (listing, more, wait) in [
            (Listing::WaitsForKey, false, NextWait::Later),
            (
                Listing::Unfinished {
                    record_unread: false,
                },
                true,
                NextWait::Cursor,
            ),
        ] {
            let (start, tell) = ReadListing::start(listing, 1);
            let ControlFlow::Break(initial) = start else {
                panic!("calls cannot start before this listing");
            };
            let ControlFlow::Break(gap) = FeedEnd::at_gap(Some(listing), || unreachable!()) else {
                panic!("cannot continue past this gap");
            };
            assert_eq!(tell, listing == Listing::WaitsForKey);
            let report = initial.report(false, false);
            assert_eq!(report.more, more);
            assert_eq!(gap.report(false, false), report);
            assert_eq!(initial.next_wait(1, false), wait);
            assert_eq!(gap.next_wait(1, false), wait);

            assert_eq!(
                initial.upkeep(&report, false),
                AfterFeed::PublishWithoutFeed
            );
            assert_eq!(initial.upkeep(&report, true), AfterFeed::Done);
            assert_eq!(
                gap.upkeep(&report, false),
                AfterFeed::Reread { publish: true }
            );
            assert_eq!(
                gap.upkeep(&report, true),
                AfterFeed::Reread { publish: false }
            );
            assert_eq!(initial.allows_loss_list_step(&report, false), !more);
            assert!(!initial.allows_loss_list_step(&report, true));
        }
    }

    #[test]
    fn test_listing_at_a_gap_continues_only_for_a_protocol_in_step() {
        let listing = Listing::NotDue { waiting: true };
        assert!(FeedEnd::at_gap(Some(listing), || true).is_continue());
        assert!(matches!(
            FeedEnd::at_gap(Some(listing), || false),
            ControlFlow::Break(FeedEnd::WaitsForKey)
        ));
        assert!(matches!(
            FeedEnd::at_gap(Some(Listing::NotDue { waiting: false }), || false),
            ControlFlow::Break(FeedEnd::Incomplete)
        ));
        assert!(matches!(
            FeedEnd::at_gap(None, || unreachable!()),
            ControlFlow::Break(FeedEnd::More)
        ));
    }

    #[test]
    fn test_loss_list_step_runs_for_protocol_stop_but_not_short_read_or_unread_feed() {
        let stopped = FeedEnd::Stopped.report(false, false);
        assert!(stopped.stopped && !stopped.more);
        assert!(FeedEnd::Stopped.allows_loss_list_step(&stopped, false));
        assert!(!FeedEnd::Stopped.allows_loss_list_step(&stopped, true));

        let waiting = FeedEnd::ListingWaitsForKey.report(false, false);
        assert!(FeedEnd::ListingWaitsForKey.allows_loss_list_step(&waiting, false));
        assert!(!FeedEnd::ListingWaitsForKey.allows_loss_list_step(&waiting, true));

        let kept_page = FeedEnd::Stopped.report(true, false);
        assert!(!FeedEnd::Stopped.allows_loss_list_step(&kept_page, false));

        let kept_left = FeedEnd::ListingWaitsForKey.report(false, true);
        assert!(!FeedEnd::ListingWaitsForKey.allows_loss_list_step(&kept_left, false));
    }

    #[test]
    fn test_feed_end_distinguishes_feed_backlog_from_other_pending_work() {
        let through = Position {
            generation: 1,
            seq: 2,
        };
        for (end, feed_left, stopped, wait) in [
            (FeedEnd::More, true, false, NextWait::Cursor),
            (FeedEnd::ListingUnfinished, true, false, NextWait::Cursor),
            (FeedEnd::Stopped, false, true, NextWait::Cursor),
            (FeedEnd::WaitsForKey, false, false, NextWait::Later),
            (FeedEnd::ListingWaitsForKey, false, false, NextWait::Later),
            (FeedEnd::Incomplete, false, false, NextWait::Cursor),
            (
                FeedEnd::Reached {
                    through,
                    head: None,
                },
                false,
                false,
                NextWait::From(WaitFrom {
                    position: through,
                    again: true,
                }),
            ),
        ] {
            assert_eq!(end.next_wait(through.generation, true), wait);
            assert_eq!(end.feed_left(), feed_left);
            for kept_left in [false, true] {
                let report = end.report(false, kept_left);
                assert_eq!(report.more, feed_left || kept_left);
                assert_eq!(report.stopped, stopped);
            }
            if matches!(end, FeedEnd::Reached { .. }) {
                let kept = end.report(true, false);
                assert_eq!(
                    end.upkeep(&kept, false),
                    AfterFeed::Reread { publish: false }
                );
                assert!(end.should_recover_held_record(false, false));
                assert!(!end.should_recover_held_record(true, false));
                assert!(!end.should_recover_held_record(false, true));
                // An own record can stop the read after the page was taken.
                let mut report = end.report(false, false);
                report.stopped = true;
                assert_eq!(end.upkeep(&report, false), AfterFeed::Done);
            }
        }
    }

    #[test]
    fn test_page_progress_at_a_gap_cannot_skip_to_the_cursor_or_the_scan_limit() {
        let from = Position {
            generation: 2,
            seq: 6,
        };
        let scanned = Position { seq: 15, ..from };
        let start = || PageProgress::resume(from, Some(4), None, BTreeMap::new());
        for (through, before) in [(6, true), (8, false)] {
            let mut walk = start();
            let gap = Some(PageEnd::ListFirst(through));
            assert!(matches!(
                walk.after_page(gap, scanned, 10, None),
                AfterPage::List { before_any_item } if before_any_item == before
            ));
            assert_eq!((walk.after, walk.blocked), (through, Some(4)));
        }

        // At the same item a budget stop can follow the cursor but not
        // unread items. A completed page can follow either one.
        for (cursor, budget, full) in [(3, 8, 15), (10, 10, 15), (16, 16, 16)] {
            let mut walk = start();
            assert!(matches!(
                walk.after_page(Some(PageEnd::Budget(8)), scanned, cursor, None),
                AfterPage::End(FeedEnd::More)
            ));
            assert_eq!(walk.after, budget);
            let mut walk = start();
            assert!(matches!(
                walk.after_page(Some(PageEnd::Read { more: true }), scanned, cursor, None),
                AfterPage::Next
            ));
            assert_eq!(walk.after, full);
        }
        for stop in [Some(PageEnd::StoppedBefore(8)), None] {
            let mut walk = start();
            assert!(matches!(
                walk.after_page(stop, scanned, 10, None),
                AfterPage::End(FeedEnd::Stopped)
            ));
            assert_eq!(walk.after, from.seq);
        }
    }

    #[test]
    fn test_page_progress_at_the_end_waits_from_the_scan_without_checkpointing() {
        let from = Position {
            generation: 2,
            seq: 6,
        };
        let scanned = Position { seq: 15, ..from };
        let fresh = SignedHead {
            chain_version: 1,
            generation: scanned.generation,
            seq: scanned.seq,
            chain_hash: [1; 32],
            sig: [2; 64],
        };
        // An empty final page can supply a fresh head too. Replaying a
        // kept page gives a wait position but cannot refresh the head.
        for (start, supplied) in [(from, Some(fresh)), (scanned, Some(fresh)), (from, None)] {
            let mut walk = PageProgress::resume(start, None, None, BTreeMap::new());
            let last = Some(PageEnd::Read { more: false });
            let AfterPage::End(FeedEnd::Reached { through, head }) =
                walk.after_page(last, scanned, 18, supplied)
            else {
                panic!("the last page must establish a position to wait from");
            };
            assert_eq!((through, head), (scanned, supplied));
            assert_eq!(walk.after, start.seq);
        }
    }

    #[test]
    fn test_page_progress_resumes_a_matching_checkpoint_and_revisits_later_holds() {
        let from = Position {
            generation: 2,
            seq: 6,
        };
        let saved = FeedAt {
            generation: 2,
            after: 12,
            blocked: Some(9),
        };
        let resume = |at| PageProgress::resume(from, Some(4), Some(at), BTreeMap::new());
        for stale in [
            FeedAt {
                generation: 1,
                ..saved
            },
            FeedAt { after: 5, ..saved },
        ] {
            let page = resume(stale);
            assert_eq!((page.after, page.blocked), (6, Some(4)));
        }
        // Resuming at the same position also replaces the old hold.
        let same = resume(FeedAt {
            after: from.seq,
            blocked: None,
            ..saved
        });
        assert_eq!((same.after, same.blocked), (6, None));
        let mut page = resume(saved);
        assert_eq!((page.after, page.blocked), (12, Some(9)));
        page.rewind(9);
        assert_eq!((page.after, page.blocked), (9, Some(9)));
        page.rewind(8);
        assert_eq!((page.after, page.blocked), (8, None));
    }

    #[tokio::test]
    async fn test_page_progress_initial_from_and_stage_feed_at_without_app() {
        let cursor = Position {
            generation: 2,
            seq: 10,
        };
        assert_eq!(
            PageProgress::initial_from(cursor, Some(11), true, 14),
            Position {
                generation: 2,
                seq: 14,
            }
        );
        assert_eq!(
            PageProgress::initial_from(cursor, Some(11), false, 14),
            cursor
        );
        assert_eq!(PageProgress::initial_from(cursor, None, true, 14), cursor);

        let ns = "client/detached-schedule";
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(ns, handle.clone());
        let progress = PageProgress::resume(
            Position {
                generation: 2,
                seq: 18,
            },
            Some(16),
            None,
            BTreeMap::new(),
        );
        let mut order = ProtocolOrder::default();
        order.set_position("tasks", (2, 18));
        let mut tx = Tx::new(ns);
        progress.stage_feed_at(2, &mut order, &mut tx).unwrap();
        tx.commit(&handle).await.unwrap();
        assert_eq!(
            reader.get::<FeedAt>(FEED_AT).await.unwrap(),
            Some(FeedAt {
                generation: 2,
                after: 18,
                blocked: Some(16),
            })
        );
    }

    #[test]
    fn test_page_end_separates_protocol_progress_from_the_shared_cursor() {
        let mut progress = PageProgress {
            after: 0,
            blocked: None,
            ahead: BTreeMap::new(),
        };
        let mut finish = |end, blocked| progress.finish(end, 12, blocked, |_, _| unreachable!());
        for more in [false, true] {
            let read = PageEnd::Read { more };
            let budget = read.on_budget(9);
            let list = PageEnd::ListFirst(7);
            assert_eq!(budget, PageEnd::Budget(9));
            assert_eq!(list.on_budget(9), list);
            for (end, covered) in [(read, 12), (budget, 9), (list, 7)] {
                let held = finish(end, Some(4));
                assert_eq!(
                    (held.end, held.through, held.cursor),
                    (end, Some(covered), 3)
                );
                assert_eq!(finish(end, None).cursor, covered);
                assert_eq!(finish(end, Some(14)).cursor, covered);
            }
        }
        let stopped = PageEnd::StoppedBefore(8);
        assert_eq!(finish(stopped, None).through, None);
        assert_eq!(finish(stopped, None).cursor, 7);
        assert_eq!(finish(stopped, Some(4)).cursor, 3);
        assert_eq!(finish(PageEnd::StoppedBefore(0), None).cursor, 0);
    }

    #[test]
    fn test_page_completion_stops_at_the_first_retained_deny_and_leaves_later_calls() {
        let kept = |owner: &str, deny| KeptAhead {
            names: vec![owner.to_owned()],
            call: true,
            deny,
        };
        let page = || PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([
                (5, kept("a", false)),
                (8, kept("b", true)),
                (9, kept("c", true)),
            ]),
        };
        let mut progress = page();
        let stopped = PageEnd::StoppedBefore(5);
        let first = progress.finish(stopped, 12, None, |_, _| unreachable!());
        assert_eq!((first.end, first.cursor, first.through), (stopped, 4, None));
        assert_eq!(progress.ahead.len(), 3);

        // Neither a time limit nor a listing at a gap can pass the deny change.
        for end in [PageEnd::Budget(5), PageEnd::ListFirst(5)] {
            let mut progress = page();
            let short = progress.finish(end, 12, None, |seq, _| assert_eq!(seq, 5));
            assert_eq!((short.end, short.cursor, short.through), (end, 5, Some(5)));
            assert_eq!(progress.ahead.len(), 2);
        }

        // Even a page with no more items cannot complete a restore past this deny.
        for (blocked, cursor) in [(None, 8), (Some(7), 6)] {
            let mut progress = page();
            let mut steps = Vec::new();
            let last =
                progress.finish(PageEnd::Read { more: false }, 12, blocked, |seq, owners| {
                    steps.push((seq, owners));
                });
            assert_eq!(last.end, PageEnd::StoppedBefore(9));
            assert_eq!((last.cursor, last.through), (cursor, None));
            assert_eq!(
                steps,
                [
                    (5, BTreeSet::from(["a".to_owned()])),
                    (8, BTreeSet::from(["b".to_owned()]))
                ]
            );
            assert!(progress.ahead.keys().copied().eq([9]));
        }
    }

    #[test]
    fn test_listing_spends_one_turn_even_when_it_cannot_cover_the_next_gap() {
        let evidence = ListedBefore {
            since: Some((1, 3)),
        };
        // Partial, complete but preceded by an item, complete before any item.
        for (every, first, covers) in [
            (None, true, None),
            (Some(evidence), false, None),
            (Some(evidence), true, Some(evidence)),
        ] {
            let waiting = Listing::NotDue { waiting: true };
            let (ControlFlow::Continue(mut turn), tell) = ReadListing::start(waiting, 3) else {
                panic!("a partial wait must allow calls");
            };
            assert!(tell);
            assert!(!turn.finish(waiting, true));
            assert_eq!(turn.pages().copied(), Some(3));
            assert!(!turn.finish(
                Listing::Listed {
                    every,
                    waiting: false
                },
                first
            ));
            assert_eq!(turn.take_for_page(), covers);
            assert_eq!(turn.take_for_page(), None);
            assert!(turn.pages().is_none());
        }
    }

    #[test]
    fn test_page_progress_before_item_handles_denies_calls_listings_and_stop_cursor() {
        let kept = |owner: &str, call, deny| KeptAhead {
            names: vec![owner.to_owned()],
            call,
            deny,
        };

        // 1. Earlier deny alone steps the earlier position and stops at `k + 1`,
        // short-circuiting `has_eligible` and clamping the cursor at `k` via `finish`.
        let mut progress = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([(5, kept("a", true, false)), (7, kept("b", true, true))]),
        };
        let mut steps = Vec::new();
        let outcome = progress.before_item(
            9,
            &mut steps,
            |log, k, owners| log.push((k, owners)),
            |_| panic!("earlier deny stops before checking eligibility"),
        );
        assert_eq!(outcome, BeforeItem::Stop(8));
        assert_eq!(
            steps,
            [
                (5, BTreeSet::from(["a".to_owned()])),
                (7, BTreeSet::from(["b".to_owned()])),
            ]
        );
        let completed = progress.finish(PageEnd::StoppedBefore(8), 12, None, |_, _| unreachable!());
        assert_eq!(
            (completed.end, completed.cursor, completed.through),
            (PageEnd::StoppedBefore(8), 7, None)
        );

        // 2. Same-seq deny alone continues with `held_after: true` and passes retained owners.
        let mut progress = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([(9, kept("b", true, true))]),
        };
        let outcome = progress.before_item(
            9,
            &mut (),
            |_, _, _| unreachable!(),
            |_| panic!("kept_call short-circuits eligibility check"),
        );
        assert_eq!(
            outcome,
            BeforeItem::Continue {
                left: vec!["b".to_owned()],
                kept_call: true,
                held_after: true,
            }
        );

        // 3. Earlier deny paired with a same-seq deny (both nonconsecutive and consecutive)
        // stops immediately at `k + 1` without consuming the later same-seq deny or advancing
        // the cursor past `k`.
        for (earlier, item_seq) in [(7, 9), (8, 9)] {
            let mut progress = PageProgress {
                after: 3,
                blocked: None,
                ahead: BTreeMap::from([
                    (earlier, kept("a", true, true)),
                    (item_seq, kept("b", true, true)),
                ]),
            };
            let mut steps = Vec::new();
            let outcome = progress.before_item(
                item_seq,
                &mut steps,
                |log, k, owners| log.push((k, owners)),
                |_| panic!("earlier deny stops before checking eligibility"),
            );
            assert_eq!(steps, [(earlier, BTreeSet::from(["a".to_owned()]))]);
            assert_eq!(outcome, BeforeItem::Stop(earlier + 1));
            assert!(progress.ahead.keys().copied().eq([item_seq]));
            let completed = progress.finish(
                PageEnd::StoppedBefore(earlier + 1),
                12,
                None,
                |_, _| unreachable!(),
            );
            assert_eq!(
                (completed.end, completed.cursor, completed.through),
                (PageEnd::StoppedBefore(earlier + 1), earlier, None)
            );
            assert!(progress.ahead.keys().copied().eq([item_seq]));
        }

        // 4. Multiple earlier denies stop at the first (`k1 + 1`), leave `k2` and later
        // entries untouched in `ahead`, and respect `blocked` cursor clamping in `finish`.
        let mut multi = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([
                (5, kept("a", true, false)),
                (6, kept("b", true, true)),
                (8, kept("c", true, true)),
                (10, kept("d", true, true)),
            ]),
        };
        let mut steps = Vec::new();
        let outcome = multi.before_item(
            10,
            &mut steps,
            |log, k, owners| log.push((k, owners)),
            |_| panic!("first earlier deny stops before checking eligibility"),
        );
        assert_eq!(
            steps,
            [
                (5, BTreeSet::from(["a".to_owned()])),
                (6, BTreeSet::from(["b".to_owned()])),
            ]
        );
        assert_eq!(outcome, BeforeItem::Stop(7));
        assert!(multi.ahead.keys().copied().eq([8, 10]));
        let completed = multi.finish(
            PageEnd::StoppedBefore(7),
            12,
            Some(6),
            |_, _| unreachable!(),
        );
        assert_eq!(
            (completed.end, completed.cursor, completed.through),
            (PageEnd::StoppedBefore(7), 5, None)
        );
        assert!(multi.ahead.keys().copied().eq([8, 10]));

        // 5. Retained call (`call: true`) continues even when no other protocol is eligible,
        // whereas a retained listing (`call: false`) stops at `seq` when `has_eligible` is false.
        let mut call_progress = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([(9, kept("a", true, false))]),
        };
        assert_eq!(
            call_progress.before_item(
                9,
                &mut (),
                |_, _, _| unreachable!(),
                |_| panic!("kept_call skips has_eligible"),
            ),
            BeforeItem::Continue {
                left: vec!["a".to_owned()],
                kept_call: true,
                held_after: false,
            }
        );

        let mut list_progress = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([(9, kept("a", false, false))]),
        };
        assert_eq!(
            list_progress.before_item(9, &mut (), |_, _, _| unreachable!(), |_| false),
            BeforeItem::Stop(9)
        );
        let mut list_progress_ok = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([(9, kept("a", false, false))]),
        };
        assert_eq!(
            list_progress_ok.before_item(9, &mut (), |_, _, _| unreachable!(), |_| true),
            BeforeItem::Continue {
                left: vec!["a".to_owned()],
                kept_call: false,
                held_after: false,
            }
        );

        // 6. Interruption before advancement: `step` flips eligibility to false, stopping
        // before seq 8 with later `ahead` items untouched and cursor held strictly at 5.
        let mut progress = PageProgress {
            after: 3,
            blocked: None,
            ahead: BTreeMap::from([
                (5, kept("a", true, false)),
                (8, kept("b", false, false)),
                (11, kept("c", true, false)),
            ]),
        };
        let mut state = (Vec::new(), true);
        let outcome = progress.before_item(
            8,
            &mut state,
            |(log, eligible), k, owners| {
                log.push((k, owners));
                *eligible = false;
            },
            |(_, eligible)| *eligible,
        );
        assert_eq!(outcome, BeforeItem::Stop(8));
        assert_eq!(state.0, [(5, BTreeSet::from(["a".to_owned()]))]);
        assert!(progress.ahead.keys().copied().eq([11]));
        let completed = progress.finish(
            PageEnd::StoppedBefore(8),
            12,
            Some(6),
            |_, _| unreachable!(),
        );
        assert_eq!(
            (completed.end, completed.cursor, completed.through),
            (PageEnd::StoppedBefore(8), 5, None)
        );
        assert!(progress.ahead.keys().copied().eq([11]));
    }

    #[test]
    fn test_page_end_before_batch_item_list_first_and_batch_budget_rules() {
        let batch_a = Some([1u8; 16]);
        let batch_b = Some([2u8; 16]);

        // 1. `ListFirst` breaks on non-`Missed` items without consulting `budget_spent`, and
        // lets consecutive `Missed` items continue (unless budget is spent at a boundary,
        // where `ListFirst` still takes precedence over `Budget`).
        assert_eq!(
            PageEnd::ListFirst(4).before_batch_item(false, Some((4, None)), None, || {
                panic!("ListFirst breaks before budget check on non-Missed")
            }),
            ControlFlow::Break(PageEnd::ListFirst(4))
        );
        assert_eq!(
            PageEnd::ListFirst(4).before_batch_item(true, Some((4, None)), None, || false),
            ControlFlow::Continue(())
        );
        assert_eq!(
            PageEnd::ListFirst(4).before_batch_item(true, Some((5, None)), None, || true),
            ControlFlow::Break(PageEnd::ListFirst(4))
        );

        // 2. Before any item is processed, or while inside the same batch, `budget_spent` is
        // never consulted.
        assert_eq!(
            PageEnd::Read { more: true }.before_batch_item(false, None, batch_a, || {
                panic!("no budget break before first item")
            }),
            ControlFlow::Continue(())
        );
        assert_eq!(
            PageEnd::Read { more: true }.before_batch_item(
                false,
                Some((5, batch_a)),
                batch_a,
                || { panic!("same batch must not split on budget") }
            ),
            ControlFlow::Continue(())
        );

        // 3. Leaving a batch or following an unbatched item consults `budget_spent` and stops
        // at `Budget(last)` when spent.
        assert_eq!(
            PageEnd::Read { more: true }.before_batch_item(
                false,
                Some((5, batch_a)),
                batch_b,
                || { true }
            ),
            ControlFlow::Break(PageEnd::Budget(5))
        );
        assert_eq!(
            PageEnd::Read { more: false }.before_batch_item(
                false,
                Some((6, None)),
                batch_a,
                || { true }
            ),
            ControlFlow::Break(PageEnd::Budget(6))
        );
        assert_eq!(
            PageEnd::Read { more: true }.before_batch_item(false, Some((6, None)), None, || false),
            ControlFlow::Continue(())
        );
        assert_eq!(
            PageEnd::StoppedBefore(4).before_batch_item(true, None, None, || {
                panic!("StoppedBefore breaks before budget check")
            }),
            ControlFlow::Break(PageEnd::StoppedBefore(4))
        );
    }

    #[test]
    fn test_needs_checkpoint_relist_covers_gap_and_earlier_listing() {
        let epoch = FeedEpoch::new(2, None);
        // No checkpoint gap never triggers relisting.
        assert!(!needs_checkpoint_relist(epoch, 2, None, None));
        // A gap with no listing or an earlier listing requires relisting.
        assert!(needs_checkpoint_relist(epoch, 2, Some((4, 10)), None));
        assert!(needs_checkpoint_relist(
            epoch,
            2,
            Some((4, 10)),
            Some(ListedBefore { since: None }),
        ));
        assert!(needs_checkpoint_relist(
            epoch,
            2,
            Some((4, 10)),
            Some(ListedBefore {
                since: Some((2, 9)),
            }),
        ));
        // A listing already covering the checkpoint skips relisting.
        assert!(!needs_checkpoint_relist(
            epoch,
            2,
            Some((4, 10)),
            Some(ListedBefore {
                since: Some((2, 10)),
            }),
        ));
        assert!(!needs_checkpoint_relist(
            epoch,
            2,
            Some((4, 10)),
            Some(ListedBefore {
                since: Some((2, 12)),
            }),
        ));
    }
}
