//! Receive scheduling, active-read tracking, page progress and wait handoff
//! (Dispatch spec 8.2, 8.3; Dispatch wire 7.4.4).
//!
//! This module owns the pure scheduling decisions of a feed read and the ephemeral
//! in-memory state carried between reads, independent of [`super::App`], storage and
//! network I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::ops::Position;

use super::super::events::AppEvent;
use super::super::order::KeptAhead;
use super::super::protocol::RETRY_EVENT_READS;
use super::super::records::{ListedBefore, Listing, REOPEN_TRIES_PER_READ};
use super::super::wait::{NextWait, UPKEEP_READ_MS, WaitFrom, Woken};
use super::{HeldCursor, ReceiveReport};

/// Where a read that stopped with more to do went on to, kept so the next read goes on from
/// there rather than from the cursor, past the entries held behind it (`feed_at`, `STATE.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct FeedAt {
    pub(super) generation: u64,
    pub(super) after: u64,
    pub(super) blocked: Option<u64>,
}

/// Ephemeral receive scheduling, active-read failure caps, owed-call hold tracking and wait
/// handoff owned by [`super::App`] across reads (Dispatch spec 8.2, 8.3; Dispatch wire 7.4.4).
#[derive(Default)]
pub(crate) struct FeedSchedule {
    /// Where a wait for the feed starts, as the last read left it ([`super::App::feed_wait`]).
    /// In memory only: a restart waits from the cursor.
    next_wait: NextWait,
    /// The device time the last read that succeeded ended, in memory only: a quiet wait
    /// past [`UPKEEP_READ_MS`] after it is a read ([`super::App::feed_wait`]).
    read_done_ms: Option<u64>,
    /// How many reads ([`super::App::receive`]) this app began since it was loaded.
    reads_begun: u64,
    /// How many times an owed reopening failed in the read under way ([`super::App::receive`]):
    /// after [`REOPEN_TRIES_PER_READ`], it is left for the next read. Outside a read every
    /// fetch can try again.
    reopen_failures: Option<u32>,
    /// How many reads in a row stopped at an owed call or deny list gap the protocol didn't
    /// take ([`AppEvent::OwedCallHeld`]).
    owed_held_reads: u32,
    /// Set by a read or own-identity update that stops short of its feed for what the next
    /// read ends, not a protocol: its provider-loss list step waits for a read that reads on.
    read_short: bool,
    /// True while `process_page_body` owns an open page transaction (`Read::tx`). Stored in an
    /// `Arc<AtomicBool>` so [`OpenPageGuard`] always resets it on error, panic, or cancellation.
    open_page: Arc<AtomicBool>,
    /// Set when a mid-page own-identity refresh saw `data_epoch` rise while a page was open, so
    /// key parts are fetched and records reopened only after the page commits.
    page_epoch_rose: bool,
    /// Set when a mid-page own-identity refresh listed a pending renewal while a page was open,
    /// so renewal adoption runs only after the page commits (unless an `ItemType::Identity` on
    /// the same page commits `read.tx` and adopts it first).
    page_renewal_due: bool,
}

/// Clears [`FeedSchedule::open_page`] on every exit path from `process_page_body`, including
/// early error returns and dropped futures.
pub(super) struct OpenPageGuard(Arc<AtomicBool>);

impl Drop for OpenPageGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl FeedSchedule {
    /// Mark that `process_page_body` holds an open page transaction until the returned guard drops.
    pub(super) fn enter_page(&mut self) -> OpenPageGuard {
        self.page_epoch_rose = false;
        self.page_renewal_due = false;
        self.open_page.store(true, Ordering::Release);
        OpenPageGuard(Arc::clone(&self.open_page))
    }

    /// Whether a feed page currently holds an open uncommitted transaction.
    pub(crate) fn page_open(&self) -> bool {
        self.open_page.load(Ordering::Acquire)
    }

    /// Defer an epoch-rise key fetch and reopening until after the open page commits.
    pub(crate) fn note_page_epoch_rose(&mut self) {
        self.page_epoch_rose = true;
    }

    /// Defer adopting a newly listed renewal until after the open page commits.
    pub(crate) fn note_page_renewal_due(&mut self) {
        self.page_renewal_due = true;
    }

    /// Take deferred `(epoch_rose, renewal_due)` flags recorded while the page was open.
    pub(super) fn take_page_follow_up(&mut self) -> (bool, bool) {
        (
            std::mem::take(&mut self.page_epoch_rose),
            std::mem::take(&mut self.page_renewal_due),
        )
    }

    /// Start an outer `receive` call, sharing the reopening failure cap across a provider
    /// take-over retry until [`Self::end_read`] clears it.
    pub(super) fn begin_read(&mut self) {
        self.reopen_failures = Some(0);
    }

    /// End the outer `receive` call, clearing the per-read reopening failure cap.
    pub(super) fn end_read(&mut self) {
        self.reopen_failures = None;
    }

    /// Start one pass at the current service inside a read.
    pub(super) fn begin_pass(&mut self) {
        self.reads_begun = self.reads_begun.wrapping_add(1);
        self.read_short = false;
        self.next_wait = NextWait::Cursor;
    }

    /// How many read passes this app has begun since it was loaded.
    pub(crate) fn reads_begun(&self) -> u64 {
        self.reads_begun
    }

    /// Mark that the current pass (or an own-identity update) stopped short of the feed.
    pub(crate) fn note_read_short(&mut self) {
        self.read_short = true;
    }

    /// Whether the current pass stopped short of the feed.
    pub(crate) fn is_read_short(&self) -> bool {
        self.read_short
    }

    /// Whether this read already hit its cap of failed record reopenings.
    pub(crate) fn reopen_exhausted(&self) -> bool {
        self.reopen_failures
            .is_some_and(|n| n >= REOPEN_TRIES_PER_READ)
    }

    /// Record one failed reopening during an active read.
    pub(crate) fn note_reopen_failure(&mut self) {
        if let Some(failures) = &mut self.reopen_failures {
            *failures += 1;
        }
    }

    /// Count the first read that ends with an owed call kept.
    pub(super) fn note_call_owed(&mut self) {
        if self.owed_held_reads == 0 {
            self.owed_held_reads = 1;
        }
    }

    /// Reset the consecutive owed-hold streak when an initial listing prevented owed calls.
    pub(super) fn reset_owed_held(&mut self) {
        self.owed_held_reads = 0;
    }

    /// Record whether this pass's owed-call retries held a protocol or stopped the feed,
    /// emitting [`AppEvent::OwedCallHeld`] once the streak reaches [`RETRY_EVENT_READS`].
    pub(super) fn record_owed_outcome(
        &mut self,
        owed_held: bool,
        failed_any: bool,
    ) -> Option<AppEvent> {
        if owed_held || failed_any {
            self.owed_held_reads = self.owed_held_reads.saturating_add(1);
            (self.owed_held_reads >= RETRY_EVENT_READS).then_some(AppEvent::OwedCallHeld {
                reads: self.owed_held_reads,
            })
        } else {
            self.owed_held_reads = 0;
            None
        }
    }

    /// Whether an owed call or deny gap still held a protocol on the last pass.
    pub(super) fn has_owed_held(&self) -> bool {
        self.owed_held_reads != 0
    }

    /// Record the wait position established by a pass.
    pub(crate) fn set_next_wait(&mut self, wait: NextWait) {
        self.next_wait = wait;
    }

    /// Record completion of an outer `receive` call. A stopped read forces [`NextWait::Later`]
    /// until a subsequent read gets further.
    pub(super) fn finish_read(&mut self, now_ms: u64, stopped: bool) {
        if stopped {
            self.next_wait = NextWait::Later;
        }
        self.read_done_ms = Some(now_ms);
    }

    /// Whether the last read left waits in [`NextWait::Later`].
    pub(crate) fn waits_later(&self) -> bool {
        self.next_wait == NextWait::Later
    }

    /// Resolve the starting position and follow-up flag for [`super::App::feed_wait`].
    /// Never waits from behind `cursor` (Dispatch wire 7.4.4). When the last read ended in
    /// `cursor`'s generation, `advance` may move the starting position past consecutive own
    /// effect writes that directly follow it.
    pub(crate) fn wait_from_with(
        &self,
        cursor: Position,
        advance: impl FnOnce(Position, bool) -> Position,
    ) -> Result<(Position, bool), Woken> {
        match self.next_wait {
            NextWait::Later => Err(Woken::ReadLater),
            NextWait::From(from) if from.position.generation == cursor.generation => {
                let seq = from.position.seq.max(cursor.seq);
                let read_through = Position { seq, ..cursor };
                Ok((advance(read_through, from.again), from.again))
            }
            NextWait::From(_) | NextWait::Cursor => Ok((cursor, false)),
        }
    }

    /// Whether a quiet wait ending at `ends_ms` must wake as [`Woken::ReadNow`] for periodic
    /// upkeep or a kept-batch retry deadline.
    pub(crate) fn read_due_by(&self, ends_ms: u64, kept_until_ms: Option<u64>) -> bool {
        let upkeep = self
            .read_done_ms
            .is_none_or(|done| ends_ms >= done.saturating_add(UPKEEP_READ_MS));
        let kept = kept_until_ms.is_some_and(|until| {
            until <= ends_ms && self.read_done_ms.is_none_or(|done| done < until)
        });
        upkeep || kept
    }

    #[cfg(test)]
    pub(crate) fn next_wait(&self) -> NextWait {
        self.next_wait
    }

    #[cfg(test)]
    pub(crate) fn advance_reads_begun(&mut self) {
        self.reads_begun = self.reads_begun.wrapping_add(1);
    }
}

/// Whether the initial listing allows owed calls and the feed walk to proceed, without
/// carrying [`FeedEnd`] across the key-wait request `.await` (Dispatch spec 8.2, 8.3).
pub(super) enum PreWalkStart {
    /// The initial listing stopped before owed calls on its budget or record check.
    ListingUnfinished,
    /// The initial listing waits for a scope key and blocked all protocols.
    ListingWaitsForKey,
    /// Owed calls and the feed walk may proceed with the remaining listing turn.
    Ready(ReadListing),
}

impl PreWalkStart {
    /// Whether the initial listing prevented owed calls and the feed walk.
    pub(super) fn is_blocked(&self) -> bool {
        !matches!(self, Self::Ready(_))
    }

    /// Convert into the walk's listing turn or the blocking [`FeedEnd`].
    pub(super) fn into_turn(self) -> ControlFlow<FeedEnd, ReadListing> {
        match self {
            Self::ListingUnfinished => ControlFlow::Break(FeedEnd::ListingUnfinished),
            Self::ListingWaitsForKey => ControlFlow::Break(FeedEnd::ListingWaitsForKey),
            Self::Ready(turn) => ControlFlow::Continue(turn),
        }
    }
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
    pub(super) fn start(listing: Listing, pages: u32) -> (PreWalkStart, bool) {
        match listing {
            Listing::WaitsForKey => (PreWalkStart::ListingWaitsForKey, true),
            Listing::Unfinished { .. } => (PreWalkStart::ListingUnfinished, false),
            Listing::NotDue { .. } | Listing::Listed { .. } => {
                let mut turn = Self::Available {
                    pages,
                    wait_told: false,
                };
                let tell = turn.finish(listing, true);
                (PreWalkStart::Ready(turn), tell)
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_feed_schedule_scopes_reopen_cap_across_passes_and_clears_on_end() {
        let mut schedule = FeedSchedule::default();
        // Outside a read, failures do not accumulate or exhaust the cap.
        schedule.note_reopen_failure();
        assert!(!schedule.reopen_exhausted());

        schedule.begin_read();
        schedule.begin_pass();
        assert_eq!(schedule.reads_begun(), 1);
        assert!(!schedule.is_read_short());
        schedule.note_read_short();
        assert!(schedule.is_read_short());
        schedule.note_reopen_failure();
        assert!(!schedule.reopen_exhausted());

        // A provider retry pass resets read_short and next_wait, but keeps reopen_failures.
        schedule.set_next_wait(NextWait::Later);
        schedule.begin_pass();
        assert_eq!(schedule.reads_begun(), 2);
        assert!(!schedule.is_read_short());
        assert!(!schedule.waits_later());
        assert!(!schedule.reopen_exhausted());
        schedule.note_reopen_failure();
        assert!(schedule.reopen_exhausted());

        schedule.end_read();
        assert!(!schedule.reopen_exhausted());
    }

    #[test]
    fn test_feed_schedule_owed_hold_streak_and_wait_handoff() {
        let mut schedule = FeedSchedule::default();
        assert!(!schedule.has_owed_held());
        schedule.note_call_owed();
        assert!(schedule.has_owed_held());
        // Calling note_call_owed again does not escalate past 1.
        schedule.note_call_owed();
        assert_eq!(schedule.record_owed_outcome(true, false), None);
        assert_eq!(
            schedule.record_owed_outcome(false, true),
            Some(AppEvent::OwedCallHeld {
                reads: RETRY_EVENT_READS,
            })
        );
        schedule.reset_owed_held();
        assert!(!schedule.has_owed_held());

        // Wait handoff never goes behind the cursor, applies `advance` only on same-generation
        // `NextWait::From`, and enforces NextWait::Later on stop.
        let cursor = Position {
            generation: 2,
            seq: 10,
        };
        assert!(schedule.read_due_by(1_000, None));
        assert_eq!(
            schedule.wait_from_with(cursor, |_, _| panic!("must not advance from Cursor")),
            Ok((cursor, false))
        );
        schedule.set_next_wait(NextWait::From(WaitFrom {
            position: Position { seq: 5, ..cursor },
            again: true,
        }));
        let mut saw_advance = None;
        assert_eq!(
            schedule.wait_from_with(cursor, |read_through, again| {
                saw_advance = Some((read_through, again));
                Position {
                    seq: read_through.seq + 3,
                    ..read_through
                }
            }),
            Ok((Position { seq: 13, ..cursor }, true))
        );
        assert_eq!(saw_advance, Some((cursor, true)));
        schedule.set_next_wait(NextWait::From(WaitFrom {
            position: Position {
                generation: 1,
                seq: 50,
            },
            again: true,
        }));
        assert_eq!(
            schedule.wait_from_with(cursor, |_, _| panic!("must not advance across generations")),
            Ok((cursor, false))
        );
        schedule.finish_read(5_000, false);
        assert!(!schedule.read_due_by(5_000 + UPKEEP_READ_MS - 1, None));
        assert!(schedule.read_due_by(5_000 + UPKEEP_READ_MS, None));
        assert!(!schedule.read_due_by(6_000, Some(5_000)));
        assert!(schedule.read_due_by(6_000, Some(5_001)));
        schedule.finish_read(7_000, true);
        assert!(schedule.waits_later());
        assert_eq!(
            schedule.wait_from_with(cursor, |_, _| panic!("must not advance on Later")),
            Err(Woken::ReadLater)
        );
    }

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
            assert!(start.is_blocked());
            let ControlFlow::Break(initial) = start.into_turn() else {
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
            let (PreWalkStart::Ready(mut turn), tell) = ReadListing::start(waiting, 3) else {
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
    fn test_open_page_guard_clears_on_drop_and_resets_deferred_follow_up() {
        let mut schedule = FeedSchedule::default();
        assert!(!schedule.page_open());
        {
            let _guard = schedule.enter_page();
            assert!(schedule.page_open());
            schedule.note_page_epoch_rose();
            schedule.note_page_renewal_due();
        }
        assert!(!schedule.page_open());
        assert_eq!(schedule.take_page_follow_up(), (true, true));
        assert_eq!(schedule.take_page_follow_up(), (false, false));

        // Abandoned deferred flags from an aborted page must not leak into the next page.
        {
            let _guard = schedule.enter_page();
            schedule.note_page_epoch_rose();
            schedule.note_page_renewal_due();
        }
        let _next = schedule.enter_page();
        assert!(schedule.page_open());
        assert_eq!(schedule.take_page_follow_up(), (false, false));
    }
}
