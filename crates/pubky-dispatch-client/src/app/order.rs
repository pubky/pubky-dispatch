//! The app delivers feed items in order to each protocol (Dispatch spec 8.3). If one
//! protocol falls behind, the others can continue. A deny list change or gap stops
//! delivery to all protocols at that position.
//!
//! # What waits for a protocol
//!
//! `told/<name>` ([`Told`]) records how far the protocol has processed the feed.
//! [`App::may_tell`] checks that position and outstanding work before delivery.
//!
//! - Messages wait before validation, duplicate detection, local storage or disposal.
//!   A record write waits for the owner of its collection, or for all protocols if the
//!   app cannot identify the owner.
//! - A resend, missed-entries or deny list callback that fails or cannot run stays in
//!   `owed/` with its remaining owners. A listing due at a feed item stays in `list_due`.
//!   On retry, each protocol completes its listing before a call at the same position,
//!   including position zero. A deny list gap (`dgap`) waits for every owner's
//!   prerequisites.
//! - Retrying a locally stored entry, rereading a record marked by an upload, or opening
//!   a record with a newly available key waits until the owner has caught up with the
//!   read and completed its outstanding listing.
//!
//! # Resuming a read
//!
//! At the start of a read the app reconstructs each protocol's position
//! ([`ProtocolOrder::settle_told`]) and retries eligible work in feed order. A retained call or
//! listing ahead of the cursor waits for the read to deliver earlier items to its owners.
//! A subsequent read can then retry the work even if the shared cursor still lags.
//!
//! A page walk resumes at `feed_at`, or at an earlier protocol position if that protocol
//! has a feed item to process. The walk starts no earlier than the cursor. A page,
//! callback or listing commits the position it advances. After a crash, the walk may
//! revisit an item whose effects already committed. `seen/` and the processed pair
//! identify a handled message, `asked/` and the remaining owners identify a handled
//! call, and the stored version identifies a handled record write.
//!
//! # Work outside feed order
//!
//! Explicit record reads and listings, replies to the app's own writes, outgoing messages,
//! and outbox, kept-batch, provider-change and restore reports follow their own calls.
//! A join, restore or new certificate requires listings before feed delivery begins.
//! A duty about a locally stored entry concerns an entry the owner already reached.
//!
//! A listing or post-upload read returns the record as it stands at read time. A receive
//! step can read another protocol's current record independently of that owner's
//! notifications. Receive steps and protocol batches can write only their owner's records.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::records::IdentityDoc;
use serde::{Deserialize, Serialize};

use super::records::{DeletionHolds, ListDue};
use super::state::{Cursor, Reader, Tx, key};
use super::{App, AppError, FeedPosition, ProtocolSet, corrupt};

/// Generation horizon defining feed-order classes without borrowing `AppState`
/// (Dispatch spec 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FeedEpoch {
    pub(crate) known: u64,
    pub(crate) recovery_from: Option<u64>,
}

impl FeedEpoch {
    pub(crate) fn new(known: u64, recovery_from: Option<u64>) -> Self {
        Self {
            known,
            recovery_from,
        }
    }

    pub(crate) fn from_doc(doc: &IdentityDoc) -> Self {
        Self::new(doc.generation(), doc.body().recovery_from)
    }

    pub(crate) fn order(self, generation: u64, seq: u64) -> FeedOrder {
        FeedOrder::new(self.known, self.recovery_from, generation, seq)
    }

    pub(crate) fn received_order(
        self,
        a: FeedPosition,
        b: FeedPosition,
    ) -> Option<std::cmp::Ordering> {
        FeedOrder::order(self.known, self.recovery_from, a, b)
    }

    /// Whether generations `a` and `b` belong to the same feed sequence (Dispatch spec 8.3).
    pub(crate) fn same_sequence(self, a: u64, b: u64) -> bool {
        self.order(a, 0).same_sequence(self.order(b, 0))
    }
}

/// Delivery requires a total order even where [`App::received_order`]
/// cannot establish the order of two received items (Dispatch spec 8.3).
/// Derived ordering uses the field and variant order below. Lost positions come
/// first, then current, then future. Within each class, generation precedes
/// `seq`. All current generations share one sequence and use zero for generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FeedOrder {
    class: SequenceClass,
    generation: u64,
    seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SequenceClass {
    Lost,
    Current,
    Future,
}

impl FeedOrder {
    pub(crate) fn new(known: u64, recovery_from: Option<u64>, generation: u64, seq: u64) -> Self {
        if generation > known {
            Self {
                class: SequenceClass::Future,
                generation,
                seq,
            }
        } else if recovery_from.is_some_and(|lost| generation <= lost) {
            Self {
                class: SequenceClass::Lost,
                generation,
                seq,
            }
        } else {
            // A move preserves the sequence. Ignore generation within it.
            Self {
                class: SequenceClass::Current,
                generation: 0,
                seq,
            }
        }
    }

    /// Lost and future classes can each span several sequences.
    pub(super) fn same_class(self, other: Self) -> bool {
        self.class == other.class
    }

    /// Only current generations are known to share a sequence across a move.
    pub(super) fn same_sequence(self, other: Self) -> bool {
        self.same_class(other) && self.generation == other.generation
    }

    pub(crate) fn received_order(self, other: Self) -> Option<std::cmp::Ordering> {
        let by_seq = self.seq.cmp(&other.seq);
        if self.same_sequence(other) {
            return Some(by_seq);
        }
        if !self.same_class(other)
            && (self.class == SequenceClass::Lost || other.class == SequenceClass::Lost)
        {
            return Some(self.class.cmp(&other.class));
        }
        // A loss between these generations would put them in generation order.
        // Without one, seq decides. Only report an order when both agree.
        (self.generation.cmp(&other.generation) == by_seq).then_some(by_seq)
    }

    pub(crate) fn order(
        known: u64,
        recovery_from: Option<u64>,
        a: FeedPosition,
        b: FeedPosition,
    ) -> Option<std::cmp::Ordering> {
        Self::new(known, recovery_from, a.generation, a.seq).received_order(Self::new(
            known,
            recovery_from,
            b.generation,
            b.seq,
        ))
    }

    pub(crate) fn covers(
        known: u64,
        recovery_from: Option<u64>,
        at: FeedPosition,
        earlier: FeedPosition,
    ) -> bool {
        Self::order(known, recovery_from, at, earlier).is_some_and(std::cmp::Ordering::is_ge)
    }
}

/// `told/<name>`: how far protocol `name` has been told ([`Told`]).
pub(crate) const TOLD_PREFIX: &str = "told/";

/// No more events or calls are due to a departed app's protocols (Dispatch spec 12.3).
pub(super) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[key::DUTY_PREFIX, key::OWED_PREFIX, TOLD_PREFIX])
}

pub(super) fn told_key(name: &str) -> String {
    format!("{TOLD_PREFIX}{name}")
}

/// How far a protocol has been told: everything the read covered at or before
/// (`generation`, `seq`) that was for it. Absent for a protocol at the cursor, as after a
/// join or a restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Told {
    pub(crate) generation: u64,
    pub(crate) seq: u64,
}

/// Something the cursor passed, or may pass, that is kept for the protocols it names
/// until each takes it: a call (`owed/`) or the listing a feed item owes (`list_due`).
#[derive(Clone, Debug)]
pub(crate) struct Kept {
    pub(crate) generation: u64,
    pub(crate) seq: u64,
    pub(crate) names: Vec<String>,
    /// A call, whose item the walk doesn't handle again; not a listing.
    pub(crate) call: bool,
    /// A higher held cursor reported at this position, distinct from its ordinary item.
    pub(crate) held_gap: Option<u64>,
    /// A deny list change, which no protocol is handed anything past while it is kept.
    pub(crate) deny: bool,
}

/// What is kept past the cursor at one `seq` of the cursor's sequence: the protocols it
/// names, and whether a call is among it.
#[derive(Clone, Debug, Default)]
pub(crate) struct KeptAhead {
    pub(crate) names: Vec<String>,
    pub(crate) call: bool,
    /// A deny list change is among it: the read stops there for every protocol.
    pub(crate) deny: bool,
}

/// Decision for one retained call during [`App::retry_owed`] (Dispatch spec 8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OwedStep {
    /// A deny list change at or before the cursor still waits on an unready owner: hold
    /// the feed and stop retrying later calls.
    HoldFeed,
    /// Skip this call for now (no ready owner, or an ahead deny waits on an unready owner).
    Skip,
    /// Ready owners may retry this call now, with cursor-relative `behind` and `ahead` flags.
    Run {
        ready: Vec<String>,
        behind: bool,
        ahead: bool,
    },
}

/// The callback's place among prerequisites at one feed position (Dispatch spec 8.3).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handover {
    /// The listing precedes a call about the same item.
    Listing,
    /// A retained call follows its listing and all earlier calls.
    Call,
    /// Everything through the position precedes the next handover.
    Through,
    /// A deny list gap waits for what is kept at or before its position, not for the
    /// protocol to be told through it: the feed isn't read while a gap is owed, so what
    /// isn't kept there comes after the gap, or never.
    Gap,
}

impl App {
    /// Where the item at (`generation`, `seq`) stands in feed order (Dispatch spec 8.3). A
    /// cooperative move and a key change in place continue the sequence, so the positions
    /// of the current sequence compare by `seq` alone, whatever generation names them. A
    /// position of a sequence a provider loss ended comes before all of them, by
    /// generation, then `seq`: the newest own `identity.json` names only the newest loss,
    /// so two positions of one lost sequence at different generations may compare out of
    /// feed order; the deny list gap the loss leaves, told after them, carries the full
    /// list. One of a generation past the newest own `identity.json` the app holds, as a
    /// restore in place may carry, is of a sequence it doesn't know yet: it comes after
    /// everything it knows, and waits until the app follows it.
    pub(crate) fn feed_order(&self, generation: u64, seq: u64) -> FeedOrder {
        self.state.feed_epoch().order(generation, seq)
    }

    /// How far protocol `name` has been told, (generation, `seq`).
    pub(crate) fn told(&self, name: &str) -> (u64, u64) {
        self.order.positions.at(Some(name), &self.state.cursor)
    }

    /// May the app deliver to `name` at the current point in the read? On a page,
    /// check the position the walk has covered. Outside a page, require the protocol
    /// to have reached the front of the read and finished its outstanding listing.
    /// If the protocol is behind, the caller must hold the item or retain the call.
    pub(crate) fn may_tell(&self, name: &str) -> bool {
        self.order.may_tell(
            self.state.feed_epoch(),
            self.state.cursor,
            &self.state.holds,
            &self.protocols,
            name,
        )
    }

    /// [`App::may_tell`] for the protocol of a record's collection, or, for `None`, a
    /// record the app can't place with one protocol: every protocol then.
    pub(crate) fn may_tell_of(&self, protocol: Option<&str>) -> bool {
        match protocol {
            Some(name) => self.may_tell(name),
            None => self
                .protocols
                .iter()
                .all(|registered| self.may_tell(&registered.name)),
        }
    }

    /// Whether any protocol may be told the next item: a page with none stops.
    pub(crate) fn any_in_step(&self) -> bool {
        self.order.any_in_step(
            self.state.feed_epoch(),
            self.state.cursor,
            &self.state.holds,
            &self.protocols,
        )
    }
}

/// Replace the working positions and reset the walk only after checking every stored position
/// (Dispatch spec 8.3).
pub(crate) async fn load_told(
    reader: &Reader,
    order: &mut ProtocolOrder,
    epoch: FeedEpoch,
    cursor: Cursor,
    read_through: Option<(u64, u64)>,
    protocols: &ProtocolSet,
) -> Result<(), AppError> {
    let stored = reader.scan::<Told>(TOLD_PREFIX).await?;
    order.reload(stored, epoch, cursor, read_through, protocols)
}

/// Feed progress and what still stands in the way of each protocol (Dispatch spec 8.3).
/// Read the cursor, generation history and owed deletions from live state at each decision.
#[derive(Default)]
pub(super) struct ProtocolOrder {
    positions: Positions,
    /// Last sequence covered in the cursor's generation during a walk.
    /// Outside a walk delivery uses the furthest protocol position instead.
    walk: Option<u64>,
    /// The last listing step updates these independently of reloading `told/`.
    listings: ListDue,
    /// Reconstructed from retained work, including calls at sequence zero.
    pending_calls: Vec<Kept>,
}

impl ProtocolOrder {
    pub(super) fn positions(&self) -> &Positions {
        &self.positions
    }

    pub(super) fn invalidate(&mut self) {
        self.positions.invalidate();
    }

    pub(super) fn needs_load(&self) -> bool {
        self.positions.needs_load()
    }

    pub(super) fn stage(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        self.positions.stage(tx)
    }

    pub(super) fn set_listings(&mut self, due: ListDue) {
        self.listings = due;
    }

    #[cfg(test)]
    pub(super) fn set_position(&mut self, name: &str, at: (u64, u64)) {
        self.positions.set(name, at);
    }

    fn reload(
        &mut self,
        stored: Vec<(String, Told)>,
        epoch: FeedEpoch,
        cursor: Cursor,
        read_through: Option<(u64, u64)>,
        protocols: &ProtocolSet,
    ) -> Result<(), AppError> {
        self.positions = Positions::from_stored(stored, epoch, cursor, read_through, protocols)?;
        self.end_walk();
        self.pending_calls.clear();
        Ok(())
    }

    fn told_order(&self, epoch: FeedEpoch, cursor: Cursor, name: &str) -> FeedOrder {
        let (generation, seq) = self.positions.at(Some(name), &cursor);
        epoch.order(generation, seq)
    }

    /// The read's front: the furthest any protocol has been told through.
    fn front(&self, epoch: FeedEpoch, cursor: Cursor, protocols: &ProtocolSet) -> FeedOrder {
        let at_cursor = epoch.order(cursor.generation, cursor.seq);
        protocols
            .iter()
            .map(|registered| self.told_order(epoch, cursor, &registered.name))
            .max()
            .unwrap_or(at_cursor)
    }

    /// The furthest `seq` of the cursor's sequence any protocol has been told through, the
    /// cursor at least.
    pub(super) fn furthest_told(
        &self,
        epoch: FeedEpoch,
        cursor: Cursor,
        protocols: &ProtocolSet,
    ) -> u64 {
        let at_cursor = epoch.order(cursor.generation, cursor.seq);
        let front = self.front(epoch, cursor, protocols).max(at_cursor);
        if front.same_class(at_cursor) {
            front.seq
        } else {
            cursor.seq
        }
    }

    fn may_tell(
        &self,
        epoch: FeedEpoch,
        cursor: Cursor,
        holds: &DeletionHolds,
        protocols: &ProtocolSet,
        name: &str,
    ) -> bool {
        let through = match self.walk {
            Some(seq) => epoch.order(cursor.generation, seq),
            None if self.listings.at(name).is_some() => return false,
            None => self.front(epoch, cursor, protocols),
        };
        self.ready_at(epoch, cursor, holds, name, through, Handover::Through)
    }

    /// Whether any protocol may be told the next item: a page with none stops.
    pub(super) fn any_in_step(
        &self,
        epoch: FeedEpoch,
        cursor: Cursor,
        holds: &DeletionHolds,
        protocols: &ProtocolSet,
    ) -> bool {
        protocols
            .iter()
            .any(|registered| self.may_tell(epoch, cursor, holds, protocols, &registered.name))
    }

    /// The walk handled the item at `seq`: each protocol that was in step with it, or is
    /// one of `run` (waiting only for the listing the item before owes), moves to `seq`,
    /// but one of `left`, which didn't take it, stays right before it.
    pub(super) fn step_told(
        &mut self,
        epoch: FeedEpoch,
        cursor: Cursor,
        holds: &DeletionHolds,
        protocols: &ProtocolSet,
        seq: u64,
        (left, run): (&BTreeSet<String>, &BTreeSet<String>),
    ) {
        let generation = cursor.generation;
        let at = epoch.order(generation, seq);
        for registered in protocols.iter() {
            let name = &registered.name;
            if !self.may_tell(epoch, cursor, holds, protocols, name) && !run.contains(name) {
                continue;
            }
            if left.contains(name) {
                self.positions
                    .set(name, (generation, seq.saturating_sub(1)));
            } else if self.told_order(epoch, cursor, name) < at {
                self.positions.set(name, (generation, seq));
            }
        }
        // Both positions belong to the cursor's generation.
        if let Some(through) = &mut self.walk {
            *through = (*through).max(seq);
        }
    }

    /// A listing or retained call requires progress through the preceding item.
    /// A call also waits for a listing due at or before its position. A handover
    /// through `at` requires progress through `at` and completion of calls and record
    /// deletions there. Earlier calls and deletions block all three. Check pending
    /// work explicitly even at zero, where there is no preceding position (Dispatch spec 8.3).
    pub(super) fn ready_at(
        &self,
        epoch: FeedEpoch,
        cursor: Cursor,
        holds: &DeletionHolds,
        name: &str,
        at: FeedOrder,
        handover: Handover,
    ) -> bool {
        let through = match handover {
            Handover::Listing | Handover::Call => Some(FeedOrder {
                seq: at.seq.saturating_sub(1),
                ..at
            }),
            Handover::Through => Some(at),
            Handover::Gap => None,
        };
        if through.is_some_and(|through| self.told_order(epoch, cursor, name) < through) {
            return false;
        }
        if handover != Handover::Listing
            && self.listings.at(name).is_some_and(|listing| {
                listing.is_none_or(|(generation, seq)| epoch.order(generation, seq) <= at)
            })
        {
            return false;
        }
        // A call or deletion can run at its own position. A gap or delivery
        // through that position waits for both to finish.
        let blocks = |generation, seq| {
            let order = epoch.order(generation, seq);
            order < at || (order == at && matches!(handover, Handover::Through | Handover::Gap))
        };
        !holds
            .owed_deletions()
            .any(|d| d.owner == name && blocks(d.generation, d.seq))
            && !self.pending_calls.iter().any(|kept| {
                kept.names.iter().any(|owner| owner == name) && blocks(kept.generation, kept.seq)
            })
    }

    /// A new retained call becomes a prerequisite before the read can hand over the
    /// next item, including a call kept at sequence zero (Dispatch spec 8.3).
    pub(super) fn note_pending_call(&mut self, call: Kept) {
        self.pending_calls.retain(|kept| {
            (kept.generation, kept.seq, kept.held_gap) != (call.generation, call.seq, call.held_gap)
        });
        self.pending_calls.push(call);
    }

    /// Protocol `name` took the kept thing at (`generation`, `seq`): it is told through it.
    pub(super) fn told_through(
        &mut self,
        epoch: FeedEpoch,
        cursor: Cursor,
        name: &str,
        generation: u64,
        seq: u64,
    ) {
        if self.told_order(epoch, cursor, name) < epoch.order(generation, seq) {
            self.positions.set(name, (generation, seq));
        }
    }

    /// Set each protocol's position by what is kept for it, `kept` in feed order
    /// ([`Kept`]): right before the first kept thing that names it, or, when that is past
    /// the cursor, between the cursor and it; at the cursor or further when nothing names
    /// it. Everything else for it at or before the cursor was told: the cursor never
    /// passes an item a protocol didn't take unless the item is kept for it.
    ///
    /// The one place this is derived, at each read's start and as the kept things are
    /// taken, so a restore, a provider change and a crash all leave it right.
    pub(super) fn settle_told(
        &mut self,
        epoch: FeedEpoch,
        cursor: Cursor,
        protocols: &ProtocolSet,
        kept: &[Kept],
    ) {
        self.pending_calls = kept.iter().filter(|item| item.call).cloned().collect();
        let cursor_pos = (cursor.generation, cursor.seq);
        let cursor_at = epoch.order(cursor_pos.0, cursor_pos.1);
        for registered in protocols.iter() {
            let name = &registered.name;
            let held = self.positions.at(Some(name), &cursor);
            let at_least = if epoch.order(held.0, held.1) < cursor_at {
                cursor_pos
            } else {
                held
            };
            let first = kept
                .iter()
                .find(|kept| kept.names.contains(name))
                .map(|kept| (kept.generation, kept.seq.saturating_sub(1)));
            let settled = match first {
                Some(before)
                    if epoch.order(before.0, before.1) < epoch.order(at_least.0, at_least.1) =>
                {
                    before
                }
                _ => at_least,
            };
            self.positions.set(name, settled);
        }
    }

    /// The protocol's position unless a retained prerequisite prevents it from moving.
    /// At zero the preceding position is zero itself (Dispatch spec 8.3).
    pub(super) fn unblocked_at(
        &self,
        epoch: FeedEpoch,
        cursor: Cursor,
        name: &str,
        kept: &[Kept],
    ) -> Option<FeedOrder> {
        let at = self.told_order(epoch, cursor, name);
        let blocked = kept.iter().any(|item| {
            item.names.iter().any(|owner| owner == name)
                && epoch.order(item.generation, item.seq.saturating_sub(1)) == at
        });
        (!blocked).then_some(at)
    }

    /// Settle protocol positions against `kept` and decide how one retained call at
    /// `place` proceeds during [`App::retry_owed`] (Dispatch spec 8.3).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn plan_owed_call(
        &mut self,
        epoch: FeedEpoch,
        cursor: Cursor,
        holds: &DeletionHolds,
        protocols: &ProtocolSet,
        kept: &[Kept],
        place: (u64, u64),
        is_deny: bool,
        held_gap: Option<u64>,
        to: &[String],
    ) -> OwedStep {
        self.settle_told(epoch, cursor, protocols, kept);
        let cursor_at = epoch.order(cursor.generation, cursor.seq);
        let order = epoch.order(place.0, place.1);
        let ready: Vec<String> = to
            .iter()
            .filter(|name| {
                self.ready_at(epoch, cursor, holds, name, order, Handover::Call)
                    && !kept.iter().any(|earlier| {
                        earlier.call
                            && earlier.names.contains(name)
                            && epoch.order(earlier.generation, earlier.seq) == order
                            && earlier.held_gap < held_gap
                    })
            })
            .cloned()
            .collect();
        let behind = order < cursor_at;
        let ahead = order > cursor_at && epoch.same_sequence(place.0, cursor.generation);
        if is_deny && ready.len() < to.len() {
            return if order <= cursor_at {
                OwedStep::HoldFeed
            } else {
                OwedStep::Skip
            };
        }
        if ready.is_empty() {
            return OwedStep::Skip;
        }
        OwedStep::Run {
            ready,
            behind,
            ahead,
        }
    }

    /// Settle protocol positions against `kept` and return whether every registered
    /// protocol is blocked on a retained prerequisite in `kept` at its current position.
    pub(super) fn every_protocol_stuck(
        &mut self,
        epoch: FeedEpoch,
        cursor: Cursor,
        protocols: &ProtocolSet,
        kept: &[Kept],
    ) -> bool {
        self.settle_told(epoch, cursor, protocols, kept);
        protocols.iter().all(|registered| {
            self.unblocked_at(epoch, cursor, &registered.name, kept)
                .is_none()
        })
    }

    /// Start delivery and the next page at the same position. A protocol
    /// behind the checkpoint can bring both back to its position if it can
    /// move, but never before the cursor (Dispatch spec 8.3).
    pub(super) fn begin_walk(
        &mut self,
        epoch: FeedEpoch,
        cursor: Cursor,
        protocols: &ProtocolSet,
        from: u64,
        kept: &[Kept],
    ) -> u64 {
        let cursor_at = epoch.order(cursor.generation, cursor.seq);
        let mut start = from;
        for registered in protocols.iter() {
            let Some(at) = self.unblocked_at(epoch, cursor, &registered.name, kept) else {
                continue;
            };
            // One behind the cursor waits for what is kept for it; one of another sequence
            // has nothing to walk here.
            if at < cursor_at || !at.same_class(cursor_at) {
                continue;
            }
            start = start.min(at.seq.max(cursor.seq));
        }
        self.walk = Some(start);
        start
    }

    /// Outside the walk, even a listing ahead of the cursor holds its protocol.
    pub(super) fn end_walk(&mut self) {
        self.walk = None;
    }
}

/// Progress through the feed for each protocol (Dispatch spec 8.3).
/// A failed or interrupted commit requires a reload before the next step.
#[derive(Default)]
#[cfg_attr(test, derive(Clone, Debug, PartialEq, Eq))]
pub(super) struct Positions {
    by_name: BTreeMap<String, Progress>,
    loaded: bool,
}

#[cfg_attr(test, derive(Clone, Debug, PartialEq, Eq))]
struct Progress {
    working: Told,
    /// Last read or successfully staged in a transaction. A new protocol
    /// can need a write even when its first position is zero.
    staged: Option<Told>,
}

impl Positions {
    /// A position beyond both the cursor and authenticated pages could hold up
    /// all other protocols. Reject unknown protocols and future generations too.
    fn from_stored(
        stored: Vec<(String, Told)>,
        epoch: FeedEpoch,
        cursor: Cursor,
        read_through: Option<(u64, u64)>,
        protocols: &ProtocolSet,
    ) -> Result<Self, AppError> {
        let mut read = epoch.order(cursor.generation, cursor.seq);
        if let Some((generation, seq)) = read_through {
            let scanned = epoch.order(generation, seq);
            if scanned.class == SequenceClass::Future {
                return Err(corrupt());
            }
            read = read.max(scanned);
        }
        let mut by_name = BTreeMap::new();
        for (name, at) in stored {
            let order = epoch.order(at.generation, at.seq);
            if !protocols.contains(&name) || order.class == SequenceClass::Future || order > read {
                return Err(corrupt());
            }
            by_name.insert(
                name,
                Progress {
                    working: at,
                    staged: Some(at),
                },
            );
        }
        Ok(Self {
            by_name,
            loaded: true,
        })
    }

    pub(super) fn invalidate(&mut self) {
        self.loaded = false;
    }

    pub(super) fn needs_load(&self) -> bool {
        !self.loaded
    }

    /// A protocol without its own position follows the cursor.
    pub(super) fn at(&self, name: Option<&str>, cursor: &Cursor) -> (u64, u64) {
        match name.and_then(|name| self.by_name.get(name)) {
            Some(at) => (at.working.generation, at.working.seq),
            None => (cursor.generation, cursor.seq),
        }
    }

    /// Settling against a retained prerequisite can move the working position
    /// backwards. Compare with the last staged position only when saving.
    pub(super) fn set(&mut self, name: &str, (generation, seq): (u64, u64)) {
        let working = Told { generation, seq };
        if let Some(at) = self.by_name.get_mut(name) {
            at.working = working;
        } else {
            self.by_name.insert(
                name.to_owned(),
                Progress {
                    working,
                    staged: None,
                },
            );
        }
    }

    /// Write only changed positions in protocol name order. If even the last
    /// write fails, every changed position must still go in the next attempt.
    pub(super) fn stage(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        for (name, at) in &self.by_name {
            if at.staged != Some(at.working) {
                tx.put(&told_key(name), &at.working)?;
            }
        }
        for at in self.by_name.values_mut() {
            at.staged = Some(at.working);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering::{Equal, Greater, Less};

    use super::FeedOrder;

    // Generation 2 was lost, 3 and 4 share a sequence, 5 and 6 are unknown.
    fn at(generation: u64, seq: u64) -> FeedOrder {
        FeedOrder::new(4, Some(2), generation, seq)
    }

    #[test]
    fn test_feed_order_one_sequence_compares_by_seq() {
        for (a, b) in [(1, 1), (3, 4), (5, 5)] {
            assert!(at(a, 8).same_sequence(at(b, 5)));
            assert!(at(a, 8) > at(b, 5));
            assert_eq!(at(a, 8).received_order(at(b, 5)), Some(Greater));
            assert_eq!(at(a, 5), at(b, 5));
            assert_eq!(at(a, 5).received_order(at(b, 5)), Some(Equal));
        }
        assert_eq!(FeedOrder::new(4, None, 1, 7), FeedOrder::new(4, None, 4, 7));
    }

    #[test]
    fn test_feed_order_lost_positions_precede_current_and_future() {
        let lost = at(2, 8);
        for later in [at(3, 5), at(3, 8), at(5, 5), at(5, 8)] {
            assert!(!lost.same_class(later));
            assert!(lost < later);
            assert_eq!(lost.received_order(later), Some(Less));
            assert_eq!(later.received_order(lost), Some(Greater));
        }
    }

    #[test]
    fn test_feed_order_delivery_can_be_known_when_history_is_uncertain() {
        for (a, b, same_class) in [(1, 2, true), (4, 5, false), (5, 6, true)] {
            let earlier = at(a, 8);
            assert_eq!(earlier.same_class(at(b, 8)), same_class);
            assert!(!earlier.same_sequence(at(b, 8)));
            for later in [at(b, 5), at(b, 8)] {
                assert!(earlier < later);
                assert_eq!(earlier.received_order(later), None);
                assert_eq!(later.received_order(earlier), None);
            }
            assert_eq!(earlier.received_order(at(b, 9)), Some(Less));
            assert_eq!(at(b, 9).received_order(earlier), Some(Greater));
        }
    }

    #[test]
    fn test_protocol_order_operates_on_feed_epoch_and_cursor_without_app_state() {
        use std::sync::Arc;

        use pubky_dispatch_core::message::Message;
        use pubky_dispatch_core::records::AppCert;

        use super::{FeedEpoch, Handover, Kept, ProtocolOrder, Told};
        use crate::app::protocol::{
            LocalWrite, MissedEntries, Protocol, ReceivedMessage, ResendNeeded, StoreFailure,
        };
        use crate::app::records::DeletionHolds;
        use crate::app::state::Cursor;
        use crate::app::{ProtocolSet, records::Collection};

        struct DummyProtocol(&'static str);
        impl Protocol for DummyProtocol {
            fn name(&self) -> String {
                self.0.into()
            }
            fn has_keys(&self, _: &str) -> bool {
                true
            }
            fn sent_between_own_apps(&self, _: &str) -> bool {
                false
            }
            fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
                Ok(())
            }
            fn accepts(&self, _: &AppCert) -> Vec<String> {
                Vec::new()
            }
            fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
                Ok(())
            }
            fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
                Ok(Vec::new())
            }
            fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
                Ok(Vec::new())
            }
            fn collections(&self) -> Vec<Collection> {
                Vec::new()
            }
        }

        let protocols = ProtocolSet::new(vec![
            Arc::new(DummyProtocol("chat")) as Arc<dyn Protocol>,
            Arc::new(DummyProtocol("tasks")),
        ])
        .unwrap();
        let epoch = FeedEpoch::new(4, Some(2));
        let cursor = Cursor {
            generation: 4,
            seq: 10,
            ..Cursor::default()
        };
        let holds = DeletionHolds::default();
        let mut order = ProtocolOrder::default();
        order
            .reload(
                vec![
                    (
                        "chat".into(),
                        Told {
                            generation: 4,
                            seq: 10,
                        },
                    ),
                    (
                        "tasks".into(),
                        Told {
                            generation: 4,
                            seq: 12,
                        },
                    ),
                ],
                epoch,
                cursor,
                Some((4, 12)),
                &protocols,
            )
            .unwrap();
        assert_eq!(order.furthest_told(epoch, cursor, &protocols), 12);
        let kept = vec![Kept {
            generation: 4,
            seq: 11,
            names: vec!["chat".into()],
            call: true,
            held_gap: None,
            deny: false,
        }];
        order.settle_told(epoch, cursor, &protocols, &kept);
        assert!(order.ready_at(
            epoch,
            cursor,
            &holds,
            "chat",
            epoch.order(4, 11),
            Handover::Call
        ));
        assert!(!order.ready_at(
            epoch,
            cursor,
            &holds,
            "chat",
            epoch.order(4, 11),
            Handover::Through
        ));
        assert!(order.ready_at(
            epoch,
            cursor,
            &holds,
            "tasks",
            epoch.order(4, 12),
            Handover::Through
        ));
    }
}
