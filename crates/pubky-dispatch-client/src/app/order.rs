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

use serde::{Deserialize, Serialize};

use super::feed::feed_place;
use super::records::ListDue;
use super::state::{Cursor, Tx, key};
use super::{App, AppError, AppState, ProtocolSet, corrupt};

/// Where an item stands in feed order, as [`App::feed_order`] gives it.
pub(crate) type FeedOrder = (u8, u64, u64);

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
    /// How far protocol `name` has been told, (generation, `seq`).
    pub(crate) fn told(&self, name: &str) -> (u64, u64) {
        self.order.positions.at(Some(name), &self.state.cursor)
    }

    /// May the app deliver to `name` at the current point in the read? On a page,
    /// check the position the walk has covered. Outside a page, require the protocol
    /// to have reached the front of the read and finished its outstanding listing.
    /// If the protocol is behind, the caller must hold the item or retain the call.
    pub(crate) fn may_tell(&self, name: &str) -> bool {
        self.order.may_tell(&self.state, &self.protocols, name)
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
        self.protocols
            .iter()
            .any(|registered| self.may_tell(&registered.name))
    }

    /// Replace the working positions and reset the walk only after checking
    /// every stored position (Dispatch spec 8.3).
    pub(crate) async fn load_told(&mut self) -> Result<(), AppError> {
        let stored = self.reader().scan::<Told>(TOLD_PREFIX).await?;
        self.order.reload(stored, &self.state, &self.protocols)?;
        self.end_stubs();
        Ok(())
    }
}

/// Feed progress and what still stands in the way of each protocol (Dispatch spec 8.3).
/// Read the cursor, generation history and owed deletions from live state at each decision.
#[derive(Default)]
pub(super) struct ProtocolOrder {
    pub(super) positions: Positions,
    /// Last sequence covered in the cursor's generation during a walk.
    /// Outside a walk delivery uses the furthest protocol position instead.
    walk: Option<u64>,
    /// The last listing step updates these independently of reloading `told/`.
    pub(super) listings: ListDue,
    /// Reconstructed from retained work, including calls at sequence zero.
    pending_calls: Vec<Kept>,
}

impl ProtocolOrder {
    fn reload(
        &mut self,
        stored: Vec<(String, Told)>,
        state: &AppState,
        protocols: &ProtocolSet,
    ) -> Result<(), AppError> {
        self.positions = Positions::from_stored(stored, state, protocols)?;
        self.end_walk();
        self.pending_calls.clear();
        Ok(())
    }

    fn told_order(&self, state: &AppState, name: &str) -> FeedOrder {
        let (generation, seq) = self.positions.at(Some(name), &state.cursor);
        feed_place(state, generation, seq)
    }

    /// The read's front: the furthest any protocol has been told through.
    fn front(&self, state: &AppState, protocols: &ProtocolSet) -> FeedOrder {
        let cursor = feed_place(state, state.cursor.generation, state.cursor.seq);
        protocols
            .iter()
            .map(|registered| self.told_order(state, &registered.name))
            .max()
            .unwrap_or(cursor)
    }

    /// The furthest `seq` of the cursor's sequence any protocol has been told through, the
    /// cursor at least.
    pub(super) fn furthest_told(&self, state: &AppState, protocols: &ProtocolSet) -> u64 {
        let cursor = feed_place(state, state.cursor.generation, state.cursor.seq);
        let front = self.front(state, protocols).max(cursor);
        if front.0 == cursor.0 {
            front.2
        } else {
            cursor.2
        }
    }

    fn may_tell(&self, state: &AppState, protocols: &ProtocolSet, name: &str) -> bool {
        let through = match self.walk {
            Some(seq) => feed_place(state, state.cursor.generation, seq),
            None if self.listings.at(name).is_some() => return false,
            None => self.front(state, protocols),
        };
        self.ready_at(state, name, through, Handover::Through)
    }

    /// The walk handled the item at `seq`: each protocol that was in step with it, or is
    /// one of `run` (waiting only for the listing the item before owes), moves to `seq`,
    /// but one of `left`, which didn't take it, stays right before it.
    pub(super) fn step_told(
        &mut self,
        state: &AppState,
        protocols: &ProtocolSet,
        seq: u64,
        left: &BTreeSet<String>,
        run: &BTreeSet<String>,
    ) {
        let generation = state.cursor.generation;
        let at = feed_place(state, generation, seq);
        for registered in protocols.iter() {
            let name = &registered.name;
            if !self.may_tell(state, protocols, name) && !run.contains(name) {
                continue;
            }
            if left.contains(name) {
                self.positions
                    .set(name, (generation, seq.saturating_sub(1)));
            } else if self.told_order(state, name) < at {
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
        state: &AppState,
        name: &str,
        at: FeedOrder,
        handover: Handover,
    ) -> bool {
        let through = match handover {
            Handover::Listing | Handover::Call => Some((at.0, at.1, at.2.saturating_sub(1))),
            Handover::Through => Some(at),
            Handover::Gap => None,
        };
        if through.is_some_and(|through| self.told_order(state, name) < through) {
            return false;
        }
        if handover != Handover::Listing
            && self.listings.at(name).is_some_and(|listing| {
                listing.is_none_or(|(generation, seq)| feed_place(state, generation, seq) <= at)
            })
        {
            return false;
        }
        // A call or deletion can run at its own position. A gap or delivery
        // through that position waits for both to finish.
        let blocks = |generation, seq| {
            let order = feed_place(state, generation, seq);
            order < at || (order == at && matches!(handover, Handover::Through | Handover::Gap))
        };
        !state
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
    pub(super) fn told_through(&mut self, state: &AppState, name: &str, generation: u64, seq: u64) {
        if self.told_order(state, name) < feed_place(state, generation, seq) {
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
    pub(super) fn settle_told(&mut self, state: &AppState, protocols: &ProtocolSet, kept: &[Kept]) {
        self.pending_calls = kept.iter().filter(|item| item.call).cloned().collect();
        let cursor = (state.cursor.generation, state.cursor.seq);
        let cursor_at = feed_place(state, cursor.0, cursor.1);
        for registered in protocols.iter() {
            let name = &registered.name;
            let held = self.positions.at(Some(name), &state.cursor);
            let at_least = if feed_place(state, held.0, held.1) < cursor_at {
                cursor
            } else {
                held
            };
            let first = kept
                .iter()
                .find(|kept| kept.names.contains(name))
                .map(|kept| (kept.generation, kept.seq.saturating_sub(1)));
            let settled = match first {
                Some(before)
                    if feed_place(state, before.0, before.1)
                        < feed_place(state, at_least.0, at_least.1) =>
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
        state: &AppState,
        name: &str,
        kept: &[Kept],
    ) -> Option<FeedOrder> {
        let at = self.told_order(state, name);
        let blocked = kept.iter().any(|item| {
            item.names.iter().any(|owner| owner == name)
                && feed_place(state, item.generation, item.seq.saturating_sub(1)) == at
        });
        (!blocked).then_some(at)
    }

    /// Start delivery and the next page at the same position. A protocol
    /// behind the checkpoint can bring both back to its position if it can
    /// move, but never before the cursor (Dispatch spec 8.3).
    pub(super) fn begin_walk(
        &mut self,
        state: &AppState,
        protocols: &ProtocolSet,
        from: u64,
        kept: &[Kept],
    ) -> u64 {
        let cursor = state.cursor;
        let cursor_at = feed_place(state, cursor.generation, cursor.seq);
        let mut start = from;
        for registered in protocols.iter() {
            let Some(at) = self.unblocked_at(state, &registered.name, kept) else {
                continue;
            };
            // One behind the cursor waits for what is kept for it; one of another sequence
            // has nothing to walk here.
            if at < cursor_at || at.0 != cursor_at.0 {
                continue;
            }
            start = start.min(at.2.max(cursor.seq));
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
        state: &AppState,
        protocols: &ProtocolSet,
    ) -> Result<Self, AppError> {
        let mut read = feed_place(state, state.cursor.generation, state.cursor.seq);
        if let Some(chain) = &state.chain {
            let scanned = feed_place(state, chain.read_through.0, chain.read_through.1);
            if scanned.0 == 2 {
                return Err(corrupt());
            }
            read = read.max(scanned);
        }
        let mut by_name = BTreeMap::new();
        for (name, at) in stored {
            let order = feed_place(state, at.generation, at.seq);
            if !protocols.contains(&name) || order.0 == 2 || order > read {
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
