//! One bounded custody pool for inputs waiting on sender standing, a scope key or protocol
//! admission (Dispatch spec 8.2). The age, sender and total selector counts an
//! incoming input before it is passed. Payload deletion and its payload-free notice are
//! one transaction; notices never assert that another copy or effect is absent.
//!
//! Unresolved pending effects and independently uncertain copies are protected. Upkeep
//! admits no new input and may drop in chunks. An input-inclusive selection is indivisible.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};

use pubky_dispatch_core::message::{MessagePlaintext, VerifiedSender};
use pubky_dispatch_core::records::{AppCert, DAY_MS};
use pubky_dispatch_core::sig::SignedDoc;

use super::AppError;
use super::ProtocolSet;
use super::events::{
    AppEvent, DropReason, Duty, EventId, KeptDuty, ParkReason, StoredMessageIdentity,
};
use super::feed::{DutyTarget, FeedState};
use super::protocol::EntryReceipt;
use super::protocols::OpaqueBody;
use super::session::CommitWriter;
use super::state::{HeldEntry, ParkedEntry, ParkedRound, Reader, RetryEntry, Tx, key};
use serde::{Deserialize, Serialize};

/// How long an input waiting on sender standing, a key or protocol admission
/// is kept from its acceptance: 21 days, judged on the highest service time the app
/// verified, so the sender, which answers re-sends for 30 days from a message's first
/// acceptance (Dispatch spec 11), still can when the protocol asks.
pub const MAX_UNVERIFIED_AGE_MS: u64 = 21 * DAY_MS;

/// The most entries in the shared waiting pool the app keeps for one sender identity, the identity the entry's certificate
/// names: 64.
pub const MAX_UNVERIFIED_PER_SENDER: usize = 64;

/// The most entries in the shared waiting pool the app keeps in all: 128. The actual restore transaction must also fit the store byte bound.
pub const MAX_UNVERIFIED_TOTAL: usize = 128;

/// The most entries one upkeep commit drops. Actual encoded deletes and notices must
/// fit the store byte bound; a read takes as many upkeep steps as needed.
pub const UNVERIFIED_DROPS_PER_COMMIT: usize = 64;

/// One entry the bounds count: its local ID, sender identity and acceptance time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Counted {
    pub(crate) id: u64,
    pub(crate) sender: [u8; 32],
    pub(crate) accepted_at_ms: u64,
}

impl Counted {
    /// The order entries go in: accepted earliest first, and of entries accepted at the
    /// same time, the one with the lowest local ID, which was stored first.
    fn order(&self) -> (u64, u64) {
        (self.accepted_at_ms, self.id)
    }
}

/// The entries past the bounds, in the order they are dropped, each with the bound it is
/// past, given every sender/key/admission input the bounds count and the highest service
/// time the app verified (`None` before any verified answer: then none is dropped for its
/// age, since the device clock alone doesn't judge it).
///
/// - **Age:** every entry kept longer than [`MAX_UNVERIFIED_AGE_MS`] from its acceptance.
/// - **Per sender:** of what is left, past a sender's [`MAX_UNVERIFIED_PER_SENDER`], that
///   sender's entries accepted earliest, sender by sender in the order of their
///   identities' bytes.
/// - **Total:** of what is left, past [`MAX_UNVERIFIED_TOTAL`], one entry at a time: the
///   one accepted earliest of the sender identity that holds the most. Of identities that
///   hold as many, the one whose held entries were accepted latest in all (greatest sum of
///   acceptance times across its held entries, and on equal sums the one whose newest entry
///   is newest in [`Counted::order`]: accepted latest, then highest local ID; Dispatch spec
///   8.2 and 19, question 32), so an honest sender whose waiting entries began earlier does
///   not lose a tie merely because it received one recent message.
pub(crate) fn over_bounds(entries: &[Counted], verified_ms: Option<u64>) -> Vec<(u64, DropReason)> {
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(Counted::order);
    let mut drops = Vec::new();
    // Each sender's entries, in the entries' order.
    let mut by_sender: BTreeMap<[u8; 32], Vec<Counted>> = BTreeMap::new();
    for entry in &sorted {
        let aged = verified_ms
            .is_some_and(|now| now.saturating_sub(entry.accepted_at_ms) > MAX_UNVERIFIED_AGE_MS);
        if aged {
            drops.push((entry.id, DropReason::Age));
        } else {
            by_sender.entry(entry.sender).or_default().push(*entry);
        }
    }
    for held in by_sender.values_mut() {
        let over = held.len().saturating_sub(MAX_UNVERIFIED_PER_SENDER);
        for entry in held.drain(..over) {
            drops.push((entry.id, DropReason::PerSender));
        }
    }
    let mut total: usize = by_sender.values().map(Vec::len).sum();
    while total > MAX_UNVERIFIED_TOTAL {
        let largest = by_sender
            .values_mut()
            .filter(|held| !held.is_empty())
            .min_by_key(|held| {
                let sum_accepted_ms: u128 = held
                    .iter()
                    .map(|entry| u128::from(entry.accepted_at_ms))
                    .sum();
                (
                    std::cmp::Reverse(held.len()),
                    std::cmp::Reverse(sum_accepted_ms),
                    std::cmp::Reverse(held.last().map(Counted::order)),
                )
            });
        let Some(held) = largest else {
            break;
        };
        let entry = held.remove(0);
        drops.push((entry.id, DropReason::Total));
        total -= 1;
    }
    drops
}

/// Narrow context required to construct and stage a [`WaitingChange`] without `&App`.
#[derive(Clone, Copy)]
pub(super) struct WaitingContext<'a> {
    pub(super) own_identity: &'a [u8; 32],
    pub(super) ns: &'a str,
    pub(super) duty: DutyTarget<'a>,
}

/// Narrow inputs describing a feed or stored entry entering or updating the bounded waiting pool.
pub(super) struct WaitingEntryInput<'a> {
    pub(super) stored: Option<u64>,
    pub(super) receipt: EntryReceipt,
    pub(super) seq: u64,
    pub(super) generation: u64,
    pub(super) sender: [u8; 32],
    pub(super) cert: &'a SignedDoc,
    pub(super) accepted_at_ms: u64,
    pub(super) plaintext: &'a MessagePlaintext,
    pub(super) reason: ParkReason,
    pub(super) keys_at: Option<u64>,
    pub(super) local: &'a [super::LocalWrite],
}

/// Assemble the incoming waiting candidate, compute over-bounds drops at `verified_ms`, and
/// build a sized [`WaitingChange`] (including owner-local writes) without `&App`.
pub(super) fn prepare_waiting_change(
    feed: &FeedState,
    ctx: WaitingContext<'_>,
    base_next_duty: u64,
    input: WaitingEntryInput<'_>,
    verified_ms: Option<u64>,
) -> Result<(u64, WaitingChange), AppError> {
    let id = input.stored.unwrap_or(feed.next_stored_id());
    let candidate = match input.stored.and_then(|stored| feed.parked().get(&stored)) {
        Some(stored) => ParkedEntry {
            reason: input.reason,
            keys_at: input.keys_at,
            ..stored.clone()
        },
        None => ParkedEntry {
            receipt: input.receipt,
            seq: input.seq,
            generation: input.generation,
            sender: input.sender,
            cert: input.cert.clone(),
            accepted_at_ms: input.accepted_at_ms,
            plaintext: input.plaintext.encode(),
            reason: input.reason,
            round: feed.parked_round().number,
            released: false,
            keys_at: input.keys_at,
        },
    };
    let drops = waiting_drops_at(feed, Some((id, &candidate)), verified_ms);
    let mut change = WaitingChange::build(
        feed,
        ctx,
        base_next_duty,
        Some((id, candidate)),
        input.stored.is_none().then_some(input.seq),
        &drops,
    )?;
    change.keep_local(input.local)?;
    Ok((id, change))
}

/// A complete custody change, sized before it changes the app's in-memory state.
pub(crate) struct WaitingChange {
    tx: Tx,
    candidate: Option<(u64, ParkedEntry)>,
    removed: Vec<u64>,
    retry_remove: Vec<u64>,
    retry_move: Option<(u64, RetryEntry)>,
    feed: Option<u64>,
    next_stored_id: u64,
}

impl WaitingChange {
    /// Build one indivisible input-inclusive custody selection or upkeep drop batch using only
    /// `feed` and [`WaitingContext`]. `feed_seq` is present only for a new local ID taken by
    /// an input still on the feed.
    pub(super) fn build(
        feed: &FeedState,
        ctx: WaitingContext<'_>,
        base_next_duty: u64,
        candidate: Option<(u64, ParkedEntry)>,
        feed_seq: Option<u64>,
        drops: &[(u64, DropReason)],
    ) -> Result<Self, AppError> {
        let mut change = Self {
            tx: Tx::new(ctx.ns),
            candidate,
            removed: Vec::new(),
            retry_remove: Vec::new(),
            retry_move: None,
            feed: feed_seq,
            next_stored_id: feed.next_stored_id(),
        };
        let pool = WaitingPool::from_feed(feed);
        if let Some((id, stored)) = &change.candidate {
            if !pool.includes(*id, stored.reason)
                || feed
                    .parked()
                    .get(id)
                    .is_some_and(|old| old.reason == ParkReason::Uncertain)
            {
                return Err(super::corrupt());
            }
            waiting_identity(stored, ctx.own_identity)?;
            if let Some(seq) = feed_seq {
                if *id != feed.next_stored_id() || feed.parked().contains_key(id) {
                    return Err(super::corrupt());
                }
                change.next_stored_id = id.checked_add(1).ok_or_else(super::corrupt)?;
                change.tx.put(key::STORED_NEXT, &change.next_stored_id)?;
                change.tx.delete(&key::retry(seq))?;
            } else if !feed.parked().contains_key(id) {
                return Err(super::corrupt());
            }
            if !drops.iter().any(|(dropped, _)| dropped == id) {
                change.tx.put(&key::parked(*id), stored)?;
                if stored.reason == ParkReason::Unverifiable {
                    if let Some(retry) = feed_seq.and_then(|seq| feed.retries().get(&seq)).copied()
                    {
                        change.tx.put(&key::stored_retry(*id), &retry)?;
                        change.retry_move = Some((*id, retry));
                    }
                } else {
                    change.tx.delete(&key::stored_retry(*id))?;
                    change.retry_remove.push(*id);
                }
                if feed
                    .parked()
                    .get(id)
                    .is_none_or(|old| old.reason != stored.reason)
                {
                    change.tx.report(AppEvent::Parked {
                        id: None,
                        seq: stored.seq,
                        stored_id: *id,
                        reason: stored.reason,
                    });
                }
            }
        }
        for (id, reason) in drops {
            if pool.protected == Some(*id) {
                return Err(super::corrupt());
            }
            let stored = change
                .candidate
                .as_ref()
                .filter(|(incoming, _)| incoming == id)
                .map(|(_, stored)| stored)
                .or_else(|| feed.parked().get(id))
                .ok_or_else(super::corrupt)?;
            change
                .tx
                .stage_duty_with(base_next_duty, ctx.duty.duty_epoch, false, |event| {
                    let identity = waiting_identity(stored, ctx.own_identity)?;
                    let to = ctx.duty.owners_of_kind(&identity.kind);
                    let duty = waiting_notice_from(*id, stored, *reason, event, identity)?;
                    Ok((to, duty))
                })?;
            change.tx.delete(&key::parked(*id))?;
            change.tx.delete(&key::stored_retry(*id))?;
            change.removed.push(*id);
            change.retry_remove.push(*id);
        }
        if let Some(next_duty) = change.tx.staged_next_duty() {
            change.tx.put(key::DUTY_NEXT, &next_duty)?;
        }
        if change
            .candidate
            .as_ref()
            .is_some_and(|(id, _)| change.removed.contains(id))
        {
            change.candidate = None;
        }
        Ok(change)
    }

    /// Include the owner's designated local writes before sizing the whole change.
    pub(super) fn keep_local(&mut self, writes: &[super::LocalWrite]) -> Result<(), AppError> {
        self.tx.local(writes)
    }

    pub(crate) fn size(&self) -> u64 {
        self.tx.size()
    }

    pub(crate) fn retained(&self, id: u64) -> bool {
        self.candidate.as_ref().is_some_and(|(kept, _)| *kept == id)
    }

    /// Stage this change into `tx` and apply its matching update to `feed`.
    pub(super) fn stage_into(self, feed: &mut FeedState, tx: &mut Tx) -> Result<(), AppError> {
        tx.append(self.tx)?;
        tx.arm_reload();
        feed.apply_waiting_change(
            &self.removed,
            &self.retry_remove,
            self.feed,
            self.retry_move,
            self.candidate,
            self.next_stored_id,
        );
        Ok(())
    }
}

/// The inputs subject to the waiting bounds, shared by eviction and backup. A pending
/// effect keeps its input even when its stored reason would put it in the pool
/// (Dispatch spec 8.2, 11).
struct WaitingPool<'a> {
    parked: &'a BTreeMap<u64, ParkedEntry>,
    protected: Option<u64>,
}

impl<'a> WaitingPool<'a> {
    fn from_feed(feed: &'a FeedState) -> Self {
        Self {
            parked: feed.parked(),
            protected: feed.pending_effect().and_then(|effect| effect.stored),
        }
    }

    fn includes(&self, id: u64, reason: ParkReason) -> bool {
        self.protected != Some(id) && reason.bounded()
    }

    fn entries(&self) -> impl Iterator<Item = (u64, &ParkedEntry)> {
        self.parked
            .iter()
            .filter(|(id, stored)| self.includes(**id, stored.reason))
            .map(|(id, stored)| (*id, stored))
    }
}

/// Validate all held observations and bounded waiting entries in `feed` on load.
pub(super) fn validate_waiting_state(
    feed: &FeedState,
    own_identity: &[u8; 32],
) -> Result<(), AppError> {
    feed.validate_held()?;
    for stored in feed
        .parked()
        .values()
        .filter(|stored| stored.reason.bounded())
    {
        if stored.seq == 0
            || stored.generation == 0
            || stored.accepted_at_ms > stored.receipt.read_at_ms
            || (stored.reason.awaited_epoch().is_none() && stored.keys_at.is_some())
        {
            return Err(super::corrupt());
        }
        waiting_identity(stored, own_identity)?;
    }
    Ok(())
}

/// Whether `id` is currently in the shared bounded waiting pool (not protected by a pending
/// effect, Dispatch spec 8.2, 11).
pub(super) fn in_custody(feed: &FeedState, id: u64) -> bool {
    let pool = WaitingPool::from_feed(feed);
    feed.parked()
        .get(&id)
        .is_some_and(|stored| pool.includes(id, stored.reason))
}

/// Select entries over bounds given `feed`, an optional incoming `candidate`, and `verified_ms`.
pub(super) fn waiting_drops_at(
    feed: &FeedState,
    candidate: Option<(u64, &ParkedEntry)>,
    verified_ms: Option<u64>,
) -> Vec<(u64, DropReason)> {
    let mut counted: Vec<Counted> = WaitingPool::from_feed(feed)
        .entries()
        .filter(|(id, _)| candidate.is_none_or(|(incoming, _)| incoming != *id))
        .map(|(id, stored)| counted_entry(id, stored))
        .collect();
    if let Some((id, stored)) = candidate {
        counted.push(counted_entry(id, stored));
    }
    over_bounds(&counted, verified_ms)
}

/// Stage dropping the waiting entry at `id` from custody with its durable drop notice in `tx`.
pub(super) fn stage_drop_waiting(
    feed: &mut FeedState,
    ctx: WaitingContext<'_>,
    id: u64,
    reason: DropReason,
    tx: &mut Tx,
) -> Result<(), AppError> {
    WaitingChange::build(
        feed,
        ctx,
        tx.next_duty(ctx.duty.next_duty),
        None,
        None,
        &[(id, reason)],
    )?
    .stage_into(feed, tx)
}

fn waiting_notice_from(
    id: u64,
    stored: &ParkedEntry,
    reason: DropReason,
    notice_id: EventId,
    message: StoredMessageIdentity,
) -> Result<Duty, AppError> {
    Ok(Duty::StoredEntryDropped {
        stored_id: id,
        seq: stored.seq,
        generation: stored.generation,
        sender: stored.sender,
        accepted_at_ms: stored.accepted_at_ms,
        reason,
        waiting: stored.reason.waiting().ok_or_else(super::corrupt)?,
        message: Box::new(message),
        sender_verified: stored.reason != ParkReason::Unverifiable,
        receipt: stored.receipt,
        notice_id,
    })
}

/// Apply the shared sender/key/admission bounds before retry or backup using only
/// `feed`, identity/protocol inputs, and a capability-narrow [`CommitWriter`]. A pending
/// effect's input is protected until its outcome settles (Dispatch spec 8.2, 11).
pub(super) async fn bound_unverified(
    feed: &mut FeedState,
    own_identity: &[u8; 32],
    protocols: &ProtocolSet,
    verified_ms: Option<u64>,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    loop {
        let drops = waiting_drops_at(feed, None, verified_ms);
        if drops.is_empty() {
            return Ok(());
        }
        let step = &drops[..drops.len().min(UNVERIFIED_DROPS_PER_COMMIT)];
        let next_duty = writer.next_duty();
        let ctx = WaitingContext {
            own_identity,
            ns: writer.ns(),
            duty: DutyTarget::new(protocols, next_duty, writer.duty_epoch()),
        };
        let change = WaitingChange::build(feed, ctx, next_duty, None, None, step)?;
        let mut tx = writer.tx();
        change.stage_into(feed, &mut tx)?;
        writer.commit(tx).await?;
    }
}

/// Unprocessed custody and its obligations, common to plain and layered backups.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct WaitingOut {
    pub(super) entries: Vec<(u64, ParkedEntry)>,
    pub(super) retries: Vec<(u64, RetryEntry)>,
    pub(super) round: ParkedRound,
    pub(super) held: Vec<(u64, HeldEntry)>,
    pub(super) feed_retries: Vec<(u64, RetryEntry)>,
    pub(super) notices: Vec<KeptDuty>,
}

impl WaitingOut {
    pub(super) fn of(feed: &super::feed::FeedState, cursor_seq: u64) -> Self {
        // Look up retries in input order so both lists keep their key order.
        let mut entries = Vec::new();
        let mut retries = Vec::new();
        for (id, stored) in WaitingPool::from_feed(feed).entries() {
            entries.push((id, stored.clone()));
            if let Some(retry) = feed.stored_retries().get(&id) {
                retries.push((id, *retry));
            }
        }
        let mut held = Vec::new();
        let mut feed_retries = Vec::new();
        for (&seq, &entry) in feed.held().range((Excluded(cursor_seq), Unbounded)) {
            held.push((seq, entry));
            if let Some(retry) = feed.retries().get(&seq) {
                feed_retries.push((seq, *retry));
            }
        }
        Self {
            retries,
            feed_retries,
            entries,
            round: feed.parked_round(),
            held,
            notices: Vec::new(),
        }
    }

    /// Validate before the protocol's restore hook or any installation can use this data.
    pub(super) fn validate(
        &self,
        backup: &super::AppBackup,
        protocols: &ProtocolSet,
    ) -> Result<(), AppError> {
        let mut ids = std::collections::BTreeSet::new();
        for (id, stored) in &self.entries {
            if *id == 0
                || *id >= backup.stored_next
                || !ids.insert(*id)
                || !stored.reason.bounded()
                || stored.seq == 0
                || stored.generation == 0
                || stored.round > self.round.number
                || stored.accepted_at_ms > stored.receipt.read_at_ms
                || (stored.reason.awaited_epoch().is_none() && stored.keys_at.is_some())
            {
                return Err(super::corrupt());
            }
            waiting_identity(stored, &backup.meta.identity)?;
        }
        let mut retried = std::collections::BTreeSet::new();
        for (id, _) in &self.retries {
            if !ids.contains(id) || !retried.insert(*id) {
                return Err(super::corrupt());
            }
        }
        if let Some(layer) = &backup.beyond_cursor {
            for (id, stored) in &layer.parked {
                if *id == 0
                    || *id >= backup.stored_next
                    || !ids.insert(*id)
                    || stored.reason.bounded()
                {
                    return Err(super::corrupt());
                }
            }
        }
        let mut held = BTreeMap::new();
        for (seq, observation) in &self.held {
            observation.validate()?;
            if *seq <= backup.cursor.seq || held.insert(*seq, observation).is_some() {
                return Err(super::corrupt());
            }
        }
        // Local custody may end ahead of the cursor. While both copies are present,
        // they must describe the same observation.
        let disagrees = |generation, seq, receipt, accepted_at, sender| {
            generation == backup.cursor.generation
                && held.get(&seq).is_some_and(|observation| {
                    observation.receipt != receipt
                        || observation.accepted_at_ms != accepted_at
                        || observation.sender != sender
                })
        };
        let layered = backup.beyond_cursor.iter().flat_map(|layer| &layer.parked);
        if self.entries.iter().chain(layered).any(|(_, entry)| {
            disagrees(
                entry.generation,
                entry.seq,
                entry.receipt,
                entry.accepted_at_ms,
                entry.sender,
            )
        }) || self.notices.iter().any(|notice| {
            matches!(&notice.duty,
                Duty::StoredEntryDropped { seq, generation, receipt, accepted_at_ms, sender, .. }
                if disagrees(*generation, *seq, *receipt, *accepted_at_ms, *sender))
        }) {
            return Err(super::corrupt());
        }
        let mut retries = std::collections::BTreeSet::new();
        for (seq, _) in &self.feed_retries {
            if !held.contains_key(seq) || !retries.insert(*seq) {
                return Err(super::corrupt());
            }
        }
        let mut notices = Vec::new();
        for notice in &self.notices {
            notice.check_owners(protocols)?;
            merge_notice(&mut notices, notice.clone())?;
        }
        Ok(())
    }
}

/// The identity of a retained input, for its notice and the bounds: the bytes are
/// authenticated again, by the certificate they carry, and read for their common fields
/// only (checks 2 to 6, every body member opaque: [`OpaqueBody`]). Nothing here judges
/// current protocol policy:
/// that is judged when the input is next tried, where one that no longer passes is dropped
/// as any message failing a recipient check is, so a host that changes a protocol's rules
/// never makes kept custody, or the notice of its drop, unreadable. Nor are the
/// service's facts judged here: they are checked when the page is read, so no writer keeps
/// an observation that precedes its entry's acceptance, and the structural checks beside
/// this refuse one. A failure here is stored bytes no writer produces.
pub(super) fn waiting_identity(
    stored: &ParkedEntry,
    own: &[u8; 32],
) -> Result<StoredMessageIdentity, AppError> {
    let sender = AppCert::verify(&stored.cert, &stored.sender).map_err(|_| super::corrupt())?;
    if sender.expired_at(stored.accepted_at_ms) {
        return Err(super::corrupt());
    }
    let plaintext = MessagePlaintext::decode(&stored.plaintext).map_err(|_| super::corrupt())?;
    let body = OpaqueBody::of(plaintext.json()).ok_or_else(super::corrupt)?;
    let message = plaintext
        .check(
            own,
            &stored.sender,
            &VerifiedSender::from_cert(&sender),
            &body.members(),
        )
        .map_err(|_| super::corrupt())?;
    Ok(StoredMessageIdentity {
        app_id: message.from.app_id,
        msg_id: message.msg_id,
        kind: message.kind,
        hash: plaintext.hash(),
        certificate_hash: sender.hash(),
    })
}

/// Hashes in a payload-free notice are identifiers, not a proof of the absent signature.
/// Check only the shape and relationships its retained fields can establish.
pub(super) fn notice_id(duty: &Duty) -> Result<EventId, AppError> {
    let Duty::StoredEntryDropped {
        stored_id,
        seq,
        generation,
        accepted_at_ms,
        reason,
        waiting,
        message,
        sender_verified,
        receipt,
        notice_id,
        ..
    } = duty
    else {
        return Err(super::corrupt());
    };
    if *stored_id == 0
        || *seq == 0
        || *generation == 0
        || notice_id.counter() == 0
        || *accepted_at_ms > receipt.read_at_ms
        || *sender_verified != !matches!(waiting, super::events::WaitingReason::Sender)
        // A stored input is open already: a drop on its retry fails one of recipient checks
        // 2 to 8, never check 1 or the deduplication of check 9 (Dispatch wire 5.1).
        || matches!(reason, DropReason::Rules { check } if !(2..=8).contains(check))
    {
        return Err(super::corrupt());
    }
    pubky_dispatch_core::message::check_kind(&message.kind).map_err(|_| super::corrupt())?;
    pubky_dispatch_core::json::check_uuid_v4(&message.msg_id).map_err(|_| super::corrupt())?;
    Ok(*notice_id)
}

pub(super) fn merge_notice(notices: &mut Vec<KeptDuty>, notice: KeptDuty) -> Result<(), AppError> {
    let id = notice_id(&notice.duty)?;
    for held in notices.iter_mut() {
        if notice_id(&held.duty)? == id {
            if held.duty != notice.duty {
                return Err(super::corrupt());
            }
            for name in notice.to {
                if !held.to.contains(&name) {
                    held.to.push(name);
                }
            }
            return Ok(());
        }
    }
    notices.push(notice);
    Ok(())
}

/// An identifiable required obligation must not turn into the generic corrupt-duty count.
pub(super) fn waiting_record(bytes: &[u8]) -> bool {
    let tag = b"StoredEntryDropped";
    bytes.windows(tag.len()).any(|part| part == tag)
}

pub(super) async fn waiting_notices(reader: &Reader) -> Result<Vec<KeptDuty>, AppError> {
    let mut notices = Vec::new();
    for (_, bytes) in reader.scan_raw(key::DUTY_PREFIX).await? {
        match super::state::decode::<KeptDuty>(&bytes) {
            Ok(kept) if matches!(kept.duty, Duty::StoredEntryDropped { .. }) => {
                merge_notice(&mut notices, kept)?;
            }
            Err(error) if waiting_record(&bytes) => return Err(error),
            _ => {}
        }
    }
    Ok(notices)
}

fn counted_entry(id: u64, stored: &ParkedEntry) -> Counted {
    Counted {
        id,
        sender: stored.sender,
        accepted_at_ms: stored.accepted_at_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, sender: u8, accepted_at_ms: u64) -> Counted {
        Counted {
            id,
            sender: [sender; 32],
            accepted_at_ms,
        }
    }

    fn reasons(drops: &[(u64, DropReason)]) -> Vec<DropReason> {
        drops.iter().map(|(_, reason)| *reason).collect()
    }

    #[test]
    fn test_unverified_bound_tie_goes_against_the_holder_whose_newest_entry_is_newest() {
        // An honest sender whose outage began first and a hostile one that piled up later,
        // 64 each, and a third holder of 1: one over. The hostile one, whose newest entry
        // is newest, loses the tie, its accepted earliest.
        let mut entries: Vec<Counted> = (0..64).map(|n| entry(1 + n, 1, 1_000 + n)).collect();
        entries.extend((0..64).map(|n| entry(100 + n, 2, 2_000 + n)));
        entries.push(entry(300, 3, 5_000));
        let drops = over_bounds(&entries, None);
        assert_eq!(drops, vec![(100, DropReason::Total)]);
        // The same entries in another order give the same drops.
        entries.reverse();
        assert_eq!(over_bounds(&entries, None), drops);
    }

    #[test]
    fn test_unverified_bound_tie_goes_against_entries_accepted_latest_in_all() {
        // Sender 1 has 63 earlier entries plus 1 recent entry (so its single newest entry is
        // newer than sender 2's), while sender 2 piled up 64 entries later in all. With a
        // third sender pushing total to 129, sender 2 loses the tie (Dispatch spec 8.2, 19
        // question 32).
        let mut entries: Vec<Counted> = (0..63).map(|n| entry(1 + n, 1, 1_000 + n)).collect();
        entries.push(entry(64, 1, 5_000));
        entries.extend((0..64).map(|n| entry(100 + n, 2, 2_000 + n)));
        entries.push(entry(300, 3, 6_000));
        let drops = over_bounds(&entries, None);
        assert_eq!(drops, vec![(100, DropReason::Total)]);
        entries.reverse();
        assert_eq!(over_bounds(&entries, None), drops);
    }

    #[test]
    fn test_unverified_bound_tie_on_equal_sum_uses_newest_entry() {
        // Two holders of 64 with identical acceptance-time sums: sender 1 has (1000, 3000)
        // pair mean 2000 (newest 3000), sender 2 has all entries at 2000 (newest 2000).
        // Equal sums fall back to newest entry, so sender 1 loses the tie.
        let mut entries = Vec::new();
        for n in 0..32u64 {
            entries.push(entry(1 + 2 * n, 1, 1_000));
            entries.push(entry(2 + 2 * n, 1, 3_000));
        }
        for n in 0..64u64 {
            entries.push(entry(100 + n, 2, 2_000));
        }
        entries.push(entry(300, 3, 4_000));
        let drops = over_bounds(&entries, None);
        assert_eq!(drops, vec![(1, DropReason::Total)]);
        entries.reverse();
        assert_eq!(over_bounds(&entries, None), drops);
    }

    #[test]
    fn test_unverified_bound_tie_on_the_newest_times_goes_by_local_id() {
        // Two holders of 64, their entries accepted at the same times, and a third of 2: two
        // over. The holder whose newest entry has the higher local ID goes first, then the
        // other, which now holds the most.
        let mut entries: Vec<Counted> = (0..64).map(|n| entry(200 + n, 2, 1_000 + n)).collect();
        entries.extend((0..64).map(|n| entry(100 + n, 1, 1_000 + n)));
        entries.extend([entry(1, 3, 5_000), entry(2, 3, 5_001)]);
        let drops = over_bounds(&entries, None);
        assert_eq!(
            drops,
            vec![(200, DropReason::Total), (100, DropReason::Total)]
        );
        entries.reverse();
        assert_eq!(over_bounds(&entries, None), drops);
    }

    #[test]
    fn test_unverified_bound_per_sender_goes_before_the_total() {
        // 66 of one sender: the two accepted earliest go for the sender's bound, whatever
        // their local IDs.
        let entries: Vec<Counted> = (0..66).map(|n| entry(300 - n, 1, 1_000 + n)).collect();
        assert_eq!(
            over_bounds(&entries, None),
            vec![(300, DropReason::PerSender), (299, DropReason::PerSender)]
        );
    }

    #[test]
    fn test_unverified_bound_without_verified_time_drops_none_for_age() {
        let entries = [entry(1, 1, 0)];
        assert!(over_bounds(&entries, None).is_empty());
        assert_eq!(
            reasons(&over_bounds(&entries, Some(MAX_UNVERIFIED_AGE_MS + 1))),
            vec![DropReason::Age]
        );
        assert!(over_bounds(&entries, Some(MAX_UNVERIFIED_AGE_MS)).is_empty());
    }

    #[tokio::test]
    async fn test_waiting_change_build_stage_drop_and_protected_refusal_without_app() {
        use std::sync::Arc;

        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::message::{Message, Sender};
        use pubky_dispatch_core::records::AppCertBody;
        use serde_json::Map;

        use crate::app::events::EPOCH_LEN;
        use crate::app::protocol::EntryReceipt;
        use crate::app::state::{DutyEpoch, KeptEntry, PendingEffect};
        use crate::error::StoreError;
        use crate::store::{MemoryStore, StateStore, StoreHandle};
        use crate::testing::{ProtocolSpec, TestProtocol};

        let ns = "client/detached-unverified";
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(ns, handle.clone());

        let own = IdentityKey::from_secret([50; 32]).public();
        let sender_key = IdentityKey::from_secret([51; 32]);
        let sender_app = AppKeys::from_secrets([52; 32], [53; 32]);
        let cert = AppCert::issue(
            &sender_key,
            AppCertBody::new(
                sender_key.public(),
                sender_app.signing_public(),
                sender_app.bundle_public(),
                vec!["tasks".into()],
                &[],
                500,
                100_000,
            ),
        )
        .unwrap();
        let pt = Message {
            kind: "tasks.note".into(),
            msg_id: "00000000-0000-4000-8000-000000000020".into(),
            created_at_ms: 1_000,
            from: Sender {
                identity: sender_key.public(),
                app_id: sender_app.app_id_bytes(),
            },
            to: own,
            refs: Vec::new(),
            body: Map::new(),
        }
        .sign(&sender_app)
        .unwrap();

        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::from(proto);
        let ctx = WaitingContext {
            own_identity: &own,
            ns,
            duty: DutyTarget::new(
                &protocols,
                1,
                DutyEpoch {
                    epoch: [4; EPOCH_LEN],
                },
            ),
        };
        let candidate = ParkedEntry {
            receipt: EntryReceipt {
                entry_id: [1; 16],
                invite_code_hash: None,
                service_key: [7; 32],
                read_at_ms: 2_000,
            },
            seq: 9,
            generation: 2,
            sender: sender_key.public(),
            cert: cert.signed().clone(),
            accepted_at_ms: 1_000,
            plaintext: pt.encode(),
            reason: ParkReason::Unverifiable,
            round: 1,
            released: false,
            keys_at: None,
        };

        // Insert candidate from feed, migrating its feed retry counter -> stored_retry.
        let mut feed = FeedState::for_join();
        feed.set_retry(
            9,
            RetryEntry {
                reads: 2,
                since_ms: 1_200,
            },
        );
        let change =
            WaitingChange::build(&feed, ctx, 1, Some((1, candidate.clone())), Some(9), &[])
                .unwrap();
        assert!(change.retained(1));
        let mut tx = Tx::new(ns);
        change.stage_into(&mut feed, &mut tx).unwrap();
        tx.commit(&handle).await.unwrap();
        assert!(in_custody(&feed, 1));
        assert!(feed.retries().is_empty());
        assert_eq!(feed.stored_retries().get(&1).map(|r| r.reads), Some(2));
        validate_waiting_state(&feed, &own).unwrap();

        // Pending effect protects id 1 from custody membership and rejects dropping it.
        feed.set_pending_effect(PendingEffect {
            body: Vec::new(),
            seq: 9,
            sender: sender_key.public(),
            msg_id: "00000000-0000-4000-8000-000000000020".into(),
            hash: pt.hash(),
            accepted_at_ms: 1_000,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: None,
            past_held: false,
            generation: 2,
            stored: Some(1),
            deadlines: Vec::new(),
            kept_ms: 1_500,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: candidate.receipt,
                cert: candidate.cert.clone(),
                plaintext: candidate.plaintext.clone(),
            },
        });
        assert!(!in_custody(&feed, 1));
        assert!(waiting_drops_at(&feed, None, Some(1_000 + MAX_UNVERIFIED_AGE_MS + 1)).is_empty());
        assert!(matches!(
            WaitingChange::build(&feed, ctx, 1, None, None, &[(1, DropReason::Age)]),
            Err(AppError::Store(StoreError::Corrupt))
        ));
        feed.clear_pending_effect();

        // Dropping from custody deletes parked/1 + sretry/1 and writes StoredEntryDropped duty.
        let mut drop_tx = Tx::new(ns);
        stage_drop_waiting(
            &mut feed,
            ctx,
            1,
            DropReason::Rules { check: 7 },
            &mut drop_tx,
        )
        .unwrap();
        drop_tx.commit(&handle).await.unwrap();
        assert!(!feed.parked().contains_key(&1));
        assert!(!reader.exists(&key::parked(1)).await.unwrap());
        let saved: KeptDuty = reader.get(&key::duty(1)).await.unwrap().unwrap();
        assert_eq!(saved.to, vec!["tasks".to_string()]);
        assert!(matches!(
            saved.duty,
            Duty::StoredEntryDropped {
                stored_id: 1,
                reason: DropReason::Rules { check: 7 },
                ..
            }
        ));

        // prepare_waiting_change builds a sized change for both a new feed entry (with local
        // writes) and an existing stored entry transitioning waiting reason.
        let mut feed2 = FeedState::for_join();
        let local = vec![crate::app::LocalWrite::Put {
            key: b"tasks/held".to_vec(),
            value: b"yes".to_vec(),
        }];
        let (id1, change1) = prepare_waiting_change(
            &feed2,
            ctx,
            1,
            WaitingEntryInput {
                stored: None,
                receipt: candidate.receipt,
                seq: 11,
                generation: 2,
                sender: sender_key.public(),
                cert: &candidate.cert,
                accepted_at_ms: 1_000,
                plaintext: &pt,
                reason: ParkReason::AwaitingAdmission,
                keys_at: None,
                local: &local,
            },
            Some(2_000),
        )
        .unwrap();
        assert_eq!(id1, 1);
        assert!(change1.retained(1));
        assert!(change1.size() > 0);
        let mut tx1 = Tx::new(ns);
        change1.stage_into(&mut feed2, &mut tx1).unwrap();
        assert_eq!(
            feed2.parked().get(&1).map(|p| p.reason),
            Some(ParkReason::AwaitingAdmission)
        );

        let (id2, change2) = prepare_waiting_change(
            &feed2,
            ctx,
            1,
            WaitingEntryInput {
                stored: Some(1),
                receipt: candidate.receipt,
                seq: 11,
                generation: 2,
                sender: sender_key.public(),
                cert: &candidate.cert,
                accepted_at_ms: 1_000,
                plaintext: &pt,
                reason: ParkReason::AwaitingKey { data_epoch: 5 },
                keys_at: Some(9),
                local: &[],
            },
            Some(2_000),
        )
        .unwrap();
        assert_eq!(id2, 1);
        assert!(change2.retained(1));
        let mut tx2 = Tx::new(ns);
        change2.stage_into(&mut feed2, &mut tx2).unwrap();
        assert_eq!(
            feed2.parked().get(&1).map(|p| (p.reason, p.keys_at)),
            Some((ParkReason::AwaitingKey { data_epoch: 5 }, Some(9)))
        );
    }

    struct WaitingFixture {
        own: [u8; 32],
        sender: [u8; 32],
        sender_app: pubky_dispatch_core::keys::AppKeys,
        cert: AppCert,
        protocols: ProtocolSet,
    }

    impl WaitingFixture {
        fn new() -> Self {
            use std::sync::Arc;

            use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
            use pubky_dispatch_core::records::AppCertBody;

            use crate::testing::{ProtocolSpec, TestProtocol};

            let own = IdentityKey::from_secret([60; 32]).public();
            let sender_key = IdentityKey::from_secret([61; 32]);
            let sender_app = AppKeys::from_secrets([62; 32], [63; 32]);
            let cert = AppCert::issue(
                &sender_key,
                AppCertBody::new(
                    sender_key.public(),
                    sender_app.signing_public(),
                    sender_app.bundle_public(),
                    vec!["tasks".into()],
                    &[],
                    500,
                    100_000,
                ),
            )
            .unwrap();
            let proto = Arc::new(TestProtocol::new(ProtocolSpec {
                name: "tasks".into(),
                accepts: vec!["tasks.note".into()],
                ..ProtocolSpec::default()
            }));
            Self {
                own,
                sender: sender_key.public(),
                sender_app,
                cert,
                protocols: ProtocolSet::from(proto),
            }
        }

        fn waiting_entry(&self, id: u64, accepted_at_ms: u64) -> (ParkedEntry, String, [u8; 32]) {
            use pubky_dispatch_core::message::{Message, Sender};
            use serde_json::Map;

            let msg_id = format!("00000000-0000-4000-8000-{id:012x}");
            let pt = Message {
                kind: "tasks.note".into(),
                msg_id: msg_id.clone(),
                created_at_ms: accepted_at_ms,
                from: Sender {
                    identity: self.sender,
                    app_id: self.sender_app.app_id_bytes(),
                },
                to: self.own,
                refs: Vec::new(),
                body: Map::new(),
            }
            .sign(&self.sender_app)
            .unwrap();
            let entry = ParkedEntry {
                receipt: EntryReceipt {
                    entry_id: [u8::try_from(id % 256).unwrap(); 16],
                    invite_code_hash: None,
                    service_key: [7; 32],
                    read_at_ms: accepted_at_ms + 500,
                },
                seq: id,
                generation: 2,
                sender: self.sender,
                cert: self.cert.signed().clone(),
                accepted_at_ms,
                plaintext: pt.encode(),
                reason: ParkReason::Unverifiable,
                round: 1,
                released: false,
                keys_at: None,
            };
            (entry, msg_id, pt.hash())
        }
    }

    #[tokio::test]
    async fn test_bound_unverified_multi_commit_and_failed_save_recovery_without_app() {
        use std::collections::BTreeSet;
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::{DutyEpoch, KeptEntry, PendingEffect};
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/bound-unverified-multi";
        let fx = WaitingFixture::new();
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let total_expired = u64::try_from(UNVERIFIED_DROPS_PER_COMMIT + 5).unwrap();
        let protected_id = total_expired + 1;

        // Seed 69 expired waiting entries (1..=69) plus 1 even older entry (70) protected by
        // `pending_effect.stored == Some(70)`.
        let mut seed_tx = Tx::new(ns);
        for id in 1..=total_expired {
            let (entry, _, _) = fx.waiting_entry(id, 1_000 + id);
            seed_tx.put(&key::parked(id), &entry).unwrap();
            seed_tx
                .put(
                    &key::stored_retry(id),
                    &RetryEntry {
                        reads: 1,
                        since_ms: 1_500 + id,
                    },
                )
                .unwrap();
        }
        let (protected_entry, protected_msg_id, protected_hash) =
            fx.waiting_entry(protected_id, 1_000);
        seed_tx
            .put(&key::parked(protected_id), &protected_entry)
            .unwrap();
        seed_tx
            .put(
                key::PENDING_EFFECT,
                &PendingEffect {
                    body: Vec::new(),
                    seq: protected_id,
                    sender: fx.sender,
                    msg_id: protected_msg_id,
                    hash: protected_hash,
                    accepted_at_ms: 1_000,
                    kind: "tasks.note".into(),
                    local: Vec::new(),
                    cursor_to: None,
                    past_held: false,
                    generation: 2,
                    stored: Some(protected_id),
                    deadlines: Vec::new(),
                    kept_ms: 1_500,
                    forget: Vec::new(),
                    entry: KeptEntry {
                        receipt: protected_entry.receipt,
                        cert: protected_entry.cert.clone(),
                        plaintext: protected_entry.plaintext.clone(),
                    },
                },
            )
            .unwrap();
        seed_tx.put(key::STORED_NEXT, &(protected_id + 1)).unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

        // Succeed on chunk 1 (64 drops), fail commit #2 (5 drops) with Unavailable.
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(2),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut feed = FeedState::load(&session.reader()).await.unwrap();
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [9; EPOCH_LEN],
        };
        let verified_ms = Some(2_000 + MAX_UNVERIFIED_AGE_MS);

        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            bound_unverified(&mut feed, &fx.own, &fx.protocols, verified_ms, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert_eq!(fault.commits(), 2);
        assert!(session.needs_reload());
        assert!(session.save_needs_reload());
        assert_eq!(next_duty, 65);
        assert_eq!(events.pending().len(), 64);

        let reader = session.reader();
        for id in 1..=64u64 {
            assert!(!reader.exists(&key::parked(id)).await.unwrap());
            assert!(!reader.exists(&key::stored_retry(id)).await.unwrap());
            assert!(reader.exists(&key::duty(id)).await.unwrap());
        }
        for id in 65..=total_expired {
            assert!(reader.exists(&key::parked(id)).await.unwrap());
            assert!(reader.exists(&key::stored_retry(id)).await.unwrap());
            assert!(!reader.exists(&key::duty(id)).await.unwrap());
        }
        assert!(reader.exists(&key::parked(protected_id)).await.unwrap());
        assert_eq!(reader.get::<u64>(key::DUTY_NEXT).await.unwrap(), Some(65));

        // Reload durable state from store and replay `bound_unverified` (commit #3 passes).
        let mut reloaded_feed = FeedState::load(&reader).await.unwrap();
        let mut reloaded_next_duty = reader.get::<u64>(key::DUTY_NEXT).await.unwrap().unwrap();
        assert_eq!(reloaded_next_duty, 65);
        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut reloaded_next_duty,
                duty_epoch,
                &mut events,
            );
            bound_unverified(
                &mut reloaded_feed,
                &fx.own,
                &fx.protocols,
                verified_ms,
                &mut writer,
            )
            .await
            .unwrap();
        }
        assert!(!session.needs_reload());
        assert_eq!(reloaded_next_duty, total_expired + 1);
        assert_eq!(
            reader.get::<u64>(key::DUTY_NEXT).await.unwrap(),
            Some(total_expired + 1)
        );
        assert_eq!(reloaded_feed.parked().len(), 1);
        assert!(reloaded_feed.parked().contains_key(&protected_id));
        assert!(reader.exists(&key::parked(protected_id)).await.unwrap());
        for id in 1..=total_expired {
            assert!(!reader.exists(&key::parked(id)).await.unwrap());
            assert!(!reader.exists(&key::stored_retry(id)).await.unwrap());
        }

        // Exact 69 unique durable duties and 69 unique queued events, zero duplicates.
        let durable_duties = reader
            .scan_numbered::<KeptDuty>(key::DUTY_PREFIX)
            .await
            .unwrap();
        assert_eq!(
            durable_duties.len(),
            usize::try_from(total_expired).unwrap()
        );
        let durable_ids: BTreeSet<u64> = durable_duties
            .values()
            .map(|kept| match &kept.duty {
                Duty::StoredEntryDropped {
                    stored_id,
                    reason: DropReason::Age,
                    ..
                } => *stored_id,
                other => panic!("expected StoredEntryDropped(Age), got {other:?}"),
            })
            .collect();
        assert_eq!(durable_ids, (1..=total_expired).collect());

        let event_ids: BTreeSet<u64> = events
            .pending()
            .iter()
            .map(|event| match event {
                AppEvent::StoredEntryDropped {
                    stored_id,
                    reason: DropReason::Age,
                    ..
                } => *stored_id,
                other => panic!("expected StoredEntryDropped(Age), got {other:?}"),
            })
            .collect();
        assert_eq!(
            events.pending().len(),
            usize::try_from(total_expired).unwrap()
        );
        assert_eq!(event_ids, (1..=total_expired).collect());
    }

    #[tokio::test]
    async fn test_bound_unverified_dropped_tx_cancellation_arms_reload_and_replays_cleanly() {
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::store::{MemoryStore, StateStore, StoreHandle};

        let ns = "client/bound-unverified-cancel";
        let fx = WaitingFixture::new();
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let (entry, _, _) = fx.waiting_entry(1, 1_000);
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(&key::parked(1), &entry).unwrap();
        seed_tx.put(key::STORED_NEXT, &2u64).unwrap();
        seed_tx.commit(&handle).await.unwrap();

        let mut session = StoreSession::new(handle, ns.to_owned());
        let mut feed = FeedState::load(&session.reader()).await.unwrap();
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [10; EPOCH_LEN],
        };
        let verified_ms = Some(2_000 + MAX_UNVERIFIED_AGE_MS);

        // Stage a drop into a writer transaction, then drop it uncommitted (cancellation).
        {
            let writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            let drops = waiting_drops_at(&feed, None, verified_ms);
            assert_eq!(drops, vec![(1, DropReason::Age)]);
            let ctx = WaitingContext {
                own_identity: &fx.own,
                ns: writer.ns(),
                duty: DutyTarget::new(&fx.protocols, writer.next_duty(), writer.duty_epoch()),
            };
            let change =
                WaitingChange::build(&feed, ctx, writer.next_duty(), None, None, &drops).unwrap();
            let mut tx = writer.tx();
            change.stage_into(&mut feed, &mut tx).unwrap();
            drop(tx);
        }
        assert!(session.needs_reload());
        assert!(!session.save_needs_reload());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());
        assert!(session.reader().exists(&key::parked(1)).await.unwrap());
        assert!(!session.reader().exists(&key::duty(1)).await.unwrap());

        // Reload from durable storage, clear reload, and replay `bound_unverified`.
        let mut reloaded_feed = FeedState::load(&session.reader()).await.unwrap();
        assert!(reloaded_feed.parked().contains_key(&1));
        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            bound_unverified(
                &mut reloaded_feed,
                &fx.own,
                &fx.protocols,
                verified_ms,
                &mut writer,
            )
            .await
            .unwrap();
        }
        assert!(!session.needs_reload());
        assert_eq!(next_duty, 2);
        assert!(reloaded_feed.parked().is_empty());
        assert!(!session.reader().exists(&key::parked(1)).await.unwrap());
        assert!(session.reader().exists(&key::duty(1)).await.unwrap());
        assert_eq!(events.pending().len(), 1);
        assert!(matches!(
            events.pending()[0],
            AppEvent::StoredEntryDropped {
                stored_id: 1,
                reason: DropReason::Age,
                ..
            }
        ));
    }
}
