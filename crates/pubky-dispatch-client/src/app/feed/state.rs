//! Durable feed state and ephemeral feed runtime peeled out of [`super::super::AppState`]
//! and [`super::super::App`] (Dispatch spec 8.2, 8.3, 12.4).
//!
//! All methods on [`FeedState`] and [`FeedRuntime`] operate strictly on `&self` / `&mut self`
//! plus narrow typed inputs (zero `&App` / `&mut App` and zero raw mutable collection leaks).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::message::MessagePlaintext;
use pubky_dispatch_core::ops::{OpKind, Position};
use pubky_dispatch_core::records::IdentityDoc;

use super::super::chain::ChainView;
use super::super::error::AppError;
use super::super::events::{AppEvent, Duty, KeptDuty, ParkReason};
use super::super::held_cursor::RestoreCursor;
use super::super::order::{FeedEpoch, Kept, ProtocolOrder};
use super::super::parked::stored_msg_id;
use super::super::peer::PeerRequests;
use super::super::protocol::{EntryReceipt, RETRY_EVENT_READS};
use super::super::protocols::ProtocolSet;
use super::super::records::DeletionHolds;
use super::super::state::{
    Cursor, HeldEntry, Meta, ParkedEntry, ParkedRound, PendingEffect, Reader, RetryEntry, Tx,
    encode, key,
};
use super::super::wait::{EffectWrites, NextWait, UPKEEP_READ_MS, Woken};
use super::custody::DutyTarget;
use super::schedule::{FeedEnd, PageEnd, PageProgress};
use super::{Entry, Read, ReadCoverage, ReceiveReport, Step};
use crate::client::Batch;
use crate::client::answers::{EntryItem, FeedItem, FeedPage};

/// The local ID the first entry stored locally takes.
pub(crate) const FIRST_STORED_ID: u64 = 1;

/// The local ID the next entry stored locally takes: the one kept, and in any case past
/// every one taken, so none is used twice.
pub(crate) fn next_stored_id(kept: Option<u64>, parked: &BTreeMap<u64, ParkedEntry>) -> u64 {
    let past = parked
        .keys()
        .next_back()
        .map_or(FIRST_STORED_ID, |id| id.saturating_add(1));
    kept.unwrap_or(FIRST_STORED_ID).max(past)
}

/// Whether `stored` is tried again now: an entry tried again at all, and, for one that
/// waits for a scope key, once no key of its epoch is missing (`epoch_missing`) and the keys
/// held (`keys_held`) changed since its step last ran.
fn due_again(stored: &ParkedEntry, epoch_missing: &impl Fn(u64) -> bool, keys_held: u64) -> bool {
    stored.reason.tried_again()
        && stored.reason.awaited_epoch().is_none_or(|data_epoch| {
            !epoch_missing(data_epoch) && stored.keys_at.is_none_or(|at| at != keys_held)
        })
}

/// Violation detected when checking a verified feed page against earlier observations and
/// requested `after` bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PageObservationError {
    /// Page contradicted an earlier observation at `seq` (Dispatch spec 10.1, wire 7.4.4).
    Rollback(u64),
    /// Page failed to advance past `after` while claiming `more` (or went backwards).
    StalledPage,
}

/// In-memory page-end update applied only after `end_page` commits durably.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EndPageCommit {
    next_cursor: Cursor,
    clear_restore_page_owed: bool,
}

impl EndPageCommit {
    /// Apply this committed page-end update to `feed` and `cursor`.
    pub(super) fn apply(self, feed: &mut FeedState, cursor: &mut Cursor) {
        *cursor = self.next_cursor;
        while feed.seen.first().is_some_and(|&seq| seq <= cursor.seq) {
            feed.seen.pop_first();
        }
        while feed.asked.first().is_some_and(|&seq| seq <= cursor.seq) {
            feed.asked.pop_first();
        }
        if self.clear_restore_page_owed {
            feed.restore_page_owed = false;
        }
    }
}

/// Held and unverifiable-parked feed entries waiting on peer lookups after load, collected by
/// [`FeedState`] so peer lookup coordination never inspects feed collections or `ParkReason`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WaitingSenders {
    /// Every held feed sequence number (including already-seen ones) that must be registered
    /// with peer-request tracking.
    pub(crate) held_seqs: Vec<u64>,
    /// Local IDs of parked entries waiting for sender verification.
    pub(crate) unverifiable_parked_ids: Vec<u64>,
    /// Deduplicated remote sender identities awaiting lookup, excluding `own`.
    pub(crate) senders: BTreeSet<[u8; 32]>,
}

/// Feed-owned durable state assembled during a restore before installing [`FeedState`].
pub(crate) struct RestoreFeedParts {
    /// Held feed observations ahead of the backup cursor.
    pub(crate) held: BTreeMap<u64, HeldEntry>,
    /// Store-failure retry counts for feed entries.
    pub(crate) retries: BTreeMap<u64, RetryEntry>,
    /// Store-failure retry counts for locally stored entries.
    pub(crate) stored_retries: BTreeMap<u64, RetryEntry>,
    /// Round cursor for locally stored entry retries.
    pub(crate) parked_round: ParkedRound,
    /// Entries already processed ahead of a held feed item.
    pub(crate) seen: BTreeSet<u64>,
    /// Feed items whose protocol callbacks were already issued.
    pub(crate) asked: BTreeSet<u64>,
    /// Locally stored entries carried by the restore.
    pub(crate) parked: BTreeMap<u64, ParkedEntry>,
    /// Verified departures of other own apps carried by the restore.
    pub(crate) departed: BTreeMap<[u8; 16], u64>,
}

/// Feed-owned durable state grouped out of [`super::super::AppState`] (Dispatch spec 8.2,
/// 8.3, 12.4).
///
/// Every field is private so lower layers, backup, restore, and tests interact through
/// narrow domain operations while preserving byte-for-byte durable key layouts.
#[derive(Clone, Debug)]
pub(crate) struct FeedState {
    held: BTreeMap<u64, HeldEntry>,
    retries: BTreeMap<u64, RetryEntry>,
    /// The counts of the store's retries at entries stored locally, by local ID.
    stored_retries: BTreeMap<u64, RetryEntry>,
    /// The local ID the next entry stored locally takes (`parkid`): it only goes up.
    next_stored_id: u64,
    /// Where the retries of stored entries stand in their round (`parkn`), so a bounded
    /// number each read reaches every one in turn.
    parked_round: ParkedRound,
    seen: BTreeSet<u64>,
    asked: BTreeSet<u64>,
    parked: BTreeMap<u64, ParkedEntry>,
    /// Verified departures of other own apps (`departed/<app_id>`), with service time.
    departed: BTreeMap<[u8; 16], u64>,
    pending_effect: Option<PendingEffect>,
    /// After a restore, no read reached the end of the feed yet with the restore's own key
    /// registered (`rpage`): a registration it takes as the app's, or a continuity gap from
    /// the backup's position, may still be ahead (Dispatch spec 8.3, 12.4 step 2.4).
    restore_page_owed: bool,
}

impl FeedState {
    /// Initial durable feed state for a freshly joined app.
    pub(crate) fn for_join() -> Self {
        Self {
            held: BTreeMap::new(),
            retries: BTreeMap::new(),
            stored_retries: BTreeMap::new(),
            next_stored_id: FIRST_STORED_ID,
            parked_round: ParkedRound::default(),
            seen: BTreeSet::new(),
            asked: BTreeSet::new(),
            parked: BTreeMap::new(),
            departed: BTreeMap::new(),
            pending_effect: None,
            restore_page_owed: false,
        }
    }

    /// Load durable feed state from `reader`.
    pub(crate) async fn load(reader: &Reader) -> Result<Self, AppError> {
        let parked: BTreeMap<u64, ParkedEntry> = reader.scan_numbered("parked/").await?;
        let next_stored_id = next_stored_id(reader.get::<u64>(key::STORED_NEXT).await?, &parked);
        let mut departed = BTreeMap::new();
        for (rest, at) in reader.scan::<u64>("departed/").await? {
            let app = pubky_dispatch_core::enc::app_id_decode(&rest)
                .map_err(|_| super::super::corrupt())?;
            departed.insert(app, at);
        }
        Ok(Self {
            held: reader.scan_numbered("held/").await?,
            retries: reader.scan_numbered("retry/").await?,
            stored_retries: reader.scan_numbered("sretry/").await?,
            next_stored_id,
            parked_round: reader.get(key::PARKED_NEXT).await?.unwrap_or_default(),
            seen: reader.scan_numbers("seen/").await?,
            asked: reader.scan_numbers("asked/").await?,
            parked,
            departed,
            pending_effect: reader.get(key::PENDING_EFFECT).await?,
            restore_page_owed: reader.exists(key::RESTORE_PAGE).await?,
        })
    }

    /// Construct durable feed state for a restore.
    pub(crate) fn for_restore(parts: RestoreFeedParts) -> Self {
        let next_stored_id = next_stored_id(None, &parts.parked);
        Self {
            held: parts.held,
            retries: parts.retries,
            stored_retries: parts.stored_retries,
            next_stored_id,
            parked_round: parts.parked_round,
            seen: parts.seen,
            asked: parts.asked,
            parked: parts.parked,
            departed: parts.departed,
            pending_effect: None,
            restore_page_owed: true,
        }
    }

    /// Stage the restored feed keys into `tx` (Dispatch spec 12.4).
    pub(crate) fn stage_restore(&self, tx: &mut Tx) -> Result<(), AppError> {
        for seq in &self.asked {
            tx.put(&key::asked(*seq), &true)?;
        }
        for seq in &self.seen {
            tx.put(&key::seen(*seq), &())?;
        }
        for (id, parked) in &self.parked {
            tx.put(&key::parked(*id), parked)?;
        }
        for (seq, held) in &self.held {
            tx.put(&key::held(*seq), held)?;
        }
        for (seq, retry) in &self.retries {
            tx.put(&key::retry(*seq), retry)?;
        }
        for (id, retry) in &self.stored_retries {
            tx.put(&key::stored_retry(*id), retry)?;
        }
        for (app, at) in &self.departed {
            tx.put(&key::departed(app), at)?;
        }
        tx.put(key::PARKED_NEXT, &self.parked_round)?;
        tx.put(key::STORED_NEXT, &self.next_stored_id)?;
        if self.restore_page_owed {
            tx.put(key::RESTORE_PAGE, &true)?;
        }
        Ok(())
    }

    /// Clear sequence-scoped feed observations after a provider loss begins a new sequence.
    pub(crate) fn clear_lost_sequence(&mut self) {
        self.held.clear();
        self.seen.clear();
        self.asked.clear();
        self.retries.clear();
    }

    /// Collect all held sequence numbers, unverifiable parked IDs, and deduplicated remote
    /// sender identities awaiting lookup after load or restore, excluding `own`.
    pub(crate) fn waiting_senders(&self, own: &[u8; 32]) -> WaitingSenders {
        let mut out = WaitingSenders::default();
        for (&seq, entry) in &self.held {
            out.held_seqs.push(seq);
            if !self.seen.contains(&seq) {
                out.senders.insert(entry.sender);
            }
        }
        for (&id, entry) in &self.parked {
            if entry.reason == ParkReason::Unverifiable {
                out.unverifiable_parked_ids.push(id);
                out.senders.insert(entry.sender);
            }
        }
        out.senders.remove(own);
        out
    }

    /// Clear sensitive stored plaintexts and held observations when keys are destroyed.
    pub(crate) fn clear_destroyed_keys(&mut self) {
        self.parked.clear();
        self.held.clear();
    }

    /// Held feed observations ahead of the cursor.
    pub(crate) fn held(&self) -> &BTreeMap<u64, HeldEntry> {
        &self.held
    }

    /// Feed sequence numbers already processed ahead of a held item.
    pub(crate) fn seen(&self) -> &BTreeSet<u64> {
        &self.seen
    }

    /// Feed sequence numbers whose protocol notices were already issued.
    pub(crate) fn asked(&self) -> &BTreeSet<u64> {
        &self.asked
    }

    /// Retry counters for feed items whose protocol step failed transiently.
    pub(crate) fn retries(&self) -> &BTreeMap<u64, RetryEntry> {
        &self.retries
    }

    /// Retry counters for locally stored entries whose protocol step failed transiently.
    pub(crate) fn stored_retries(&self) -> &BTreeMap<u64, RetryEntry> {
        &self.stored_retries
    }

    /// Locally stored entries keyed by permanent local ID.
    pub(crate) fn parked(&self) -> &BTreeMap<u64, ParkedEntry> {
        &self.parked
    }

    /// Verified departures of other own apps, keyed by app ID.
    pub(crate) fn departed(&self) -> &BTreeMap<[u8; 16], u64> {
        &self.departed
    }

    /// Whether another own app's verified departure covers an unreadable entry accepted at `at`.
    pub(crate) fn departed_covers(&self, own_app_id: &[u8; 16], at: u64) -> bool {
        self.departed
            .iter()
            .any(|(app, departed_at)| app != own_app_id && at <= *departed_at)
    }

    /// Stage a verified departure of another own app in `tx` and memory, arming reload.
    pub(crate) fn stage_departed(
        &mut self,
        app_id: [u8; 16],
        at: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.put(&key::departed(&app_id), &at)?;
        tx.arm_reload();
        self.departed.insert(app_id, at);
        Ok(())
    }

    /// Current parked retry round position.
    pub(crate) fn parked_round(&self) -> ParkedRound {
        self.parked_round
    }

    /// Next local ID to allocate for a newly stored entry.
    pub(crate) fn next_stored_id(&self) -> u64 {
        self.next_stored_id
    }

    /// Pending received effect kept unanswered across restarts, if any.
    pub(crate) fn pending_effect(&self) -> Option<&PendingEffect> {
        self.pending_effect.as_ref()
    }

    /// Whether a received effect is currently kept unanswered.
    pub(crate) fn has_pending_effect(&self) -> bool {
        self.pending_effect.is_some()
    }

    /// Whether a restored app still owes its first end-of-feed page (`rpage`).
    pub(crate) fn restore_page_owed(&self) -> bool {
        self.restore_page_owed
    }

    /// Validate all held feed observations on load.
    pub(crate) fn validate_held(&self) -> Result<(), AppError> {
        for held in self.held.values() {
            held.validate()?;
        }
        Ok(())
    }

    /// Whether any held or locally stored entry naming `sender` remains undecided
    /// (Dispatch spec 8.2).
    pub(crate) fn has_undecided_from(
        &self,
        sender: &[u8; 32],
        is_readable: impl Fn(&ParkedEntry) -> bool,
    ) -> bool {
        self.held
            .iter()
            .any(|(seq, held)| held.sender == *sender && !self.seen.contains(seq))
            || self.parked.values().any(|stored| {
                stored.sender == *sender
                    && (stored.reason == ParkReason::Unverifiable || !is_readable(stored))
            })
    }

    /// Whether the entry stored locally at `id` was released by the host.
    pub(crate) fn is_released(&self, id: u64) -> bool {
        self.parked.get(&id).is_some_and(|entry| entry.released)
    }

    /// Whether any locally stored entry is retried automatically on later reads.
    pub(crate) fn has_retriable_parked(&self) -> bool {
        self.parked.values().any(|entry| entry.reason.tried_again())
    }

    /// Whether feed-owned held entries or feed retries require a follow-up read.
    pub(super) fn has_follow_up_work(&self) -> bool {
        !self.held.is_empty() || !self.retries.is_empty()
    }

    /// Whether every currently held feed observation is already marked seen.
    pub(super) fn all_held_seen(&self) -> bool {
        self.held.keys().all(|seq| self.seen.contains(seq))
    }

    /// Whether the bounded feed wait for `seq` has elapsed by `now_ms`.
    pub(super) fn feed_wait_elapsed(&self, seq: u64, now_ms: u64, park_after_ms: u64) -> bool {
        let since = self.held.get(&seq).map_or(now_ms, |held| held.since_ms);
        now_ms.saturating_sub(since) >= park_after_ms
    }

    /// Check `page` against previously recorded feed observations in `self` and `after` progress
    /// bounds without `&App` (Dispatch spec 10.1, wire 7.4.4).
    pub(super) fn check_page_observations(
        &self,
        own_doc: &IdentityDoc,
        cursor: Cursor,
        page: &FeedPage,
        after: u64,
    ) -> Result<(), PageObservationError> {
        let epoch = FeedEpoch::from_doc(own_doc);
        let stored: HashMap<_, _> = self
            .parked
            .values()
            .filter(|stored| {
                epoch.same_sequence(stored.generation, cursor.generation) && stored.seq > cursor.seq
            })
            .map(|stored| {
                (
                    stored.seq,
                    (
                        stored.receipt.entry_id,
                        stored.accepted_at_ms,
                        stored.receipt.invite_code_hash,
                        stored.sender,
                    ),
                )
            })
            .collect();
        if let Some(seq) = page.items.iter().find_map(|item| {
            let seq = item.seq();
            let shown = match item {
                FeedItem::Entry(entry) => Some((
                    entry.entry_id,
                    entry.accepted_at,
                    entry.invite_code_hash,
                    entry.sender,
                )),
                FeedItem::Unreadable { .. }
                | FeedItem::Missed { .. }
                | FeedItem::Chain(_)
                | FeedItem::Stub { .. } => None,
            };
            let held = self.held.get(&seq).map(|held| {
                (
                    held.receipt.entry_id,
                    held.accepted_at_ms,
                    held.receipt.invite_code_hash,
                    held.sender,
                )
            });
            let differs = held
                .into_iter()
                .chain(stored.get(&seq).copied())
                .any(|observation| Some(observation) != shown);
            differs.then_some(seq)
        }) {
            return Err(PageObservationError::Rollback(seq));
        }
        if page.scanned_through < after || (page.more && page.scanned_through == after) {
            return Err(PageObservationError::StalledPage);
        }
        Ok(())
    }

    /// Locally stored entries due for retry now, as `(id, round)` in ascending ID order.
    pub(super) fn due_parked(
        &self,
        epoch_missing: impl Fn(u64) -> bool,
        keys_held: u64,
        reopen_owed: bool,
    ) -> Vec<(u64, u64)> {
        self.parked
            .iter()
            .filter(|(_, stored)| {
                due_again(stored, &epoch_missing, keys_held)
                    && !(reopen_owed && stored.reason.awaited_epoch().is_some())
            })
            .map(|(id, stored)| (*id, stored.round))
            .collect()
    }

    /// Local IDs of entries waiting for a scope key that are due now, in ascending order.
    pub(super) fn awaiting_due(
        &self,
        epoch_missing: impl Fn(u64) -> bool,
        keys_held: u64,
    ) -> Vec<u64> {
        self.parked
            .iter()
            .filter(|(_, stored)| {
                stored.reason.awaited_epoch().is_some()
                    && due_again(stored, &epoch_missing, keys_held)
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Local IDs of scope-key-waiting entries that became newly due during this read,
    /// excluding entries already due at the start of the read and entries declined for
    /// admission in this pass, capped at `limit`.
    pub(super) fn newly_due_awaited(
        &self,
        epoch_missing: impl Fn(u64) -> bool,
        keys_held: u64,
        due_at_start: &[u64],
        admission_declined: &BTreeSet<u64>,
        limit: usize,
    ) -> Vec<u64> {
        self.awaiting_due(epoch_missing, keys_held)
            .into_iter()
            .filter(|id| {
                due_at_start.binary_search(id).is_err() && !admission_declined.contains(id)
            })
            .take(limit)
            .collect()
    }

    /// Summary notice for entries currently waiting on missing scope keys, if any.
    pub(super) fn awaiting_keys_notice(&self) -> Option<AppEvent> {
        let mut epochs: Vec<u64> = self
            .parked
            .values()
            .filter_map(|stored| stored.reason.awaited_epoch())
            .collect();
        if epochs.is_empty() {
            return None;
        }
        let entries = u64::try_from(epochs.len()).unwrap_or(u64::MAX);
        epochs.sort_unstable();
        epochs.dedup();
        Some(AppEvent::AwaitingKeys { epochs, entries })
    }

    /// The extra deletes and released-copy notices a completed message commits. Checked before an
    /// effect is sent so a remote success always fits its local commit.
    pub(super) fn retirement_bytes(
        &self,
        ns: &str,
        duty: DutyTarget<'_>,
        sender: &[u8; 32],
        msg_id: &str,
        current: Option<u64>,
        mut next_duty: u64,
    ) -> Result<u64, AppError> {
        let mut bytes = 0u64;
        let key_bytes = |key: &str| (ns.len() + key.len()) as u64;
        for (id, stored) in &self.parked {
            if Some(*id) == current
                || &stored.sender != sender
                || stored_msg_id(stored).as_deref() != Some(msg_id)
            {
                continue;
            }
            bytes = bytes.saturating_add(key_bytes(&key::parked(*id)));
            if self.stored_retries.contains_key(id) {
                bytes = bytes.saturating_add(key_bytes(&key::stored_retry(*id)));
            }
            // The host may release an uncertain copy while an effect awaits its answer.
            if stored.released || stored.reason == ParkReason::Uncertain {
                let kept_duty = Duty::ReleasedDuplicate {
                    seq: stored.seq,
                    stored_id: *id,
                    sender: *sender,
                    msg_id: msg_id.to_owned(),
                    conflicting: false,
                };
                let kept = KeptDuty {
                    to: duty.owners_of_stored(self, *id),
                    duty: kept_duty,
                };
                bytes = bytes
                    .saturating_add(key_bytes(&key::duty(next_duty)))
                    .saturating_add(encode(&kept)?.len() as u64);
                next_duty = next_duty.checked_add(1).ok_or_else(super::super::corrupt)?;
                bytes = bytes
                    .saturating_add(key_bytes(key::DUTY_NEXT))
                    .saturating_add(encode(&u64::MAX)?.len() as u64);
            }
        }
        Ok(bytes)
    }

    /// Prepare one locally stored entry for retry, updating `peer_requests` turn tracking and
    /// returning `None` when the entry is gone or not retried automatically.
    pub(super) fn prepare_stored_retry(
        &self,
        peer_requests: &mut PeerRequests,
        id: u64,
    ) -> Result<Option<(Entry, MessagePlaintext)>, AppError> {
        peer_requests.try_begins(id);
        let Some(stored) = self
            .parked
            .get(&id)
            .filter(|entry| entry.reason.tried_again())
            .cloned()
        else {
            peer_requests.try_ended(id);
            return Ok(None);
        };
        let plaintext = MessagePlaintext::decode(&stored.plaintext)
            .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
        let entry = Entry {
            receipt: stored.receipt,
            seq: stored.seq,
            generation: stored.generation,
            stored: Some(id),
            sender: stored.sender,
            cert: stored.cert,
            accepted_at_ms: stored.accepted_at_ms,
        };
        Ok(Some((entry, plaintext)))
    }

    /// Stage the first observation of `entry` if not already held, returning its receipt and
    /// whether this observation is newly recorded. `now_ms` is called lazily only for a newly
    /// observed entry.
    pub(super) fn stage_observe_entry(
        &mut self,
        entry: &EntryItem,
        service_key: [u8; 32],
        read_at_ms: u64,
        now_ms: impl FnOnce() -> u64,
        tx: &mut Tx,
    ) -> Result<(EntryReceipt, bool), AppError> {
        if let Some(held) = self.held.get(&entry.seq) {
            return Ok((held.receipt, false));
        }
        let receipt = EntryReceipt {
            entry_id: entry.entry_id,
            invite_code_hash: entry.invite_code_hash,
            service_key,
            read_at_ms,
        };
        let held = HeldEntry {
            since_ms: now_ms(),
            receipt,
            accepted_at_ms: entry.accepted_at,
            sender: entry.sender,
        };
        tx.put(&key::held(entry.seq), &held)?;
        self.held.insert(entry.seq, held);
        Ok((receipt, true))
    }

    /// Stage advancing `cursor` toward `seq` (clamped by `put_back_limit`), monotonically
    /// advancing `time_ms`, and deleting held observations at or behind the new cursor
    /// (Dispatch spec 8.2, 8.3).
    pub(in crate::app) fn advance_cursor(
        &mut self,
        cursor: &mut Cursor,
        seq: u64,
        accepted_at: Option<u64>,
        put_back_limit: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let clamped = seq.min(put_back_limit);
        let advanced = clamped > cursor.seq;
        let next = Cursor {
            seq: cursor.seq.max(clamped),
            time_ms: accepted_at.map_or(cursor.time_ms, |at| cursor.time_ms.max(at)),
            ..*cursor
        };
        let mut pruned = false;
        for (&held_seq, _) in self.held.range(..=next.seq) {
            tx.delete(&key::held(held_seq))?;
            pruned = true;
        }
        tx.advanced_list_cursor |= advanced;
        if next != *cursor || pruned {
            tx.arm_reload();
        }
        *cursor = next;
        if pruned {
            while self
                .held
                .first_key_value()
                .is_some_and(|(&held_seq, _)| held_seq <= next.seq)
            {
                self.held.pop_first();
            }
        }
        Ok(())
    }

    /// Apply one processed feed item's [`Step`] to `read.blocked`, `cursor`, `seen`, and
    /// `retries`. Returns `Some(PageEnd::StoppedBefore(seq))` when the item loop must break.
    pub(super) fn apply_item_step(
        &mut self,
        cursor: &mut Cursor,
        item: &FeedItem,
        step: Step,
        put_back_limit: u64,
        read: &mut Read,
    ) -> Result<Option<PageEnd>, AppError> {
        let seq = item.seq();
        if seq > put_back_limit {
            let floor = put_back_limit.saturating_add(1);
            read.blocked = Some(read.blocked.map_or(floor, |current| current.min(floor)));
        }
        match step {
            Step::Pass => {
                self.stage_clear_retry(seq, &mut read.tx)?;
                if read.blocked.is_none_or(|b| seq < b) {
                    let accepted_at = match item {
                        FeedItem::Entry(entry) => Some(entry.accepted_at),
                        FeedItem::Unreadable { accepted_at, .. } => Some(*accepted_at),
                        FeedItem::Missed { .. } | FeedItem::Chain(_) | FeedItem::Stub { .. } => {
                            None
                        }
                    };
                    self.advance_cursor(cursor, seq, accepted_at, put_back_limit, &mut read.tx)?;
                } else if matches!(item, FeedItem::Entry(_)) && !self.seen.contains(&seq) {
                    self.stage_mark_seen(seq, &mut read.tx)?;
                }
                Ok(None)
            }
            Step::Hold => {
                read.blocked = Some(read.blocked.map_or(seq, |current| current.min(seq)));
                Ok(None)
            }
            Step::Stop => Ok(Some(PageEnd::StoppedBefore(seq))),
        }
    }

    /// Finalize one walked page's progress: settle stepped-over retained items, advance the
    /// durable cursor bounded by `holds`, advance protocol positions across any contiguous
    /// finished span, and stage restore-page completion (Dispatch spec 8.3, 12.4).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_page_progress(
        &mut self,
        progress: &mut PageProgress,
        end: PageEnd,
        scanned_through: u64,
        epoch: FeedEpoch,
        cursor: &mut Cursor,
        holds: &DeletionHolds,
        protocols: &ProtocolSet,
        order: &mut ProtocolOrder,
        first_taken: Option<(u64, Option<u64>)>,
        duty: DutyTarget<'_>,
        read: &mut Read,
    ) -> Result<PageEnd, AppError> {
        let none = BTreeSet::new();
        let completion = progress.finish(end, scanned_through, read.blocked, |seq, names| {
            order.step_told(epoch, *cursor, holds, protocols, seq, (&names, &none));
        });
        let put_back_limit = holds.min_cursor_floor(*cursor, None);
        self.advance_cursor(
            cursor,
            completion.cursor,
            None,
            put_back_limit,
            &mut read.tx,
        )?;
        if let Some(through) = completion.through {
            order.step_told(epoch, *cursor, holds, protocols, through, (&none, &none));
        }
        self.stage_restore_page_completion(completion.end, first_taken, duty, read)?;
        Ok(completion.end)
    }

    /// Stage `RESTORE_PAGE` deletion and optional [`Duty::RegisteredElsewhere`] notice when
    /// this committed page finishes a restore's first end-of-feed pass (Dispatch spec 3.6,
    /// 8.3, 12.4 step 2.4).
    pub(super) fn stage_restore_page_completion(
        &self,
        end: PageEnd,
        first_taken: Option<(u64, Option<u64>)>,
        duty: DutyTarget<'_>,
        read: &mut Read,
    ) -> Result<(), AppError> {
        if self.restore_page_owed && matches!(end, PageEnd::Read { more: false }) {
            read.tx.delete(key::RESTORE_PAGE)?;
            read.restore_paged = true;
            // What it took as the app's own is told once, now that its feed item gave the
            // time (Dispatch spec 3.6).
            if let Some((n, at_ms)) = first_taken {
                duty.stage(
                    &mut read.tx,
                    duty.protocols.names(),
                    Duty::RegisteredElsewhere { n, at_ms },
                )?;
            }
        }
        Ok(())
    }

    /// Stage a newly settled or updated restore held-cursor check and mark the deferred cursor
    /// flush immediately eligible once settled with no restore page still owed.
    pub(super) fn stage_restore_cursor_check(
        &self,
        cursor: &mut Cursor,
        check: RestoreCursor,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.put(key::RESTORE_CURSOR, &check)?;
        if check.verdict.is_some() && !self.restore_page_owed {
            tx.arm_reload();
            cursor.deferred_since_ms = Some(0);
        }
        Ok(())
    }

    /// Stage page-end cursor writes, `seen`/`asked` pruning at or behind `cursor.seq`, chain
    /// state, and protocol order into `read.tx`, returning [`EndPageCommit`] to apply only
    /// after commit succeeds (Dispatch spec 8.2, 8.3, 12.4).
    pub(super) fn stage_end_page(
        &self,
        mut cursor: Cursor,
        chain: Option<&mut ChainView>,
        order: &mut ProtocolOrder,
        now_ms: u64,
        restore_settled: bool,
        read: &mut Read,
    ) -> Result<EndPageCommit, AppError> {
        if cursor.seq > cursor.at_service && cursor.deferred_since_ms.is_none() {
            cursor.deferred_since_ms = Some(now_ms);
        }
        for &seq in self.seen.range(..=cursor.seq) {
            read.tx.delete(&key::seen(seq))?;
        }
        for &seq in self.asked.range(..=cursor.seq) {
            read.tx.delete(&key::asked(seq))?;
        }
        // A restore moves the service's cursor at the end of the read that finished its feed,
        // or of the later one that settled its own check of that cursor (Dispatch spec 12.4).
        if restore_settled
            && (read.restore_paged || (read.restore_checked && !self.restore_page_owed))
        {
            cursor.deferred_since_ms = Some(0);
        }
        read.tx.put(key::CURSOR, &cursor)?;
        if let Some(chain) = chain {
            chain.write(&mut read.tx)?;
        }
        order.stage(&mut read.tx)?;
        Ok(EndPageCommit {
            next_cursor: cursor,
            clear_restore_page_owed: read.restore_paged,
        })
    }

    /// Retire a kept owed call from durable storage and `kept`, recording `asked/<seq>` when
    /// the call was ahead of the cursor (Dispatch spec 8.3).
    pub(super) fn stage_kept_gone(
        &mut self,
        at: &str,
        (generation, seq): (u64, u64),
        ahead: bool,
        missed: bool,
        kept: &mut Vec<Kept>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.delete(at)?;
        let gap = at
            .rsplit_once('/')
            .and_then(|(prefix, held)| (prefix == key::owed(generation, seq)).then_some(held))
            .map(super::super::state::parse_num)
            .transpose()?;
        kept.retain(|item| {
            !item.call || (item.generation, item.seq, item.held_gap) != (generation, seq, gap)
        });
        if ahead && gap.is_none() {
            self.stage_asked(seq, missed, tx)?;
        }
        Ok(())
    }

    /// Raise `next_stored_id` to at least `floor` during an in-place restore.
    pub(crate) fn bump_next_stored_id(&mut self, floor: u64) {
        self.next_stored_id = self.next_stored_id.max(floor);
    }

    /// Allocate the next local ID and stage `key::STORED_NEXT` in `tx`.
    pub(crate) fn allocate_stored_id(&mut self, tx: &mut Tx) -> Result<u64, AppError> {
        let id = self.next_stored_id;
        self.next_stored_id = id.saturating_add(1);
        tx.put(key::STORED_NEXT, &self.next_stored_id)?;
        Ok(id)
    }

    /// Stage persisting `pending` together with `cursor` before sending the effect batch,
    /// arming reload and recording `pending` in memory.
    pub(super) fn stage_pending_effect(
        &mut self,
        pending: PendingEffect,
        cursor: &Cursor,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.put(key::PENDING_EFFECT, &pending)?;
        tx.put(key::CURSOR, cursor)?;
        tx.arm_reload();
        self.pending_effect = Some(pending);
        Ok(())
    }

    /// Clear the in-memory pending effect after commit, refusal, or provider loss.
    pub(crate) fn clear_pending_effect(&mut self) {
        self.pending_effect = None;
    }

    /// Stage deleting `PENDING_EFFECT` in `tx` and clear the in-memory pending effect,
    /// arming reload so an uncommitted transaction forces reload from durable storage.
    pub(super) fn stage_drop_pending_effect(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        tx.delete(key::PENDING_EFFECT)?;
        tx.arm_reload();
        self.pending_effect = None;
        Ok(())
    }

    /// Stage persisting `round` under `key::PARKED_NEXT` when it changed, arming reload and
    /// updating in-memory state. Returns `true` when a write was staged.
    pub(super) fn stage_parked_round(
        &mut self,
        round: ParkedRound,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        if round == self.parked_round {
            return Ok(false);
        }
        tx.put(key::PARKED_NEXT, &round)?;
        tx.arm_reload();
        self.parked_round = round;
        Ok(true)
    }

    /// Stage marking `seq` as seen ahead of a held item in `tx`, arming reload.
    pub(super) fn stage_mark_seen(&mut self, seq: u64, tx: &mut Tx) -> Result<(), AppError> {
        tx.put(&key::seen(seq), &())?;
        tx.arm_reload();
        self.seen.insert(seq);
        Ok(())
    }

    /// Stage recording that `seq` had its protocol notice issued (`asked/<seq>`), staging
    /// `tx.put` before updating `self.asked` and arming reload when newly inserted. When `seq`
    /// is already marked, writes only when upgrading `missed` to `true`, returning `Ok(false)`.
    pub(super) fn stage_asked(
        &mut self,
        seq: u64,
        missed: bool,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        if !self.asked.contains(&seq) || missed {
            tx.put(&key::asked(seq), &missed)?;
        }
        let inserted = self.asked.insert(seq);
        if inserted {
            tx.arm_reload();
        }
        Ok(inserted)
    }

    /// Stage recording a retry counter under either `stored_retry(id)` or `retry(seq)`.
    pub(super) fn stage_record_retry(
        &mut self,
        stored: Option<u64>,
        seq: u64,
        retry: RetryEntry,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.arm_reload();
        match stored {
            Some(id) => {
                self.stored_retries.insert(id, retry);
                tx.put(&key::stored_retry(id), &retry)
            }
            None => {
                self.retries.insert(seq, retry);
                tx.put(&key::retry(seq), &retry)
            }
        }
    }

    /// Stage migrating a feed-level retry counter at `seq` to a stored entry at `id`, if present.
    pub(super) fn stage_migrate_retry_to_stored(
        &mut self,
        seq: u64,
        id: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(retry) = self.retries.remove(&seq) {
            tx.delete(&key::retry(seq))?;
            tx.put(&key::stored_retry(id), &retry)?;
            tx.arm_reload();
            self.stored_retries.insert(id, retry);
        }
        Ok(())
    }

    /// Insert or replace a locally stored entry at `id`.
    pub(crate) fn insert_parked(&mut self, id: u64, entry: ParkedEntry) {
        self.parked.insert(id, entry);
    }

    /// Remove a locally stored entry and any retry count kept under its local ID.
    pub(crate) fn remove_parked_and_retry(&mut self, id: u64) {
        self.parked.remove(&id);
        self.stored_retries.remove(&id);
    }

    /// Stage deleting feed and stored retry counters for an entry and remove them in memory.
    pub(super) fn stage_drop_retries(
        &mut self,
        seq: Option<u64>,
        id: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(seq) = seq {
            self.stage_clear_retry(seq, tx)?;
        }
        if self.stored_retries.remove(&id).is_some() {
            tx.delete(&key::stored_retry(id))?;
            tx.arm_reload();
        }
        Ok(())
    }

    /// Stage clearing a feed retry counter at `seq` if present.
    pub(super) fn stage_clear_retry(&mut self, seq: u64, tx: &mut Tx) -> Result<(), AppError> {
        if self.retries.remove(&seq).is_some() {
            tx.delete(&key::retry(seq))?;
            tx.arm_reload();
        }
        Ok(())
    }

    /// Stage removing a locally stored entry and its retry count in `tx`.
    pub(super) fn stage_unpark(
        &mut self,
        stored: Option<u64>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(id) = stored {
            tx.delete(&key::parked(id))?;
            tx.arm_reload();
            self.parked.remove(&id);
            self.stage_drop_retries(None, id, tx)?;
        }
        Ok(())
    }

    /// Apply a staged bounded-custody change to in-memory feed state.
    pub(crate) fn apply_waiting_change(
        &mut self,
        removed: &[u64],
        retry_remove: &[u64],
        feed_retry_remove: Option<u64>,
        retry_move: Option<(u64, RetryEntry)>,
        candidate: Option<(u64, ParkedEntry)>,
        next_stored_id: u64,
    ) {
        for id in removed {
            self.parked.remove(id);
        }
        for id in retry_remove {
            self.stored_retries.remove(id);
        }
        if let Some(seq) = feed_retry_remove {
            self.retries.remove(&seq);
        }
        if let Some((id, retry)) = retry_move {
            self.stored_retries.insert(id, retry);
        }
        if let Some((id, stored)) = candidate {
            self.parked.insert(id, stored);
        }
        self.next_stored_id = next_stored_id;
    }
}

/// Ephemeral in-memory feed runtime grouped out of [`super::super::App`] (Dispatch spec 8.2,
/// 8.3; Dispatch wire 7.4.4).
///
/// Directly owns wait handoff, read completion timestamps, consecutive owed-hold streaks,
/// consecutive own effect writes passed by [`super::super::App::feed_wait`], the highest
/// ahead held-cursor report already surfaced in this run, read-pass counters, and mid-page
/// deferred follow-up flags.
#[derive(Default)]
pub(crate) struct FeedRuntime {
    /// Where a wait for the feed starts, as the last read left it ([`super::super::App::feed_wait`]).
    /// In memory only: a restart waits from the cursor.
    next_wait: NextWait,
    /// The device time the last read that succeeded ended, in memory only: a quiet wait
    /// past [`UPKEEP_READ_MS`] after it is a read ([`super::super::App::feed_wait`]).
    read_done_ms: Option<u64>,
    /// How many reads in a row stopped at an owed call or deny list gap the protocol didn't
    /// take ([`AppEvent::OwedCallHeld`]).
    owed_held_reads: u32,
    /// The newest writes of the reads' effects, which a feed wait passes. In memory only:
    /// a restarted app waits from the cursor, and they wake it.
    effect_writes: Option<EffectWrites>,
    /// The sequence and highest held cursor reported ahead with
    /// [`AppEvent::HeldCursorAhead`], so a report isn't told again at every page; cleared
    /// by a page that isn't ahead. In memory only.
    held_ahead_told: Option<(u64, u64)>,
    /// Set when a mid-page own-identity refresh saw `data_epoch` rise while a page was open, so
    /// key parts are fetched and records reopened only after the page commits.
    page_epoch_rose: bool,
    /// Set when a mid-page own-identity refresh listed a pending renewal while a page was open,
    /// so renewal adoption runs only after the page commits (unless an `ItemType::Identity` on
    /// the same page commits `read.tx` and adopts it first).
    page_renewal_due: bool,
    /// How many read passes ([`super::super::App::receive`]) this app began since it was loaded.
    reads_begun: u64,
    /// How many times an owed reopening failed in the read under way
    /// ([`super::super::App::receive`]): after
    /// [`super::super::records::REOPEN_TRIES_PER_READ`], it is left for the next read. Outside
    /// a read every fetch can try again.
    reopen_failures: Option<u32>,
    /// Set by a read or own-identity update that stops short of its feed for what the next
    /// read ends, not a protocol: its provider-loss list step waits for a read that reads on.
    read_short: bool,
    /// Coverage token of the most recent complete collection-covering feed read.
    last_collection_read: Option<Arc<ReadCoverage>>,
}

impl FeedRuntime {
    /// Clear deferred mid-page follow-up flags when entering a new feed page.
    pub(crate) fn reset_page_follow_up(&mut self) {
        self.page_epoch_rose = false;
        self.page_renewal_due = false;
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
    pub(crate) fn take_page_follow_up(&mut self) -> (bool, bool) {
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

    /// Start one pass at the current service inside a read, advancing the read counter,
    /// clearing the short-read flag, and resetting the next wait to the cursor until this pass
    /// establishes one.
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
    #[cfg(test)]
    pub(crate) fn is_read_short(&self) -> bool {
        self.read_short
    }

    /// Whether this read already hit its cap of failed record reopenings.
    pub(crate) fn reopen_exhausted(&self) -> bool {
        self.reopen_failures
            .is_some_and(|n| n >= super::super::records::REOPEN_TRIES_PER_READ)
    }

    /// Record one failed reopening during an active read.
    pub(crate) fn note_reopen_failure(&mut self) {
        if let Some(failures) = &mut self.reopen_failures {
            *failures += 1;
        }
    }

    #[cfg(test)]
    pub(crate) fn advance_reads_begun(&mut self) {
        self.reads_begun = self.reads_begun.wrapping_add(1);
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

    /// Resolve the starting position and follow-up flag for [`super::super::App::feed_wait`].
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

    /// Record one applied record or claim write from a read's effect at `(generation, seq)`.
    pub(crate) fn record_effect_write(&mut self, generation: u64, seq: u64) {
        let first = match self.effect_writes {
            Some(run) if run.generation == generation && run.last.checked_add(1) == Some(seq) => {
                run.first
            }
            Some(_) | None => seq,
        };
        self.effect_writes = Some(EffectWrites {
            generation,
            first,
            last: seq,
        });
    }

    /// Record all record-write and claim operations from an applied effect batch so the next
    /// feed wait can pass them when contiguous (Dispatch wire 7.4.4).
    pub(super) fn note_effect_writes(&mut self, batch: &Batch, proofs: &[TransitionProof]) {
        for (op, proof) in batch.ops().iter().zip(proofs) {
            if !matches!(op.body().kind, OpKind::RecordPut(_) | OpKind::Claim(_)) {
                continue;
            }
            let (generation, seq) = (proof.envelope().generation, proof.envelope().seq);
            self.record_effect_write(generation, seq);
        }
    }

    /// Advance a feed wait starting at `read_through` past contiguous own effect writes when
    /// no other upkeep or shared-cursor rule requires an immediate read (Dispatch wire 7.4.4).
    pub(crate) fn past_effect_writes(
        &self,
        read_through: Position,
        again: bool,
        feed_state: &FeedState,
        read_owed_outside_feed: bool,
    ) -> Position {
        let read_owed = again || feed_state.has_retriable_parked() || read_owed_outside_feed;
        match self.effect_writes {
            Some(run)
                if !read_owed
                    && run.generation == read_through.generation
                    && run.first <= read_through.seq.saturating_add(1) =>
            {
                Position {
                    seq: run.last.max(read_through.seq),
                    ..read_through
                }
            }
            Some(_) | None => read_through,
        }
    }

    /// Coverage token of the most recent collection-covering feed read, if still valid.
    pub(crate) fn last_collection_read(&self) -> Option<&Arc<ReadCoverage>> {
        self.last_collection_read.as_ref()
    }

    /// Take and clear the coverage token at the start of a new feed read.
    pub(super) fn take_last_collection_read(&mut self) -> Option<Arc<ReadCoverage>> {
        self.last_collection_read.take()
    }

    /// Restore the coverage token carried by a kept feed page.
    pub(crate) fn set_last_collection_read(&mut self, coverage: Option<Arc<ReadCoverage>>) {
        self.last_collection_read = coverage;
    }

    /// Invalidate the cached collection-read coverage token after an intervening failure or
    /// follow-up listing.
    pub(crate) fn clear_last_collection_read(&mut self) {
        self.last_collection_read = None;
    }

    /// Finalize a completed read pass after `report.cursor` and `report.held_cursor` are set:
    /// install the next wait handoff on `self`, update `report.coverage` and
    /// `self.last_collection_read`, and return whether the caller may run `list_step_after_read`
    /// (Dispatch spec 8.3, 12.6).
    pub(super) fn finalize_read(
        &mut self,
        end: &FeedEnd,
        meta: (&Meta, [u8; 32]),
        has_follow_up_work: bool,
        report: &mut ReceiveReport,
    ) -> bool {
        let has_follow_up = has_follow_up_work || self.has_owed_held();
        self.next_wait = end.next_wait(report.cursor.generation, has_follow_up);
        if report.page_kept {
            report.coverage = self.last_collection_read.clone();
        } else if let Some((through, head)) = end.covering_page(meta.0.generation, report) {
            let coverage = Arc::new(ReadCoverage {
                identity: meta.0.identity,
                cert: meta.1,
                through,
                head,
            });
            self.last_collection_read = Some(coverage.clone());
            report.coverage = Some(coverage);
        }
        end.allows_loss_list_step(report, self.read_short)
    }

    /// Clear the highest ahead held-cursor report after a page that is not ahead.
    pub(crate) fn clear_held_ahead_told(&mut self) {
        self.held_ahead_told = None;
    }

    /// Whether an ahead report at `(sequence, held)` was already surfaced in this run.
    pub(crate) fn held_ahead_already_told(&self, sequence: u64, held: u64) -> bool {
        self.held_ahead_told
            .is_some_and(|(s, told)| s == sequence && told >= held)
    }

    /// Record that an ahead report at `(sequence, held)` has been surfaced in this run.
    pub(crate) fn note_held_ahead_told(&mut self, sequence: u64, held: u64) {
        self.held_ahead_told = Some((sequence, held));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use pubky_dispatch_core::chain::SignedHead;
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};
    use pubky_dispatch_core::sig::SignedDoc;

    use super::*;
    use crate::app::events::EPOCH_LEN;
    use crate::app::feed::schedule::PageProgress;
    use crate::app::order::KeptAhead;
    use crate::app::protocols::ProtocolSet;
    use crate::app::state::{DutyEpoch, KeptEntry};

    impl FeedState {
        pub(crate) fn set_pending_effect(&mut self, pending: PendingEffect) {
            self.pending_effect = Some(pending);
        }

        pub(crate) fn set_parked_round(&mut self, round: ParkedRound) {
            self.parked_round = round;
        }

        pub(crate) fn insert_held(&mut self, seq: u64, entry: HeldEntry) {
            self.held.insert(seq, entry);
        }

        pub(crate) fn insert_seen(&mut self, seq: u64) -> bool {
            self.seen.insert(seq)
        }

        pub(crate) fn set_retry(&mut self, seq: u64, retry: RetryEntry) {
            self.retries.insert(seq, retry);
        }

        pub(crate) fn set_stored_retry(&mut self, id: u64, retry: RetryEntry) {
            self.stored_retries.insert(id, retry);
        }

        pub(crate) fn set_restore_page_owed(&mut self, owed: bool) {
            self.restore_page_owed = owed;
        }

        pub(crate) fn update_parked(&mut self, id: u64, update: impl FnOnce(&mut ParkedEntry)) {
            if let Some(entry) = self.parked.get_mut(&id) {
                update(entry);
            }
        }
    }

    impl FeedRuntime {
        pub(crate) fn set_next_wait(&mut self, wait: NextWait) {
            self.next_wait = wait;
        }

        pub(crate) fn next_wait(&self) -> NextWait {
            self.next_wait
        }

        pub(crate) fn effect_writes(&self) -> Option<EffectWrites> {
            self.effect_writes
        }

        pub(crate) fn set_effect_writes(&mut self, writes: Option<EffectWrites>) {
            self.effect_writes = writes;
        }
    }
    use crate::app::{HeldCursor, Protocol};
    use crate::error::StoreError;
    use crate::store::{Fault as StoreFault, FaultStore, MemoryStore, StateStore, StoreHandle};
    use crate::testing::{ProtocolSpec, TestProtocol};

    const NS: &str = "client/detached-feed-state";

    fn dummy_doc() -> SignedDoc {
        SignedDoc::from_parts(b"{}", &[0; 64])
    }

    fn base_cursor(seq: u64, at_service: u64) -> Cursor {
        Cursor {
            generation: 2,
            seq,
            at_service,
            deferred_since_ms: None,
            time_ms: 1_000,
            sent: at_service,
        }
    }

    fn dummy_meta(generation: u64, identity: [u8; 32]) -> Meta {
        Meta {
            identity,
            app_id: [1; 16],
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
            generation,
        }
    }

    fn own_doc(generation: u64, recovery_from: Option<u64>) -> IdentityDoc {
        let id = IdentityKey::from_secret([4; 32]);
        let mut body = IdentityBody::first(
            id.public(),
            [1; 16],
            Inbox::new("https://dispatch.example", [2; 32]),
            IdentityPolicy::default(),
        );
        body.generation = generation;
        body.recovery_from = recovery_from;
        IdentityDoc::sign(&id, body).unwrap()
    }

    fn protocols() -> ProtocolSet {
        let tasks = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            ..ProtocolSpec::default()
        }));
        let chat = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "chat".into(),
            ..ProtocolSpec::default()
        }));
        ProtocolSet::new(vec![tasks as Arc<dyn Protocol>, chat]).unwrap()
    }

    fn duty_target(protocols: &ProtocolSet) -> DutyTarget<'_> {
        DutyTarget::new(
            protocols,
            1,
            DutyEpoch {
                epoch: [3; EPOCH_LEN],
            },
        )
    }

    fn parked_entry(seq: u64, sender: u8, reason: ParkReason, keys_at: Option<u64>) -> ParkedEntry {
        ParkedEntry {
            receipt: EntryReceipt {
                entry_id: [seq as u8; 16],
                invite_code_hash: None,
                service_key: [9; 32],
                read_at_ms: 2_000,
            },
            seq,
            generation: 2,
            sender: [sender; 32],
            cert: dummy_doc(),
            accepted_at_ms: 1_500,
            plaintext: Vec::new(),
            reason,
            round: 1,
            released: false,
            keys_at,
        }
    }

    fn entry_item(seq: u64, accepted_at: u64) -> FeedItem {
        FeedItem::Entry(EntryItem {
            seq,
            entry_id: [seq as u8; 16],
            sender: [2; 32],
            accepted_at,
            envelope: Vec::new(),
            cert: dummy_doc(),
            invite_code_hash: None,
        })
    }

    #[test]
    fn test_feed_runtime_owed_hold_streak_wait_handoff_and_effect_writes() {
        use super::super::super::wait::WaitFrom;

        let mut rt = FeedRuntime::default();
        assert!(!rt.has_owed_held());
        rt.note_call_owed();
        assert!(rt.has_owed_held());
        rt.note_call_owed();
        assert_eq!(rt.record_owed_outcome(true, false), None);
        assert_eq!(
            rt.record_owed_outcome(false, true),
            Some(AppEvent::OwedCallHeld {
                reads: RETRY_EVENT_READS,
            })
        );
        rt.reset_owed_held();
        assert!(!rt.has_owed_held());

        // Wait handoff never goes behind cursor, advances only on same-generation From,
        // and enforces NextWait::Later on stop.
        let cursor = Position {
            generation: 2,
            seq: 10,
        };
        assert!(rt.read_due_by(1_000, None));
        assert_eq!(
            rt.wait_from_with(cursor, |_, _| panic!("must not advance from Cursor")),
            Ok((cursor, false))
        );
        rt.set_next_wait(NextWait::From(WaitFrom {
            position: Position { seq: 5, ..cursor },
            again: true,
        }));
        let mut saw_advance = None;
        assert_eq!(
            rt.wait_from_with(cursor, |read_through, again| {
                saw_advance = Some((read_through, again));
                Position {
                    seq: read_through.seq + 3,
                    ..read_through
                }
            }),
            Ok((Position { seq: 13, ..cursor }, true))
        );
        assert_eq!(saw_advance, Some((cursor, true)));
        rt.set_next_wait(NextWait::From(WaitFrom {
            position: Position {
                generation: 1,
                seq: 50,
            },
            again: true,
        }));
        assert_eq!(
            rt.wait_from_with(cursor, |_, _| panic!("must not advance across generations")),
            Ok((cursor, false))
        );
        rt.finish_read(5_000, false);
        assert!(!rt.read_due_by(5_000 + UPKEEP_READ_MS - 1, None));
        assert!(rt.read_due_by(5_000 + UPKEEP_READ_MS, None));
        assert!(!rt.read_due_by(6_000, Some(5_000)));
        assert!(rt.read_due_by(6_000, Some(5_001)));
        rt.finish_read(7_000, true);
        assert!(rt.waits_later());
        assert_eq!(
            rt.wait_from_with(cursor, |_, _| panic!("must not advance on Later")),
            Err(Woken::ReadLater)
        );

        // Effect write runs and held-ahead dedup.
        assert_eq!(rt.effect_writes(), None);
        rt.record_effect_write(2, 10);
        rt.record_effect_write(2, 11);
        assert_eq!(
            rt.effect_writes(),
            Some(EffectWrites {
                generation: 2,
                first: 10,
                last: 11,
            })
        );
        rt.record_effect_write(2, 13);
        assert_eq!(
            rt.effect_writes(),
            Some(EffectWrites {
                generation: 2,
                first: 13,
                last: 13,
            })
        );
        rt.record_effect_write(3, 14);
        assert_eq!(
            rt.effect_writes(),
            Some(EffectWrites {
                generation: 3,
                first: 14,
                last: 14,
            })
        );
        assert!(!rt.held_ahead_already_told(1, 5));
        rt.note_held_ahead_told(1, 5);
        assert!(rt.held_ahead_already_told(1, 5));
        assert!(rt.held_ahead_already_told(1, 4));
        assert!(!rt.held_ahead_already_told(1, 6));
        assert!(!rt.held_ahead_already_told(2, 5));
        rt.clear_held_ahead_told();
        assert!(!rt.held_ahead_already_told(1, 5));
    }

    #[test]
    fn test_feed_state_due_parked_awaiting_notice_and_undecided_queries() {
        let mut state = FeedState::for_join();
        state.insert_parked(1, parked_entry(5, 1, ParkReason::Unverifiable, None));
        state.insert_parked(
            2,
            parked_entry(6, 2, ParkReason::AwaitingKey { data_epoch: 3 }, Some(10)),
        );
        state.insert_parked(
            3,
            parked_entry(7, 2, ParkReason::AwaitingKey { data_epoch: 4 }, None),
        );
        state.insert_parked(4, parked_entry(8, 3, ParkReason::Refused, None));

        assert_eq!(
            state.due_parked(|e| e == 3, 10, false),
            vec![(1, 1), (3, 1)]
        );
        assert_eq!(state.due_parked(|_| false, 11, true), vec![(1, 1)]);
        assert_eq!(state.awaiting_due(|_| false, 11), vec![2, 3]);
        assert_eq!(
            state.awaiting_keys_notice(),
            Some(AppEvent::AwaitingKeys {
                epochs: vec![3, 4],
                entries: 2,
            })
        );
        assert!(state.has_retriable_parked());
        assert!(state.has_undecided_from(&[1; 32], |_| true));
        assert!(!state.has_undecided_from(&[3; 32], |_| true));
        assert!(state.has_undecided_from(&[3; 32], |_| false));
    }

    #[test]
    fn test_same_sequence_page_observations_and_lost_sequence_clear() {
        let doc = own_doc(4, Some(2));
        let epoch = FeedEpoch::from_doc(&doc);
        assert!(epoch.same_sequence(1, 1));
        assert!(!epoch.same_sequence(1, 2));
        assert!(!epoch.same_sequence(2, 3));
        assert!(epoch.same_sequence(3, 4));
        assert!(!epoch.same_sequence(4, 5));
        assert!(epoch.same_sequence(5, 5));
        assert!(!epoch.same_sequence(5, 6));

        let mut state = FeedState::for_join();
        let entry = EntryItem {
            seq: 12,
            entry_id: [12; 16],
            sender: [4; 32],
            accepted_at: 1_500,
            envelope: Vec::new(),
            cert: dummy_doc(),
            invite_code_hash: None,
        };
        let mut tx = Tx::new(NS);
        let (receipt, newly_met) = state
            .stage_observe_entry(&entry, [9; 32], 2_000, || 3_000, &mut tx)
            .unwrap();
        assert!(newly_met);
        assert_eq!(receipt.entry_id, [12; 16]);
        let (receipt2, newly_met2) = state
            .stage_observe_entry(
                &entry,
                [9; 32],
                2_500,
                || panic!("already-held observation must not read clock"),
                &mut tx,
            )
            .unwrap();
        assert!(!newly_met2);
        assert_eq!(receipt2, receipt);
        assert!(!state.feed_wait_elapsed(12, 3_050, 100));
        assert!(state.feed_wait_elapsed(12, 3_100, 100));

        let head = SignedHead {
            chain_version: 1,
            generation: 3,
            seq: 12,
            chain_hash: [0; 32],
            sig: [0; 64],
        };
        let matching_page = FeedPage {
            items: vec![FeedItem::Entry(entry.clone())],
            next: Position {
                generation: 3,
                seq: 12,
            },
            scanned_through: 12,
            more: false,
            cursor: 10,
            head,
            freeze: None,
            server_time_ms: 2_000,
            service_key: [9; 32],
            checkpoint: None,
        };
        let cursor = Cursor {
            generation: 3,
            seq: 10,
            ..Cursor::default()
        };
        assert_eq!(
            state.check_page_observations(&doc, cursor, &matching_page, 10),
            Ok(())
        );
        // Stalled page with more=true fails with StalledPage.
        let stalled = FeedPage {
            scanned_through: 10,
            more: true,
            ..matching_page.clone()
        };
        assert_eq!(
            state.check_page_observations(&doc, cursor, &stalled, 10),
            Err(PageObservationError::StalledPage)
        );
        // Contradicted observation fails with Rollback(12).
        let mut forged = entry;
        forged.entry_id = [99; 16];
        let conflicting_page = FeedPage {
            items: vec![FeedItem::Entry(forged)],
            ..matching_page
        };
        assert_eq!(
            state.check_page_observations(&doc, cursor, &conflicting_page, 10),
            Err(PageObservationError::Rollback(12))
        );

        // Lost sequence clears held/seen/asked/retries while preserving parked and stored_retries.
        state.insert_seen(12);
        assert!(state.stage_asked(13, false, &mut Tx::new(NS)).unwrap());
        state.set_retry(
            14,
            RetryEntry {
                reads: 1,
                since_ms: 1_000,
            },
        );
        state.set_stored_retry(
            1,
            RetryEntry {
                reads: 2,
                since_ms: 2_000,
            },
        );
        state.insert_parked(1, parked_entry(15, 5, ParkReason::Quota, None));
        state.clear_lost_sequence();
        assert!(state.held().is_empty());
        assert!(state.seen().is_empty());
        assert!(state.asked().is_empty());
        assert!(state.retries().is_empty());
        assert_eq!(state.parked().len(), 1);
        assert_eq!(state.stored_retries().len(), 1);
    }

    #[test]
    fn test_feed_runtime_finalize_read_and_past_effect_writes() {
        use super::super::super::wait::WaitFrom;

        let mut rt = FeedRuntime::default();
        let mut feed_state = FeedState::for_join();
        let head = SignedHead {
            chain_version: 1,
            generation: 2,
            seq: 12,
            chain_hash: [0; 32],
            sig: [0; 64],
        };
        let through = Position {
            generation: 2,
            seq: 12,
        };
        let end = FeedEnd::Reached {
            through,
            head: Some(head),
        };
        let meta = dummy_meta(2, [1; 32]);
        let mut report = end.report(false, false);
        report.cursor = through;
        report.held_cursor = Some(HeldCursor::Clean);

        let allow_loss = rt.finalize_read(
            &end,
            (&meta, [2; 32]),
            feed_state.has_follow_up_work(),
            &mut report,
        );
        assert!(allow_loss);
        assert_eq!(
            rt.next_wait(),
            NextWait::From(WaitFrom {
                position: through,
                again: false,
            })
        );
        let expected_cov = Arc::new(ReadCoverage {
            identity: [1; 32],
            cert: [2; 32],
            through,
            head,
        });
        assert_eq!(report.coverage, Some(expected_cov.clone()));
        assert_eq!(rt.last_collection_read(), Some(&expected_cov));

        // `finalize_read` reads `self.read_short` directly to block a loss list step.
        rt.note_read_short();
        let mut short_report = end.report(false, false);
        short_report.cursor = through;
        short_report.held_cursor = Some(HeldCursor::Clean);
        assert!(!rt.finalize_read(
            &end,
            (&meta, [2; 32]),
            feed_state.has_follow_up_work(),
            &mut short_report,
        ));
        rt.begin_pass();

        // Kept page reuses last coverage, marks `again` when owed hold exists, and blocks loss step.
        rt.note_call_owed();
        let mut kept_report = end.report(true, false);
        kept_report.cursor = through;
        kept_report.held_cursor = Some(HeldCursor::Clean);
        let allow_kept = rt.finalize_read(
            &end,
            (&meta, [2; 32]),
            feed_state.has_follow_up_work(),
            &mut kept_report,
        );
        assert!(!allow_kept);
        assert_eq!(kept_report.coverage, Some(expected_cov));
        assert!(Arc::ptr_eq(
            kept_report.coverage.as_ref().unwrap(),
            rt.last_collection_read().unwrap()
        ));
        assert_eq!(
            rt.next_wait(),
            NextWait::From(WaitFrom {
                position: through,
                again: true,
            })
        );

        // past_effect_writes advances past contiguous writes unless follow-up or parked retry owed.
        rt.record_effect_write(2, 13);
        rt.record_effect_write(2, 14);
        assert_eq!(
            rt.past_effect_writes(through, false, &feed_state, false),
            Position {
                generation: 2,
                seq: 14,
            }
        );
        assert_eq!(
            rt.past_effect_writes(through, true, &feed_state, false),
            through
        );
        assert_eq!(
            rt.past_effect_writes(through, false, &feed_state, true),
            through
        );
        feed_state.insert_parked(1, parked_entry(5, 1, ParkReason::Quota, None));
        assert_eq!(
            rt.past_effect_writes(through, false, &feed_state, false),
            through
        );
    }

    #[tokio::test]
    async fn test_feed_state_cursor_advancement_holds_put_back_floor_and_end_page_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let reload = Arc::new(AtomicBool::new(false));

        let mut feed = FeedState::for_join();
        let held_obs = |seq: u64| HeldEntry {
            since_ms: 1_000,
            receipt: EntryReceipt {
                entry_id: [seq as u8; 16],
                invite_code_hash: None,
                service_key: [9; 32],
                read_at_ms: 1_500,
            },
            accepted_at_ms: 1_200,
            sender: [2; 32],
        };
        for seq in [3_u64, 5, 6, 9] {
            feed.insert_held(seq, held_obs(seq));
        }
        feed.set_retry(
            6,
            RetryEntry {
                reads: 2,
                since_ms: 1_000,
            },
        );
        let mut cursor = base_cursor(4, 4);
        let mut read = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), None);

        // Pass advances cursor to 6, updates time_ms, clears retry/6, prunes held <= 6.
        assert_eq!(
            feed.apply_item_step(
                &mut cursor,
                &entry_item(6, 2_500),
                Step::Pass,
                u64::MAX,
                &mut read,
            )
            .unwrap(),
            None
        );
        assert_eq!(cursor.seq, 6);
        assert_eq!(cursor.time_ms, 2_500);
        assert!(feed.retries().is_empty());
        assert_eq!(feed.held().keys().copied().collect::<Vec<_>>(), vec![9]);

        // Lower seq and lower accepted_at never regress cursor or arm reload.
        let mut noop_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        feed.advance_cursor(&mut cursor, 4, Some(1_200), u64::MAX, &mut noop_tx)
            .unwrap();
        assert_eq!(cursor.seq, 6);
        assert_eq!(cursor.time_ms, 2_500);
        assert!(noop_tx.is_empty());
        drop(noop_tx);
        assert!(!reload.load(Ordering::Acquire));

        // Unblocked Unreadable item advances cursor.seq and cursor.time_ms.
        let mut unreadable_feed = FeedState::for_join();
        let mut unreadable_cursor = cursor;
        let mut unreadable_read = Read::new(Tx::new(NS), None);
        let unreadable = FeedItem::Unreadable {
            seq: 7,
            entry_id: [7; 16],
            sender: [2; 32],
            accepted_at: 2_550,
        };
        assert_eq!(
            unreadable_feed
                .apply_item_step(
                    &mut unreadable_cursor,
                    &unreadable,
                    Step::Pass,
                    u64::MAX,
                    &mut unreadable_read,
                )
                .unwrap(),
            None
        );
        assert_eq!(unreadable_cursor.seq, 7);
        assert_eq!(unreadable_cursor.time_ms, 2_550);

        // Hold blocks at seq 7 and preserves retry/7; passing entry 8 behind block 7 records
        // seen/8 without advancing, and a duplicate pass of already-seen 8 stages nothing.
        let retry_7 = RetryEntry {
            reads: 1,
            since_ms: 1_100,
        };
        let retry_10 = RetryEntry {
            reads: 2,
            since_ms: 1_200,
        };
        feed.set_retry(7, retry_7);
        feed.set_retry(10, retry_10);
        assert_eq!(
            feed.apply_item_step(
                &mut cursor,
                &entry_item(7, 2_600),
                Step::Hold,
                u64::MAX,
                &mut read,
            )
            .unwrap(),
            None
        );
        assert_eq!(read.blocked, Some(7));
        assert_eq!(feed.retries().get(&7), Some(&retry_7));
        assert_eq!(
            feed.apply_item_step(
                &mut cursor,
                &entry_item(8, 2_700),
                Step::Pass,
                u64::MAX,
                &mut read,
            )
            .unwrap(),
            None
        );
        assert_eq!(cursor.seq, 6);
        assert!(feed.seen().contains(&8));
        let mut dup_read = Read::new(Tx::new(NS), Some(7));
        assert_eq!(
            feed.apply_item_step(
                &mut cursor,
                &entry_item(8, 2_700),
                Step::Pass,
                u64::MAX,
                &mut dup_read,
            )
            .unwrap(),
            None
        );
        assert!(dup_read.tx.is_empty());

        // Non-entry behind block does not write seen; Stop halts before seq and keeps retry/10.
        let non_entry = FeedItem::Missed {
            seq: 9,
            entries: 1,
            accepted_from: None,
            accepted_until: None,
        };
        assert_eq!(
            feed.apply_item_step(&mut cursor, &non_entry, Step::Pass, u64::MAX, &mut read)
                .unwrap(),
            None
        );
        assert!(!feed.seen().contains(&9));
        assert_eq!(
            feed.apply_item_step(
                &mut cursor,
                &entry_item(10, 2_800),
                Step::Stop,
                u64::MAX,
                &mut read,
            )
            .unwrap(),
            Some(PageEnd::StoppedBefore(10))
        );
        assert_eq!(feed.retries().get(&7), Some(&retry_7));
        assert_eq!(feed.retries().get(&10), Some(&retry_10));

        // Put-back floor clamps advance_cursor and blocks items above floor.
        let mut floored_cursor = base_cursor(8, 8);
        let mut floored_feed = FeedState::for_join();
        floored_feed.insert_held(9, held_obs(9));
        floored_feed.insert_held(10, held_obs(10));
        floored_feed.insert_held(11, held_obs(11));
        let mut floor_read = Read::new(Tx::new(NS), None);
        floored_feed
            .advance_cursor(&mut floored_cursor, 15, Some(3_000), 10, &mut floor_read.tx)
            .unwrap();
        assert_eq!(floored_cursor.seq, 10);
        assert_eq!(
            floored_feed.held().keys().copied().collect::<Vec<_>>(),
            vec![11]
        );
        floored_feed
            .apply_item_step(
                &mut floored_cursor,
                &entry_item(12, 3_100),
                Step::Pass,
                10,
                &mut floor_read,
            )
            .unwrap();
        assert_eq!(floor_read.blocked, Some(11));
        assert!(floored_feed.seen().contains(&12));

        // Failed commit arms reload and leaves store intact; replay commits seen/8.
        let fault = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )));
        assert_eq!(
            read.tx.commit(&fault).await,
            Err(AppError::Store(StoreError::Unavailable))
        );
        assert!(reload.load(Ordering::Acquire));
        assert!(!reader.exists(&key::seen(8)).await.unwrap());
        reload.store(false, Ordering::Release);

        let mut feed2 = FeedState::for_join();
        let mut cursor2 = base_cursor(6, 6);
        let mut read2 = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), Some(7));
        feed2
            .apply_item_step(
                &mut cursor2,
                &entry_item(8, 2_700),
                Step::Pass,
                u64::MAX,
                &mut read2,
            )
            .unwrap();
        read2.tx.commit(&handle).await.unwrap();
        assert!(reader.exists(&key::seen(8)).await.unwrap());
    }

    #[tokio::test]
    async fn test_stage_end_page_failed_commit_cancellation_reload_and_replay_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let reload = Arc::new(AtomicBool::new(false));
        let protocols = protocols();
        let duty = duty_target(&protocols);

        let initial_cursor = base_cursor(5, 5);
        let held_6 = HeldEntry {
            since_ms: 1_000,
            receipt: EntryReceipt {
                entry_id: [6; 16],
                invite_code_hash: None,
                service_key: [9; 32],
                read_at_ms: 1_500,
            },
            accepted_at_ms: 1_200,
            sender: [2; 32],
        };
        {
            let mut seed = Tx::new(NS);
            seed.put(key::CURSOR, &initial_cursor).unwrap();
            seed.put(key::RESTORE_PAGE, &true).unwrap();
            seed.put(&key::held(6), &held_6).unwrap();
            seed.put(&key::seen(6), &()).unwrap();
            seed.put(&key::seen(12), &()).unwrap();
            seed.put(&key::asked(7), &false).unwrap();
            seed.put(&key::asked(13), &false).unwrap();
            seed.commit(&handle).await.unwrap();
        }

        // Cancelled transaction: dropping a dirty tx arms reload and leaves durable state intact.
        let mut feed = FeedState::load(&reader).await.unwrap();
        assert!(feed.restore_page_owed());
        {
            let mut cancel_feed = feed.clone();
            let mut cancel_cursor = initial_cursor;
            let mut cancelled_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
            cancel_feed
                .advance_cursor(&mut cancel_cursor, 8, None, u64::MAX, &mut cancelled_tx)
                .unwrap();
            drop(cancelled_tx);
            assert!(reload.load(Ordering::Acquire));
            assert_eq!(
                reader.get::<Cursor>(key::CURSOR).await.unwrap(),
                Some(initial_cursor)
            );
            assert!(reader.exists(&key::held(6)).await.unwrap());
            reload.store(false, Ordering::Release);
        }

        // First attempt commits to a failing store: reload arms, durable state stays intact, and
        // in-memory seen/asked/restore_page_owed remain untouched until commit.apply runs.
        let mut cursor = initial_cursor;
        let mut progress = PageProgress::resume(
            Position {
                generation: 2,
                seq: 5,
            },
            None,
            None,
            BTreeMap::from([(
                8,
                KeptAhead {
                    names: vec!["chat".into()],
                    call: true,
                    deny: false,
                },
            )]),
        );
        let mut read = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), None);
        let completion =
            progress.finish(PageEnd::Read { more: false }, 10, read.blocked, |_, _| {});
        feed.advance_cursor(&mut cursor, completion.cursor, None, u64::MAX, &mut read.tx)
            .unwrap();
        feed.stage_restore_page_completion(completion.end, Some((3, Some(9_000))), duty, &mut read)
            .unwrap();
        assert!(read.restore_paged);
        let mut order = ProtocolOrder::default();
        let _commit = feed
            .stage_end_page(cursor, None, &mut order, 20_000, true, &mut read)
            .unwrap();
        let fault = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )));
        assert_eq!(
            read.tx.commit(&fault).await,
            Err(AppError::Store(StoreError::Unavailable))
        );
        assert!(reload.load(Ordering::Acquire));
        assert!(reader.exists(key::RESTORE_PAGE).await.unwrap());
        assert!(reader.exists(&key::held(6)).await.unwrap());
        assert_eq!(
            reader.get::<Cursor>(key::CURSOR).await.unwrap(),
            Some(initial_cursor)
        );
        assert_eq!(feed.seen(), &BTreeSet::from([6, 12]));
        assert_eq!(feed.asked(), &BTreeSet::from([7, 13]));
        assert!(feed.restore_page_owed());
        reload.store(false, Ordering::Release);

        // Reload durable state and replay cleanly -> commits atomically and applies post-commit.
        let mut reloaded_feed = FeedState::load(&reader).await.unwrap();
        let mut reloaded_cursor: Cursor = reader.get(key::CURSOR).await.unwrap().unwrap();
        let mut progress2 = PageProgress::resume(
            Position {
                generation: 2,
                seq: 5,
            },
            None,
            None,
            BTreeMap::new(),
        );
        let mut read2 = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), None);
        let completion2 =
            progress2.finish(PageEnd::Read { more: false }, 10, read2.blocked, |_, _| {});
        reloaded_feed
            .advance_cursor(
                &mut reloaded_cursor,
                completion2.cursor,
                None,
                u64::MAX,
                &mut read2.tx,
            )
            .unwrap();
        reloaded_feed
            .stage_restore_page_completion(
                completion2.end,
                Some((3, Some(9_000))),
                duty,
                &mut read2,
            )
            .unwrap();
        let mut order2 = ProtocolOrder::default();
        let commit2 = reloaded_feed
            .stage_end_page(reloaded_cursor, None, &mut order2, 20_000, true, &mut read2)
            .unwrap();
        read2.tx.commit(&handle).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));
        commit2.apply(&mut reloaded_feed, &mut reloaded_cursor);
        assert!(!reloaded_feed.restore_page_owed());
        assert_eq!(reloaded_feed.seen(), &BTreeSet::from([12]));
        assert_eq!(reloaded_feed.asked(), &BTreeSet::from([13]));
        assert_eq!(reloaded_cursor.seq, 10);
        assert_eq!(reloaded_cursor.deferred_since_ms, Some(0));
        assert!(!reader.exists(key::RESTORE_PAGE).await.unwrap());
        assert!(!reader.exists(&key::held(6)).await.unwrap());
        assert!(!reader.exists(&key::seen(6)).await.unwrap());
        assert!(reader.exists(&key::seen(12)).await.unwrap());
        assert!(!reader.exists(&key::asked(7)).await.unwrap());
        assert!(reader.exists(&key::asked(13)).await.unwrap());
        let reg_duty: KeptDuty = reader.get(&key::duty(1)).await.unwrap().unwrap();
        assert_eq!(reg_duty.to, vec!["tasks".to_string(), "chat".to_string()]);
        assert!(matches!(
            reg_duty.duty,
            Duty::RegisteredElsewhere {
                n: 3,
                at_ms: Some(9_000),
            }
        ));

        // Restart from durable store and replay stage_end_page -> idempotent.
        let mut restarted_feed = FeedState::load(&reader).await.unwrap();
        let mut restarted_cursor: Cursor = reader.get(key::CURSOR).await.unwrap().unwrap();
        let mut read3 = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), None);
        let mut order3 = ProtocolOrder::default();
        let commit3 = restarted_feed
            .stage_end_page(
                restarted_cursor,
                None,
                &mut order3,
                25_000,
                true,
                &mut read3,
            )
            .unwrap();
        assert_eq!(commit3.next_cursor, reloaded_cursor);
        assert!(!commit3.clear_restore_page_owed);
        read3.tx.commit(&handle).await.unwrap();
        commit3.apply(&mut restarted_feed, &mut restarted_cursor);
        assert_eq!(restarted_feed.seen(), &BTreeSet::from([12]));
        assert_eq!(restarted_feed.asked(), &BTreeSet::from([13]));

        // Remaining stage_end_page, stage_restore_page_completion, and stage_restore_cursor_check
        // branches.
        let settled_feed = FeedState::for_join();
        let mut owed_feed = FeedState::for_join();
        owed_feed.set_restore_page_owed(true);
        let mut b_order = ProtocolOrder::default();
        let mut b_read = Read::new(Tx::new(NS), None);

        let c_eq = settled_feed
            .stage_end_page(
                base_cursor(5, 5),
                None,
                &mut b_order,
                40_000,
                false,
                &mut b_read,
            )
            .unwrap();
        assert_eq!(c_eq.next_cursor.deferred_since_ms, None);

        let c_new_defer = settled_feed
            .stage_end_page(
                base_cursor(8, 5),
                None,
                &mut b_order,
                50_000,
                false,
                &mut b_read,
            )
            .unwrap();
        assert_eq!(c_new_defer.next_cursor.deferred_since_ms, Some(50_000));

        let c_keep_defer = settled_feed
            .stage_end_page(
                c_new_defer.next_cursor,
                None,
                &mut b_order,
                99_000,
                false,
                &mut b_read,
            )
            .unwrap();
        assert_eq!(c_keep_defer.next_cursor.deferred_since_ms, Some(50_000));

        let mut checked_read = Read::new(Tx::new(NS), None);
        checked_read.restore_checked = true;
        let c_owed = owed_feed
            .stage_end_page(
                c_new_defer.next_cursor,
                None,
                &mut b_order,
                99_000,
                true,
                &mut checked_read,
            )
            .unwrap();
        assert_eq!(c_owed.next_cursor.deferred_since_ms, Some(50_000));
        assert!(!c_owed.clear_restore_page_owed);

        let c_checked = settled_feed
            .stage_end_page(
                c_new_defer.next_cursor,
                None,
                &mut b_order,
                99_000,
                true,
                &mut checked_read,
            )
            .unwrap();
        assert_eq!(c_checked.next_cursor.deferred_since_ms, Some(0));
        assert!(!c_checked.clear_restore_page_owed);

        let mut more_read = Read::new(Tx::new(NS), None);
        owed_feed
            .stage_restore_page_completion(
                PageEnd::Read { more: true },
                Some((1, None)),
                duty,
                &mut more_read,
            )
            .unwrap();
        assert!(more_read.tx.is_empty());
        assert!(!more_read.restore_paged);

        let mut not_owed_read = Read::new(Tx::new(NS), None);
        settled_feed
            .stage_restore_page_completion(
                PageEnd::Read { more: false },
                Some((1, None)),
                duty,
                &mut not_owed_read,
            )
            .unwrap();
        assert!(not_owed_read.tx.is_empty());
        assert!(!not_owed_read.restore_paged);

        let check_unsettled = RestoreCursor {
            generation: 2,
            seq: 5,
            restored_at_ms: 1_000,
            verdict: None,
        };
        let check_settled = RestoreCursor {
            verdict: Some(HeldCursor::Clean),
            ..check_unsettled
        };

        let mut cur_none = c_new_defer.next_cursor;
        let mut tx_none = Tx::new_with_reload(NS, Arc::clone(&reload));
        settled_feed
            .stage_restore_cursor_check(&mut cur_none, check_unsettled, &mut tx_none)
            .unwrap();
        assert_eq!(cur_none.deferred_since_ms, Some(50_000));
        drop(tx_none);
        assert!(!reload.load(Ordering::Acquire));

        let mut cur_owed = c_new_defer.next_cursor;
        let mut tx_owed = Tx::new_with_reload(NS, Arc::clone(&reload));
        owed_feed
            .stage_restore_cursor_check(&mut cur_owed, check_settled, &mut tx_owed)
            .unwrap();
        assert_eq!(cur_owed.deferred_since_ms, Some(50_000));
        drop(tx_owed);
        assert!(!reload.load(Ordering::Acquire));

        let mut cur_ready = c_new_defer.next_cursor;
        let mut tx_ready = Tx::new_with_reload(NS, Arc::clone(&reload));
        settled_feed
            .stage_restore_cursor_check(&mut cur_ready, check_settled, &mut tx_ready)
            .unwrap();
        assert_eq!(cur_ready.deferred_since_ms, Some(0));
        drop(tx_ready);
        assert!(reload.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn test_feed_state_stage_parked_round_pending_effect_kept_gone_and_newly_due_awaited() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let reload = Arc::new(AtomicBool::new(false));
        let mut state = FeedState::for_join();

        // Unchanged parked round stages nothing.
        let mut noop_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        assert!(
            !state
                .stage_parked_round(ParkedRound::default(), &mut noop_tx)
                .unwrap()
        );
        assert!(noop_tx.is_empty());

        // Failed commit of updated parked round arms reload and leaves durable store untouched.
        let next_round = ParkedRound { next: 5, number: 2 };
        let mut fail_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        assert!(state.stage_parked_round(next_round, &mut fail_tx).unwrap());
        let fault = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )));
        assert_eq!(
            fail_tx.commit(&fault).await,
            Err(AppError::Store(StoreError::Unavailable))
        );
        assert!(reload.load(Ordering::Acquire));
        assert_eq!(
            reader.get::<ParkedRound>(key::PARKED_NEXT).await.unwrap(),
            None
        );
        reload.store(false, Ordering::Release);

        // Reload and stage cleanly together with a pending effect, cursor, and kept_gone.
        let mut reloaded = FeedState::load(&reader).await.unwrap();
        let mut tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        assert!(reloaded.stage_parked_round(next_round, &mut tx).unwrap());
        let cursor = base_cursor(9, 9);
        let pending = PendingEffect {
            body: b"{}".to_vec(),
            seq: 10,
            sender: [4; 32],
            msg_id: "00000000-0000-4000-8000-000000000099".into(),
            hash: [8; 32],
            accepted_at_ms: 1_500,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: Some(10),
            past_held: false,
            generation: 2,
            stored: None,
            deadlines: Vec::new(),
            kept_ms: 2_000,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [1; 16],
                    invite_code_hash: None,
                    service_key: [9; 32],
                    read_at_ms: 2_000,
                },
                cert: dummy_doc(),
                plaintext: Vec::new(),
            },
        };
        reloaded
            .stage_pending_effect(pending.clone(), &cursor, &mut tx)
            .unwrap();
        let owed_key = key::owed(2, 15);
        let mut kept = vec![Kept {
            generation: 2,
            seq: 15,
            names: vec!["tasks".into()],
            call: true,
            held_gap: None,
            deny: false,
        }];
        reloaded
            .stage_kept_gone(&owed_key, (2, 15), true, false, &mut kept, &mut tx)
            .unwrap();
        assert!(kept.is_empty());
        assert!(reloaded.asked().contains(&15));
        tx.commit(&handle).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));
        assert_eq!(
            reader.get::<ParkedRound>(key::PARKED_NEXT).await.unwrap(),
            Some(next_round)
        );
        assert_eq!(
            reader
                .get::<PendingEffect>(key::PENDING_EFFECT)
                .await
                .unwrap(),
            Some(pending)
        );
        assert_eq!(
            reader.get::<Cursor>(key::CURSOR).await.unwrap(),
            Some(cursor)
        );
        assert_eq!(
            reader.get::<bool>(&key::asked(15)).await.unwrap(),
            Some(false)
        );

        // newly_due_awaited filters out due_at_start and admission_declined and respects limit.
        for (id, epoch) in [(1, 2), (2, 2), (3, 2), (4, 3), (5, 2)] {
            reloaded.insert_parked(
                id,
                parked_entry(
                    10 + id,
                    1,
                    ParkReason::AwaitingKey { data_epoch: epoch },
                    Some(1),
                ),
            );
        }
        let due_at_start = vec![1];
        let declined = BTreeSet::from([3]);
        assert_eq!(
            reloaded.newly_due_awaited(|epoch| epoch == 3, 2, &due_at_start, &declined, 2),
            vec![2, 5]
        );
        assert_eq!(
            reloaded.newly_due_awaited(|epoch| epoch == 3, 2, &due_at_start, &declined, 1),
            vec![2]
        );
    }

    #[tokio::test]
    async fn test_stage_asked_arms_reload_on_uncommitted_drop_and_failed_save() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;

        let memory = Arc::new(MemoryStore::new());
        let fault_handle = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )) as Arc<dyn StateStore>);
        let mut session = StoreSession::new(fault_handle, NS.to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [3; EPOCH_LEN],
        };

        // 1. Uncommitted drop arms reload and leaves durable store untouched.
        let mut feed = FeedState::for_join();
        {
            let mut tx = session.tx();
            assert!(feed.stage_asked(11, false, &mut tx).unwrap());
            assert!(feed.asked().contains(&11));
        }
        assert!(session.needs_reload());
        assert_eq!(
            session.reader().get::<bool>(&key::asked(11)).await.unwrap(),
            None
        );

        // 2. Reload clears in-memory asked; failed CommitWriter commit leaves store clean and
        // arms reload.
        session.clear_reloaded();
        let mut feed = FeedState::load(&session.reader()).await.unwrap();
        assert!(!feed.asked().contains(&11));
        let mut tx = session.tx();
        assert!(feed.stage_asked(11, false, &mut tx).unwrap());
        let err = session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert_eq!(
            session.reader().get::<bool>(&key::asked(11)).await.unwrap(),
            None
        );

        // 3. Reload + replay persists asked/<seq> = false; a duplicate non-missed call writes
        // nothing and leaves reload unarmed, while a missed upgrade persists `true` and returns
        // Ok(false).
        session.clear_reloaded();
        let mut feed = FeedState::load(&session.reader()).await.unwrap();
        assert!(!feed.asked().contains(&11));
        let mut tx = session.tx();
        assert!(feed.stage_asked(11, false, &mut tx).unwrap());
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap();
        assert!(!session.needs_reload());
        assert_eq!(
            session.reader().get::<bool>(&key::asked(11)).await.unwrap(),
            Some(false)
        );

        let mut reloaded = FeedState::load(&session.reader()).await.unwrap();
        assert!(reloaded.asked().contains(&11));
        {
            let mut dup_tx = session.tx();
            assert!(!reloaded.stage_asked(11, false, &mut dup_tx).unwrap());
            assert!(dup_tx.is_empty());
        }
        assert!(!session.needs_reload());

        let mut upgrade_tx = session.tx();
        assert!(!reloaded.stage_asked(11, true, &mut upgrade_tx).unwrap());
        assert!(!upgrade_tx.is_empty());
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(upgrade_tx)
            .await
            .unwrap();
        assert_eq!(
            session.reader().get::<bool>(&key::asked(11)).await.unwrap(),
            Some(true)
        );
    }

    #[test]
    fn test_feed_runtime_scopes_reopen_cap_and_deferred_page_follow_up() {
        let mut rt = FeedRuntime::default();
        // Outside a read, failures do not accumulate or exhaust the cap.
        rt.note_reopen_failure();
        assert!(!rt.reopen_exhausted());

        rt.begin_read();
        rt.begin_pass();
        assert_eq!(rt.reads_begun(), 1);
        assert!(!rt.is_read_short());
        rt.note_read_short();
        assert!(rt.is_read_short());
        rt.note_reopen_failure();
        assert!(!rt.reopen_exhausted());

        // A provider retry pass resets read_short and next_wait, bumps reads_begun, and keeps
        // reopen_failures.
        rt.set_next_wait(NextWait::Later);
        rt.begin_pass();
        assert_eq!(rt.next_wait(), NextWait::Cursor);
        assert_eq!(rt.reads_begun(), 2);
        assert!(!rt.is_read_short());
        assert!(!rt.reopen_exhausted());
        rt.note_reopen_failure();
        assert!(rt.reopen_exhausted());

        rt.end_read();
        assert!(!rt.reopen_exhausted());

        // Deferred page follow-up flags are consumed once and cleared on fresh page entry.
        rt.note_page_epoch_rose();
        rt.note_page_renewal_due();
        assert_eq!(rt.take_page_follow_up(), (true, true));
        assert_eq!(rt.take_page_follow_up(), (false, false));

        rt.note_page_epoch_rose();
        rt.note_page_renewal_due();
        rt.reset_page_follow_up();
        assert_eq!(rt.take_page_follow_up(), (false, false));
    }

    #[test]
    fn test_advance_cursor_prefix_prune_handles_u64_max_and_tx_limit_atomicity() {
        use crate::app::protocol::EntryReceipt;

        let make_held = |seq: u64| HeldEntry {
            since_ms: seq,
            receipt: EntryReceipt {
                entry_id: [1; 16],
                invite_code_hash: None,
                service_key: [2; 32],
                read_at_ms: 100,
            },
            accepted_at_ms: 100,
            sender: [3; 32],
        };

        let mut feed = FeedState::for_join();
        for seq in [1u64, 2, 5, 10, u64::MAX] {
            feed.held.insert(seq, make_held(seq));
            feed.seen.insert(seq);
            feed.asked.insert(seq);
        }
        let mut cursor = Cursor {
            generation: 1,
            seq: 0,
            time_ms: 0,
            ..Cursor::default()
        };

        // 1. Prefix prune to seq = 2 removes {1, 2} and keeps {5, 10, u64::MAX}.
        let mut tx = Tx::new(NS);
        feed.advance_cursor(&mut cursor, 2, Some(200), u64::MAX, &mut tx)
            .unwrap();
        assert_eq!(cursor.seq, 2);
        assert_eq!(cursor.time_ms, 200);
        assert_eq!(
            feed.held.keys().copied().collect::<Vec<_>>(),
            vec![5, 10, u64::MAX]
        );
        assert!(!tx.is_empty());

        // 2. When `tx.delete` hits MAX_BATCH_BYTES mid-prune (first delete fits, second overflows),
        // neither `cursor` nor `held` mutates.
        let mut nearly_full = Tx::new(NS);
        let one_delete = NS.len() + key::held(5).len();
        let max_val = usize::try_from(crate::store::MAX_VALUE_BYTES).unwrap();
        nearly_full.put_raw("pad1", vec![0u8; max_val]).unwrap();
        let remaining =
            usize::try_from(crate::store::MAX_BATCH_BYTES - nearly_full.size()).unwrap();
        let pad2_len = remaining - (NS.len() + "pad2".len()) - one_delete - 4;
        nearly_full.put_raw("pad2", vec![0u8; pad2_len]).unwrap();
        let err = feed
            .advance_cursor(&mut cursor, 10, Some(500), u64::MAX, &mut nearly_full)
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Store(StoreError::TooLarge { cap, .. })
                if cap == crate::store::MAX_BATCH_BYTES
        ));
        assert_eq!(cursor.seq, 2);
        assert_eq!(cursor.time_ms, 200);
        assert_eq!(
            feed.held.keys().copied().collect::<Vec<_>>(),
            vec![5, 10, u64::MAX]
        );

        // 3. Advancing to `u64::MAX` drains cleanly without overflow, and `EndPageCommit::apply`
        // drains `seen` and `asked` at `u64::MAX` without overflow.
        let mut drain_tx = Tx::new(NS);
        feed.advance_cursor(&mut cursor, u64::MAX, Some(900), u64::MAX, &mut drain_tx)
            .unwrap();
        assert_eq!(cursor.seq, u64::MAX);
        assert!(feed.held.is_empty());

        EndPageCommit {
            next_cursor: Cursor {
                generation: 1,
                seq: 2,
                time_ms: 200,
                ..Cursor::default()
            },
            clear_restore_page_owed: false,
        }
        .apply(&mut feed, &mut cursor);
        assert_eq!(
            feed.seen.iter().copied().collect::<Vec<_>>(),
            vec![5, 10, u64::MAX]
        );
        assert_eq!(
            feed.asked.iter().copied().collect::<Vec<_>>(),
            vec![5, 10, u64::MAX]
        );

        EndPageCommit {
            next_cursor: Cursor {
                generation: 1,
                seq: u64::MAX,
                time_ms: 900,
                ..Cursor::default()
            },
            clear_restore_page_owed: false,
        }
        .apply(&mut feed, &mut cursor);
        assert!(feed.seen.is_empty());
        assert!(feed.asked.is_empty());
    }

    #[test]
    fn test_feed_state_waiting_senders_preserves_seen_seqs_parked_filter_and_self_exclusion() {
        use crate::app::protocol::EntryReceipt;

        let own = [1; 32];
        let alice = [2; 32];
        let bob = [3; 32];
        let carol = [4; 32];
        let mut feed = FeedState::for_join();
        let receipt = EntryReceipt {
            entry_id: [1; 16],
            invite_code_hash: None,
            service_key: [2; 32],
            read_at_ms: 100,
        };
        let entry = |sender| HeldEntry {
            since_ms: 100,
            receipt,
            accepted_at_ms: 90,
            sender,
        };
        feed.held.insert(10, entry(alice));
        feed.held.insert(11, entry(bob));
        feed.held.insert(12, entry(own));
        feed.seen.insert(11);
        let parked = |sender, reason| ParkedEntry {
            receipt,
            seq: 10,
            generation: 1,
            sender,
            cert: SignedDoc {
                body: String::new(),
                sig: String::new(),
            },
            accepted_at_ms: 90,
            plaintext: Vec::new(),
            reason,
            round: 0,
            released: false,
            keys_at: None,
        };
        feed.parked
            .insert(1, parked(alice, ParkReason::Unverifiable));
        feed.parked
            .insert(2, parked(carol, ParkReason::Unverifiable));
        feed.parked
            .insert(3, parked(bob, ParkReason::AwaitingAdmission));
        feed.parked.insert(4, parked(own, ParkReason::Unverifiable));

        let waiting = feed.waiting_senders(&own);
        // Every held seq (including seen seq 11 and own seq 12) stays tracked for entry_met.
        assert_eq!(waiting.held_seqs, vec![10, 11, 12]);
        // Only ParkReason::Unverifiable parked entries are marked for stored_met/set_turn.
        assert_eq!(waiting.unverifiable_parked_ids, vec![1, 2, 4]);
        // Unseen held alice + unverifiable parked alice/carol, deduplicated, excluding seen bob
        // and own identity.
        assert_eq!(waiting.senders, BTreeSet::from([alice, carol]));
    }
}
