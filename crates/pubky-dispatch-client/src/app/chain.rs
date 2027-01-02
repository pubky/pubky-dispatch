//! The app's view of its service's chain (Dispatch spec 8.3, 10.1; Dispatch wire 6.6, 6.7,
//! 7.4.4): the core's [`Verifier`] driven page by page, the newest head seen, checkpoints,
//! and the decision when the stubs from the app's position are missing.
//!
//! - Every stub of a feed page must extend the verified chain, batches complete, stamps
//!   never going back and no batch ID repeated within 30 days; every head seen must match
//!   the chain, and a read that reaches the end of the feed must reach every head seen.
//! - A stub at or before the verified position is a re-read (after a crash, or with the
//!   cursor kept before a held entry): it must match the chain hash verified there, if the
//!   app still keeps it.
//! - A checkpoint beyond the verified position is accepted only once the stubs extend the
//!   chain through it. Without them, their absence is a rollback while the service rule
//!   keeps them: the chain item at the verified position is less than 30 days old, by the
//!   page's own service time, or a page leaves out an item that a head or own-write stub
//!   the app holds names, and that the app knows to be that recent, and the app wasn't
//!   restored and doesn't share its cursor with other devices. Otherwise the app continues
//!   from the checkpoint with its continuity unverified, which is reconcile mode.
//! - The service lets stubs go oldest first, so the ones it keeps run unbroken to the head:
//!   for any app, only the first stub a page shows may fail to link to the verified chain.
//!   A page that breaks the chain any later is a rollback.
//!
//! The view persists as records (`STATE.md`): its small fields in one, each chain hash and
//! each batch ID in its own, written as a difference to what was last saved.

use std::collections::BTreeMap;

use pubky_dispatch_core::chain::{
    ChainEnvelope, ChainError, SignedHead, Stub, TransitionProof, Verifier, VerifierState,
};
use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::ops::BatchRef;
use pubky_dispatch_core::records::DAY_MS;
use serde::{Deserialize, Serialize};

use super::error::AppError;
use super::state::{ChainRecord, HeldMark, Reader, RestorePending, Tx, key, parse_num};
use crate::client::answers::{FeedItem, FeedPage};
use crate::error::StoreError;

/// How old the chain item at an app's verified position may be, by the `Dispatch-Server-Time`
/// of the page, while the service still keeps the stubs after it: 30 days, with no margin,
/// since the service dates no page before the time it dropped a stub by, and no clock but
/// its own takes part (Dispatch wire 7.4.4).
pub const STUBS_KEPT_FOR_MS: u64 = 30 * DAY_MS;

/// The most held heads and own-write stubs the view keeps beyond its verified position.
pub const HELD_MARKS: usize = 256;

/// How many chain hashes behind the cursor the view keeps before it forgets them: they are
/// forgotten in one step, so the store isn't rewritten on every read.
pub(crate) const HASHES_BEHIND: usize = 64;

/// A chain view as plain data: its record, chain hashes and batch IDs.
pub(crate) type ChainExport = (ChainRecord, Vec<(u64, [u8; 32])>, Vec<([u8; 16], u64)>);

/// The app's view of the chain.
#[derive(Clone, Debug)]
pub(crate) struct ChainView {
    verifier: Verifier,
    /// The highest authenticated feed position scanned, including items outside the
    /// chain. Only stored-position validation uses it, never delivery or acknowledgment.
    pub(crate) read_through: (u64, u64),
    /// The verifier's state as last saved, to write only what changed.
    saved: VerifierState,
    pub(crate) newest: Option<SignedHead>,
    /// The latest service time the newest head is known to have been one at: any item after
    /// it was written later.
    newest_at: Option<u64>,
    /// Continuity since `.0` is unverified: the app continued from the checkpoint at `.1`.
    pub(crate) gap: Option<(u64, u64)>,
    /// The checkpoint of the last such gap, 0 before any, also once the gap is over:
    /// nothing links an item before it to the chain the app verified.
    pub(crate) unlinked_through: u64,
    held: BTreeMap<u64, HeldMark>,
    /// Since the last page, an own-write proof named an item the verified chain covers.
    answered_behind: bool,
    pub(crate) restore: Option<RestorePending>,
}

/// The last chain item a look ahead of the walk verified ([`ChainView::look_page`]).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct LookedTo {
    generation: u64,
    seq: u64,
    #[serde(with = "serde_b64")]
    chain_hash: [u8; 32],
    /// When it was written; none right after a checkpoint.
    server_time: Option<u64>,
}

/// What reading one page did to the view.
#[derive(Clone, Debug, Default)]
pub(crate) struct PageCheck {
    /// The verified envelope of each stub the page carried, by `seq`, re-reads included, but
    /// none from before the checkpoint of a gap: the app takes nothing of those items.
    pub(crate) envelopes: BTreeMap<u64, ChainEnvelope>,
    /// Continuity became unverified on this page.
    pub(crate) gap: Option<(u64, u64)>,
}

fn rollback(error: ChainError) -> AppError {
    AppError::Alarm(super::error::Alarm::Rollback {
        reason: error.to_string(),
    })
}

/// Whether the service still keeps the stub of an item written at `at` for an app whose
/// cursor is before it, at the service time `page_ms` ([`STUBS_KEPT_FOR_MS`]).
fn kept_at(at: u64, page_ms: u64) -> bool {
    page_ms.saturating_sub(at) < STUBS_KEPT_FOR_MS
}

impl ChainView {
    /// A view anchored at `seq`, whose chain hash is `chain_hash`: a new app's anchor, just
    /// before the batch that registered its first receive key (Dispatch spec 8.3), taken
    /// from the transition proof the service signed for that batch.
    pub(crate) fn anchored(generation: u64, seq: u64, chain_hash: [u8; 32]) -> Self {
        let mut at = BTreeMap::new();
        at.insert(seq, chain_hash);
        let state = VerifierState {
            generation,
            last_seq: seq,
            last_hash: chain_hash,
            at,
            pruned_seq: seq,
            ..VerifierState::default()
        };
        Self {
            verifier: Verifier::from_state(state),
            read_through: (generation, seq),
            saved: VerifierState::default(),
            newest: None,
            newest_at: None,
            gap: None,
            unlinked_through: 0,
            held: BTreeMap::new(),
            answered_behind: false,
            restore: None,
        }
    }

    /// A view of a sequence from its first item, after 32 zero bytes, for an app that follows
    /// `generation`: its stubs are checked from the generation the sequence starts at, which
    /// `recovery_from` gives, since a key change in place or a move after the start keeps the
    /// earlier generations' stubs in it (Dispatch wire 6.6).
    pub(crate) fn sequence_start(generation: u64, recovery_from: Option<u64>) -> Self {
        let mut view = Self::anchored(generation, 0, pubky_dispatch_core::chain::ZERO_HASH);
        view.verifier = Verifier::new(pubky_dispatch_core::chain::sequence_start(recovery_from));
        view
    }

    /// A view following `generation` from its first item.
    #[cfg(test)]
    pub(crate) fn from_start(generation: u64) -> Self {
        let mut view = Self::anchored(generation, 0, pubky_dispatch_core::chain::ZERO_HASH);
        view.verifier = Verifier::new(generation);
        view
    }

    /// The last verified `seq`.
    pub(crate) fn verified_seq(&self) -> u64 {
        self.verifier.last().0
    }

    /// The verified chain hash at `seq`, while the view keeps it.
    pub(crate) fn hash_at(&self, seq: u64) -> Option<[u8; 32]> {
        self.verifier.chain_hash_at(seq)
    }

    /// Whether the verified chain holds a batch with this ID within its 30-day window
    /// (Dispatch spec 13.5): the service applied it.
    pub(crate) fn holds_batch(&self, id: &[u8; 16]) -> bool {
        self.verifier.holds_batch(id)
    }

    /// Forget the chain hashes behind `seq`, once more than [`HASHES_BEHIND`] of them are
    /// kept. The app never reads behind its cursor again, so nothing compares a stub there;
    /// heads and checkpoints at or behind the new floor are no longer compared, as behind
    /// a checkpoint (Dispatch wire 7.4.4). The tip's hash is always kept. Returns whether
    /// anything was forgotten.
    pub(crate) fn forget_behind(&mut self, seq: u64) -> bool {
        let mut state = self.verifier.state();
        let floor = seq.min(state.last_seq);
        if floor <= state.pruned_seq || state.at.range(..floor).count() <= HASHES_BEHIND {
            return false;
        }
        state.at = state.at.split_off(&floor);
        state.pruned_seq = floor;
        self.verifier = Verifier::from_state(state);
        true
    }

    /// The app follows a cooperative move or a key change in place (Dispatch spec 12.5, Dispatch
    /// wire 7.4.4): the chain, its hashes and batch IDs go on under the next generation, and
    /// checkpoints are compared only with those accepted from the next service.
    pub(crate) fn switch_service(&mut self) {
        self.verifier.switch_service();
    }

    /// The head and own-write proofs of an answer of the own Dispatch, stamped `at`: they
    /// must agree with the verified chain, and those beyond it are held until the stubs
    /// reach them (Dispatch spec 10.1; wire 7.4.4).
    pub(crate) fn observe_answer(
        &mut self,
        head: SignedHead,
        proofs: &[TransitionProof],
        at: Option<u64>,
    ) -> Result<(), AppError> {
        for proof in proofs {
            let envelope = proof.envelope();
            self.answered_behind |= envelope.seq <= self.verified_seq();
            let written = Some(envelope.server_time);
            self.hold(envelope.seq, proof.body().chain.chain_hash, written)?;
        }
        self.observe_head(head, at)
    }

    /// A head from an answer stamped `at`. The answer's time says nothing about when the
    /// head's item was written, which may be long before; what the app knows is that it was
    /// written after an earlier head was the newest, and no earlier than its own writes
    /// before it.
    fn observe_head(&mut self, head: SignedHead, at: Option<u64>) -> Result<(), AppError> {
        self.verifier.head(head).map_err(rollback)?;
        let newest = self.newest.map(|newest| newest.seq);
        let after_newest = self
            .newest_at
            .filter(|_| newest.is_some_and(|newest| newest < head.seq));
        self.hold(head.seq, head.chain_hash, after_newest)?;
        if newest.is_none_or(|newest| newest < head.seq) {
            self.newest = Some(head);
        }
        if newest.is_none_or(|newest| newest <= head.seq) {
            self.newest_at = self.newest_at.max(at);
        }
        Ok(())
    }

    /// Hold the item a head or own-write stub names, written at `since` or later if the app
    /// knows; one the verified chain covers must match it there, and isn't kept. Service time never goes back along
    /// the chain, so what is known of one item holds for every later one, whichever the app
    /// saw first.
    fn hold(
        &mut self,
        seq: u64,
        chain_hash: [u8; 32],
        since_named: Option<u64>,
    ) -> Result<(), AppError> {
        if seq <= self.verified_seq() {
            if self.hash_at(seq).is_some_and(|hash| hash != chain_hash) {
                return Err(rollback(ChainError::Head { seq }));
            }
            return Ok(());
        }
        let mark = self.held.entry(seq).or_insert(HeldMark {
            chain_hash,
            since: None,
        });
        if mark.chain_hash != chain_hash {
            return Err(rollback(ChainError::Head { seq }));
        }
        let since = self.held.range(..=seq).filter_map(|(_, m)| m.since);
        let since = since.chain(since_named).max();
        for (_, mark) in self.held.range_mut(seq..) {
            mark.since = mark.since.max(since);
        }
        while self.held.len() > HELD_MARKS {
            self.held.pop_first();
        }
        Ok(())
    }

    /// Whether a head or own-write proof may contradict the last page taken, read through
    /// `through`. The verified chain has every chain item such a page covers, so none is held
    /// for one; at [`HELD_MARKS`] the earliest may have gone, so that counts too. A proof the
    /// chain covers counts whatever hash it names, since not every position has one to compare:
    /// a write made since the page came lies past it, and one from before, sent again, costs
    /// one more page.
    pub(crate) fn may_contradict(&self, through: u64) -> bool {
        self.answered_behind
            || self.held.len() >= HELD_MARKS
            || self.held.range(..=through).next().is_some()
    }

    /// Check one feed page, read after the position `after` (Dispatch wire 7.4.4).
    /// `multi_device` says whether other devices share the cursor.
    ///
    /// # Errors
    ///
    /// [`AppError::Alarm`] with a rollback: the service rolled back or forked, or signed a
    /// page that contradicts itself.
    pub(crate) fn feed_page(
        &mut self,
        page: &FeedPage,
        after: u64,
        multi_device: bool,
    ) -> Result<PageCheck, AppError> {
        let position = self.verified_seq();
        if let Some(newest) = &self.newest
            && page.head.seq < newest.seq
        {
            return Err(rollback(ChainError::Head { seq: page.head.seq }));
        }
        let stubs: Vec<&Stub> = page
            .items
            .iter()
            .filter_map(|item| match item {
                FeedItem::Chain(chain) => Some(&chain.stub),
                FeedItem::Stub { stub, .. } => Some(stub),
                _ => None,
            })
            .collect();
        // Another device may have moved a shared cursor past a stub, and a restored app's
        // may be past it, which then went honestly.
        let kept_for_app = !multi_device && self.restore.is_none();
        self.check_held(page, after, kept_for_app)?;
        let mut trial = self.verifier.clone();
        if let Some(checkpoint) = page.checkpoint {
            trial.checkpoint(checkpoint).map_err(rollback)?;
        }
        let mut check = PageCheck::default();
        let mut broken = None;
        for (index, stub) in stubs.iter().enumerate() {
            match push_onto(&mut trial, stub) {
                // Read again from before the checkpoint of a gap: only the stub's own hash
                // is checked, and what the app holds since, a listing and the deny list, is
                // newer (Dispatch spec 8.3).
                Ok(envelope)
                    if envelope.seq <= self.unlinked_through
                        && trial.chain_hash_at(envelope.seq).is_none() => {}
                Ok(envelope) => {
                    check.envelopes.insert(envelope.seq, envelope);
                }
                Err(error) => {
                    broken = Some((index, error));
                    break;
                }
            }
        }
        let unreached = page
            .checkpoint
            .filter(|cp| cp.seq > position && trial.last().0 < cp.seq);
        match unreached {
            None => {
                if let Some((_, error)) = broken {
                    return Err(rollback(error));
                }
                self.verifier = trial;
            }
            // The stubs so far extend the chain and more follow before the checkpoint.
            Some(cp) if broken.is_none() && page.more && page.scanned_through < cp.seq => {
                self.verifier = trial;
            }
            Some(cp) => {
                // Stubs go oldest first: any that are gone lie between the verified position
                // and the first one shown (Dispatch spec 8.3).
                let oldest_gone = match broken {
                    None => stubs.is_empty(),
                    Some((index, ChainError::Link { seq })) => index == 0 && seq > position,
                    Some(_) => false,
                };
                if !oldest_gone || (kept_for_app && self.stubs_kept(page.server_time_ms)) {
                    let checkpoint = ChainError::Checkpoint { seq: cp.seq };
                    return Err(rollback(broken.map_or(checkpoint, |(_, error)| error)));
                }
                // Continue from the checkpoint, continuity unverified: reconcile mode.
                let mut from = Verifier::from_checkpoint(&cp);
                for head in self.verifier.state().pending_heads {
                    // The stubs after the checkpoint still have to reach the heads there.
                    from.head(head).map_err(rollback)?;
                }
                check.envelopes.clear();
                for stub in &stubs {
                    let envelope = stub.open().map_err(rollback)?;
                    if envelope.seq > cp.seq {
                        let envelope = from.push(stub).map_err(rollback)?;
                        check.envelopes.insert(envelope.seq, envelope);
                    }
                }
                self.verifier = from;
                self.gap = Some((position, cp.seq));
                self.unlinked_through = cp.seq;
                check.gap = self.gap;
            }
        }
        let verified = self.verified_seq();
        // Continued from a checkpoint, a later page may still have to show an item behind it.
        self.held
            .retain(|seq, _| *seq > verified || *seq > page.scanned_through);
        self.answered_behind = false;
        self.observe_head(page.head, Some(page.server_time_ms))?;
        if !page.more {
            self.verifier.end_of_feed().map_err(rollback)?;
            // Read to its end after a cursor move of its own: from here on the service keeps
            // the stubs for the restored app too. Not before, since those it dropped behind
            // the earlier cursor may take more than one page to pass.
            if self.restore == Some(RestorePending::Read) {
                self.restore = None;
            }
        }
        if page.scanned_through >= self.read_through.1 {
            self.read_through = (page.head.generation, page.scanned_through);
        }
        Ok(check)
    }

    /// Check a page that a look ahead of the walk read after `after`, as [`Self::feed_page`]
    /// would, on a copy that goes on from `from`, the last item the look verified, once that is
    /// past this view's and the page is past it: a look that begins again at an earlier position
    /// is checked against what the walk verified there. The view itself takes the page's head
    /// only, as from any other answer: were it to go on with the look, a checkpoint moved past an
    /// item no walk has handed over yet would no longer show as a gap (Dispatch spec 8.3).
    /// Returns the last item verified now too.
    ///
    /// Of the pages before it a copy holds no more than `from`, not their batch IDs or the heads
    /// beyond them: the walk checks the same items against those when it comes to them, and the
    /// look acts only on a certificate that the signed `identity.json` lists.
    pub(crate) fn look_page(
        &mut self,
        page: &FeedPage,
        after: u64,
        from: Option<LookedTo>,
        multi_device: bool,
    ) -> Result<(PageCheck, LookedTo), AppError> {
        let past = |from: &LookedTo| from.seq > self.verified_seq() && after >= from.seq;
        let mut view = match from.filter(past) {
            Some(from) => {
                let anchored = Self::anchored(from.generation, from.seq, from.chain_hash);
                let verifier = Verifier::from_state(VerifierState {
                    last_time: from.server_time,
                    ..anchored.verifier.state()
                });
                Self {
                    verifier,
                    newest: self.newest,
                    newest_at: self.newest_at,
                    held: self.held.clone(),
                    restore: self.restore,
                    ..anchored
                }
            }
            None => self.clone(),
        };
        let checked = view.feed_page(page, after, multi_device)?;
        self.observe_head(page.head, Some(page.server_time_ms))?;
        let last = view.verifier.state();
        let last = LookedTo {
            generation: last.generation,
            seq: last.last_seq,
            chain_hash: last.last_hash,
            server_time: last.last_time,
        };
        Ok((checked, last))
    }

    /// Whether the service rule keeps the stubs from the app's position: the chain item
    /// there is less than 30 days old at the page's service time (Dispatch wire 7.4.4). The
    /// caller doesn't ask for an app restored since, or one whose devices share its cursor.
    fn stubs_kept(&self, page_ms: u64) -> bool {
        self.verifier
            .state()
            .last_time
            .is_some_and(|at| kept_at(at, page_ms))
    }

    /// Check a page, read after `after`, against its own head and the items the app holds a
    /// head or own-write stub of (Dispatch wire 7.4.4). A stub or checkpoint at such an item's
    /// `seq` with another chain hash is a rollback, whatever the item's age, and so is a
    /// checkpoint at the page's head that isn't that head. So is a page that covers
    /// the `seq` and leaves the item out, but only of an item the app knows to be less than
    /// 30 days old, and only with `kept_for_app`, for an app the service keeps it for: the
    /// service lets an older one go, however recent the answer that named it.
    fn check_held(&self, page: &FeedPage, after: u64, kept_for_app: bool) -> Result<(), AppError> {
        if let Some(cp) = page.checkpoint
            && (self
                .held
                .get(&cp.seq)
                .is_some_and(|mark| mark.chain_hash != cp.chain_hash)
                || (cp.seq == page.head.seq && cp.chain_hash != page.head.chain_hash))
        {
            return Err(rollback(ChainError::Checkpoint { seq: cp.seq }));
        }
        let shown: BTreeMap<u64, [u8; 32]> = page
            .items
            .iter()
            .filter_map(|item| match item {
                FeedItem::Chain(chain) => Some((chain.seq, chain.stub.chain_hash)),
                FeedItem::Stub { seq, stub } => Some((*seq, stub.chain_hash)),
                _ => None,
            })
            .collect();
        for (&seq, mark) in &self.held {
            if seq <= after || seq > page.scanned_through {
                continue;
            }
            match shown.get(&seq) {
                Some(hash) if *hash != mark.chain_hash => {
                    return Err(rollback(ChainError::Head { seq }));
                }
                None if kept_for_app
                    && mark
                        .since
                        .is_some_and(|since| kept_at(since, page.server_time_ms)) =>
                {
                    return Err(AppError::Alarm(super::error::Alarm::Rollback {
                        reason: format!(
                            "Dispatch wire 7.4.4: the page leaves out the item at seq {seq}, which the service still keeps"
                        ),
                    }));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Write what changed since the last save.
    pub(crate) fn write(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        let state = self.verifier.state();
        tx.put(key::CHAIN, &self.record_of(&state))?;
        for (seq, hash) in &state.at {
            if self.saved.at.get(seq) != Some(hash) {
                tx.put(&key::chain_at(*seq), &b64(hash))?;
            }
        }
        for seq in self.saved.at.keys() {
            if !state.at.contains_key(seq) {
                tx.delete(&key::chain_at(*seq))?;
            }
        }
        for (id, time) in &state.batches {
            if self.saved.batches.get(id) != Some(time) {
                tx.put(&key::chain_batch(id), time)?;
            }
        }
        for id in self.saved.batches.keys() {
            if !state.batches.contains_key(id) {
                tx.delete(&key::chain_batch(id))?;
                tx.delete(&super::list_settlement::placement_key(id))?;
            }
        }
        tx.arm_reload();
        self.saved = state;
        Ok(())
    }

    /// Every record of the view, for a fresh namespace (a restore) or a full rewrite.
    pub(crate) fn write_all(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        tx.delete_prefix("chain/")?;
        self.saved = VerifierState::default();
        self.write(tx)
    }

    fn record_of(&self, state: &VerifierState) -> ChainRecord {
        ChainRecord {
            generation: state.generation,
            read_through: self.read_through,
            last_seq: state.last_seq,
            last_hash: state.last_hash,
            last_time: state.last_time,
            open_batch: state
                .open_batch
                .map(|(batch, seen)| (b64(&batch.id), batch.count, seen)),
            pending_heads: state
                .pending_heads
                .iter()
                .map(SignedHead::to_value)
                .collect(),
            checkpoint_seq: state.checkpoint_seq,
            pruned_seq: state.pruned_seq,
            pending_checkpoint: state.pending_checkpoint.as_ref().map(SignedHead::to_value),
            highest_time: state.highest_time,
            newest: self.newest.as_ref().map(SignedHead::to_value),
            newest_at: self.newest_at,
            gap: self.gap,
            unlinked_through: self.unlinked_through,
            held: self.held.clone(),
            restore: self.restore,
        }
    }

    /// The view as a [`ChainRecord`] with its chain hashes and batch IDs, for a backup.
    pub(crate) fn export(&self) -> ChainExport {
        let state = self.verifier.state();
        (
            self.record_of(&state),
            state.at.iter().map(|(s, h)| (*s, *h)).collect(),
            state.batches.iter().map(|(i, t)| (*i, *t)).collect(),
        )
    }

    /// Rebuild a view from its record, chain hashes and batch IDs.
    pub(crate) fn import(
        record: ChainRecord,
        at: BTreeMap<u64, [u8; 32]>,
        batches: BTreeMap<[u8; 16], u64>,
    ) -> Result<Self, AppError> {
        let corrupt = || AppError::Store(StoreError::Corrupt);
        let head = |value: &serde_json::Value| SignedHead::from_value(value).map_err(|_| corrupt());
        let open_batch = match record.open_batch {
            None => None,
            Some((id, count, seen)) => Some((
                BatchRef {
                    id: unb64_array::<16>(&id).map_err(|_| corrupt())?,
                    count,
                },
                seen,
            )),
        };
        let state = VerifierState {
            generation: record.generation,
            last_seq: record.last_seq,
            last_hash: record.last_hash,
            last_time: record.last_time,
            open_batch,
            batches,
            at,
            pending_heads: record
                .pending_heads
                .iter()
                .map(head)
                .collect::<Result<_, _>>()?,
            checkpoint_seq: record.checkpoint_seq,
            pruned_seq: record.pruned_seq,
            pending_checkpoint: record.pending_checkpoint.as_ref().map(head).transpose()?,
            highest_time: record.highest_time,
        };
        Ok(Self {
            verifier: Verifier::from_state(state.clone()),
            read_through: record.read_through,
            saved: state,
            newest: record.newest.as_ref().map(head).transpose()?,
            newest_at: record.newest_at,
            gap: record.gap,
            unlinked_through: record.unlinked_through,
            held: record.held,
            answered_behind: false,
            restore: record.restore,
        })
    }

    /// Load the view from the store.
    pub(crate) async fn load(reader: &Reader) -> Result<Option<Self>, AppError> {
        let Some(record) = reader.get::<ChainRecord>(key::CHAIN).await? else {
            return Ok(None);
        };
        let corrupt = || AppError::Store(StoreError::Corrupt);
        let mut at = BTreeMap::new();
        for (rest, hash) in reader.scan::<String>("chain/at/").await? {
            at.insert(
                parse_num(&rest)?,
                unb64_array::<32>(&hash).map_err(|_| corrupt())?,
            );
        }
        let mut batches = BTreeMap::new();
        for (rest, time) in reader.scan::<u64>("chain/batch/").await? {
            batches.insert(unb64_array::<16>(&rest).map_err(|_| corrupt())?, time);
        }
        let mut view = Self::import(record, at, batches)?;
        view.saved = view.verifier.state();
        Ok(Some(view))
    }
}

/// Push one stub; a stub at or before the verified position is a re-read and must match
/// the chain hash verified there while the verifier keeps it.
fn push_onto(verifier: &mut Verifier, stub: &Stub) -> Result<ChainEnvelope, ChainError> {
    let envelope = stub.open()?;
    if envelope.seq <= verifier.last().0 {
        return match verifier.chain_hash_at(envelope.seq) {
            Some(known) if known != stub.chain_hash => Err(ChainError::Link { seq: envelope.seq }),
            _ => Ok(envelope),
        };
    }
    verifier.push(stub)
}

impl super::App {
    /// After the cursor's commit: forget the chain hashes behind the cursor, which no read
    /// meets again, so the view's records stay bounded however long the app runs without
    /// checkpoints (Dispatch wire 7.4.4).
    pub(crate) async fn forget_chain_behind_cursor(&mut self) -> Result<(), AppError> {
        let cursor = self.state.cursor;
        let Some(chain) = self.state.chain.as_mut() else {
            return Ok(());
        };
        // A cooperative move continues the sequence, so the cursor's `seq` stays comparable.
        if !chain.forget_behind(cursor.seq) {
            return Ok(());
        }
        let mut tx = self.tx()?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit(tx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{MemoryStore, StoreHandle};
    use ed25519_dalek::SigningKey;
    use pubky_dispatch_core::chain::{ChainTip, ItemType, ZERO_HASH};
    use pubky_dispatch_core::ops::Position;
    use std::sync::Arc;

    const START: u64 = 1_767_225_600_000;
    /// When the pages of a view long [`away`] are read.
    const NOW: u64 = START + 40 * DAY_MS;
    const IDENTITY: [u8; 32] = [7; 32];

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[5; 32])
    }

    /// `n` identity items, one a minute from `START`.
    fn chain(n: u64) -> (Vec<Stub>, Vec<ChainTip>) {
        let mut tip = ChainTip {
            generation: 1,
            seq: 0,
            chain_hash: ZERO_HASH,
        };
        let mut stubs = Vec::new();
        let mut tips = vec![tip];
        for seq in 1..=n {
            let (stub, next) = tip
                .append(
                    seq,
                    START + seq * 60_000,
                    ItemType::Identity,
                    [seq as u8; 32],
                    None,
                )
                .unwrap();
            stubs.push(stub);
            tip = next;
            tips.push(tip);
        }
        (stubs, tips)
    }

    fn head(tip: &ChainTip) -> SignedHead {
        SignedHead::sign(&key(), &IDENTITY, tip)
    }

    fn page(stubs: &[Stub], from: u64, head: SignedHead, more: bool) -> FeedPage {
        let items: Vec<FeedItem> = stubs
            .iter()
            .map(|stub| FeedItem::Stub {
                seq: stub.open().unwrap().seq,
                stub: stub.clone(),
            })
            .collect();
        let last = items.last().map_or(from, FeedItem::seq);
        FeedPage {
            server_time_ms: START,
            service_key: [1; 32],
            items,
            next: Position {
                generation: 1,
                seq: last,
            },
            scanned_through: last,
            more,
            cursor: 0,
            head,
            checkpoint: None,
            freeze: None,
        }
    }

    /// [`page`], read at [`NOW`].
    fn page_now(stubs: &[Stub], from: u64, head: SignedHead, more: bool) -> FeedPage {
        FeedPage {
            server_time_ms: NOW,
            ..page(stubs, from, head, more)
        }
    }

    #[test]
    fn test_chain_view_accepts_a_page_that_extends_it() {
        let (stubs, tips) = chain(4);
        let mut view = ChainView::from_start(1);
        let check = view
            .feed_page(&page(&stubs, 0, head(&tips[4]), false), 0, false)
            .unwrap();
        assert_eq!(check.envelopes.len(), 4);
        assert_eq!(view.verified_seq(), 4);
        // A re-read of the same stubs matches what was verified.
        view.feed_page(&page(&stubs[2..], 2, head(&tips[4]), false), 2, false)
            .unwrap();
    }

    #[test]
    fn test_chain_view_refuses_a_fork() {
        let (stubs, tips) = chain(3);
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs, 0, head(&tips[3]), false), 0, false)
            .unwrap();
        // Another chain of the same length: its stubs don't match the verified hashes.
        let (forked, _) = tips[1]
            .append(2, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let error = view
            .feed_page(&page(&[forked], 1, head(&tips[3]), false), 1, false)
            .unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)));
    }

    #[test]
    fn test_chain_view_look_begun_again_is_checked_against_the_walk() {
        let (stubs, tips) = chain(6);
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..3], 0, head(&tips[6]), true), 0, false)
            .unwrap();
        let ahead = page(&stubs[3..], 3, head(&tips[6]), false);
        let (_, last) = view.look_page(&ahead, 3, None, false).unwrap();
        assert_eq!(last.seq, 6);
        // From the start again, past the last item it verified: another item 2 than the walk's.
        let (forked, _) = tips[1]
            .append(2, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let again = |second: Stub| page(&[stubs[0].clone(), second], 0, head(&tips[6]), true);
        view.look_page(&again(stubs[1].clone()), 0, Some(last), false)
            .unwrap();
        let error = view.look_page(&again(forked), 0, Some(last), false);
        assert!(matches!(error, Err(AppError::Alarm(_))));
    }

    #[test]
    fn test_chain_view_refuses_a_head_older_than_one_seen() {
        let (stubs, tips) = chain(3);
        let mut view = ChainView::from_start(1);
        view.observe_head(head(&tips[3]), None).unwrap();
        let error = view
            .feed_page(&page(&stubs[..1], 0, head(&tips[1]), false), 0, false)
            .unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)));
    }

    #[test]
    fn test_chain_view_may_contradict_a_page_once_marks_went() {
        let bound = HELD_MARKS as u64;
        let (stubs, tips) = chain(2 + bound);
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..2], 0, head(&tips[2]), true), 0, false)
            .unwrap();
        // Items past the page contradict nothing, but past the bound the earliest marks go.
        for tip in &tips[3..=bound as usize + 1] {
            view.observe_head(head(tip), None).unwrap();
        }
        assert!(!view.may_contradict(2) && view.may_contradict(3));
        view.observe_head(head(&tips[bound as usize + 2]), None)
            .unwrap();
        assert!(view.may_contradict(2));
    }

    #[test]
    fn test_chain_view_end_of_feed_must_reach_every_head() {
        let (stubs, tips) = chain(3);
        let mut view = ChainView::from_start(1);
        view.observe_head(head(&tips[3]), None).unwrap();
        // The feed ends at seq 2 though a head at 3 was seen: a rollback.
        let error = view
            .feed_page(&page(&stubs[..2], 0, head(&tips[3]), false), 0, false)
            .unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)));
    }

    #[test]
    fn test_chain_view_gap_behind_a_fresh_checkpoint_is_a_rollback() {
        let (stubs, tips) = chain(6);
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..2], 0, head(&tips[2]), false), 0, false)
            .unwrap();
        // The service shows a checkpoint at 5 and only the stub after it.
        let mut p = page(&stubs[5..], 5, head(&tips[6]), false);
        p.server_time_ms = START + DAY_MS;
        p.checkpoint = Some(head(&tips[5]));
        let error = view.feed_page(&p, 2, false).unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)));
    }

    #[test]
    fn test_chain_view_gap_a_later_page_of_the_look_shows_is_judged_by_its_age() {
        let (stubs, tips) = chain(6);
        let mut view = ChainView::from_start(1);
        let first = page(&stubs[..2], 0, head(&tips[6]), true);
        let (_, last) = view.look_page(&first, 0, None, false).unwrap();
        // The stubs after item 2, the last one of the page before, are gone.
        let mut p = page(&stubs[5..], 5, head(&tips[6]), false);
        p.checkpoint = Some(head(&tips[5]));
        let written = START + 2 * 60_000;
        p.server_time_ms = written + 30 * DAY_MS - 1;
        assert!(view.clone().look_page(&p, 2, Some(last), false).is_err());
        p.server_time_ms = written + 30 * DAY_MS;
        let (check, _) = view.look_page(&p, 2, Some(last), false).unwrap();
        assert_eq!(check.gap, Some((2, 5)));
    }

    #[test]
    fn test_chain_view_gap_behind_an_old_position_is_unverified_continuity() {
        let (stubs, tips) = chain(6);
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..2], 0, head(&tips[2]), false), 0, false)
            .unwrap();
        // Item 2 is 30 days old to the millisecond at the page's own time: the service lets
        // what follows it go from then on, and keeps it until then.
        let mut p = page(&stubs[5..], 5, head(&tips[6]), false);
        p.checkpoint = Some(head(&tips[5]));
        let written = START + 2 * 60_000;
        p.server_time_ms = written + 30 * DAY_MS - 1;
        assert!(view.clone().feed_page(&p, 2, false).is_err());
        p.server_time_ms = written + 30 * DAY_MS;
        let check = view.feed_page(&p, 2, false).unwrap();
        assert_eq!(check.gap, Some((2, 5)));
        assert_eq!(view.verified_seq(), 6);
        // Read again from before the checkpoint, the stubs up to it are linked to nothing the
        // app verified and none is taken, also once the gap is over and after a reload. The
        // checkpoint's own item is the one it signed.
        view.gap = None;
        let (record, at, batches) = view.export();
        let mut view = ChainView::import(
            record,
            at.into_iter().collect(),
            batches.into_iter().collect(),
        )
        .unwrap();
        let mut again = page(&stubs[2..], 2, head(&tips[6]), false);
        again.checkpoint = Some(head(&tips[5]));
        again.server_time_ms = NOW;
        let check = view.feed_page(&again, 2, false).unwrap();
        assert_eq!(check.envelopes.into_keys().collect::<Vec<_>>(), [5, 6]);
        assert_eq!(check.gap, None);
    }

    /// A view that verified items 1 and 2 on the first day, and was shown the heads at `seen`
    /// since, each in an answer of that day.
    fn away(stubs: &[Stub], tips: &[ChainTip], seen: &[(usize, u64)]) -> ChainView {
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..2], 0, head(&tips[2]), false), 0, false)
            .unwrap();
        for &(seq, day) in seen {
            view.observe_head(head(&tips[seq]), Some(START + day * DAY_MS))
                .unwrap();
        }
        view
    }

    #[test]
    fn test_chain_view_an_item_left_out_is_a_rollback_only_if_known_to_be_recent() {
        let (stubs, tips) = chain(6);
        let mut p = page_now(&stubs[5..], 2, head(&tips[6]), false);
        p.checkpoint = Some(head(&tips[5]));
        // A head shown on day 39 may name an item long written: no evidence.
        let mut view = away(&stubs, &tips, &[(4, 39)]);
        assert_eq!(view.feed_page(&p, 2, false).unwrap().gap, Some((2, 5)));
        // Item 2 was still the newest on day 38, so item 4 was written since.
        let seen = [(2, 38), (4, 39)];
        let mut view = away(&stubs, &tips, &seen);
        assert!(view.feed_page(&p, 2, false).is_err());
        // Also after a reload.
        let (record, at, batches) = away(&stubs, &tips, &seen).export();
        let (at, batches) = (at.into_iter().collect(), batches.into_iter().collect());
        let mut view = ChainView::import(record, at, batches).unwrap();
        assert!(view.feed_page(&p, 2, false).is_err());
        // Unless other devices share the cursor.
        let mut view = away(&stubs, &tips, &seen);
        assert!(view.feed_page(&p, 2, true).is_ok());
    }

    #[test]
    fn test_chain_view_an_item_shown_behind_a_checkpoint_raises_nothing() {
        // The service signed its checkpoint at the head, and kept the recent items behind it.
        let (stubs, tips) = chain(6);
        let mut view = away(&stubs, &tips, &[(2, 38), (4, 39)]);
        let mut p = page_now(&stubs[3..], 2, head(&tips[6]), false);
        p.checkpoint = Some(head(&tips[5]));
        assert_eq!(view.feed_page(&p, 2, false).unwrap().gap, Some((2, 5)));
        // Another item in its place is a rollback, however old the one the head named.
        let (other, _) = tips[3]
            .append(4, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let mut p = page_now(&[other], 2, head(&tips[6]), true);
        p.checkpoint = Some(head(&tips[5]));
        let mut view = away(&stubs, &tips, &[(4, 39)]);
        assert!(view.feed_page(&p, 2, true).is_err());
    }

    #[test]
    fn test_chain_view_an_item_no_page_reached_yet_is_judged_later() {
        // The first page ends before item 5: only the next one shows or leaves it out.
        let (stubs, tips) = chain(7);
        let first = || {
            let mut p = page_now(&stubs[3..4], 2, head(&tips[7]), true);
            p.checkpoint = Some(head(&tips[6]));
            let mut view = away(&stubs, &tips, &[(2, 38), (5, 39)]);
            view.feed_page(&p, 2, false).unwrap();
            view
        };
        let rest = page_now(&stubs[4..], 4, head(&tips[7]), false);
        first().feed_page(&rest, 4, false).unwrap();
        let without = page_now(&stubs[5..], 4, head(&tips[7]), false);
        assert!(first().feed_page(&without, 4, false).is_err());
        // A read from further on says nothing of it.
        first().feed_page(&without, 5, false).unwrap();
    }

    #[test]
    fn test_chain_view_a_checkpoint_or_stub_that_contradicts_a_head_is_a_rollback() {
        // Both are signed for one `seq`, or the stubs lead past it: no age excuses it.
        let (stubs, tips) = chain(6);
        let (_, fork) = tips[4]
            .append(5, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        for multi_device in [false, true] {
            let mut p = page_now(&[], 2, head(&tips[6]), true);
            p.checkpoint = Some(head(&fork));
            p.scanned_through = 5;
            let mut view = away(&stubs, &tips, &[(5, 1)]);
            assert!(view.feed_page(&p, 2, multi_device).is_err());
            let mut p = page_now(&stubs[4..], 2, head(&tips[6]), false);
            p.checkpoint = Some(head(&tips[4]));
            let mut view = away(&stubs, &tips, &[]);
            view.observe_head(head(&fork), Some(START + DAY_MS))
                .unwrap();
            assert!(view.feed_page(&p, 2, multi_device).is_err());
        }
    }

    #[test]
    fn test_chain_view_an_own_write_dates_the_heads_after_it() {
        // The answer to a write is lost, a later head seen, and the write's proof taken from
        // a retry: item 5 came after the write of day 39, whichever the app saw first.
        let (stubs, tips) = chain(6);
        let mut p = page_now(
            &[stubs[3].clone(), stubs[5].clone()],
            2,
            head(&tips[6]),
            true,
        );
        p.checkpoint = Some(head(&tips[5]));
        let mut view = away(&stubs, &tips, &[(5, 39)]);
        assert!(view.clone().feed_page(&p, 2, false).is_ok());
        let day = Some(START + 39 * DAY_MS);
        view.hold(4, tips[4].chain_hash, day).unwrap();
        assert!(view.feed_page(&p, 2, false).is_err());
    }

    #[test]
    fn test_chain_view_a_restored_app_raises_nothing_before_the_feeds_end() {
        // The dropped stubs behind the cursor the service held before the restore take two
        // pages to pass, the first with nothing to show; the restored app moved its cursor
        // before it read either. Once read to the end, the rule holds again.
        let (stubs, tips) = chain(7);
        let mut view = away(&stubs, &tips, &[]);
        view.restore = Some(RestorePending::Read);
        let mut first = page(&[], 2, head(&tips[6]), true);
        first.scanned_through = 3;
        first.checkpoint = Some(head(&tips[5]));
        assert_eq!(view.feed_page(&first, 2, false).unwrap().gap, None);
        let mut rest = page(&stubs[5..6], 3, head(&tips[6]), false);
        rest.checkpoint = Some(head(&tips[5]));
        let check = view.feed_page(&rest, 3, false).unwrap();
        assert_eq!(check.gap, Some((2, 5)));
        assert_eq!(view.restore, None);
        let mut hidden = page(&[], 6, head(&tips[7]), false);
        hidden.scanned_through = 7;
        hidden.checkpoint = Some(head(&tips[7]));
        assert!(view.feed_page(&hidden, 6, false).is_err());
    }

    #[test]
    fn test_chain_view_a_contradiction_behind_a_gap_is_met_on_a_later_page() {
        // An app whose devices share its cursor goes on from the checkpoint at 6. The next
        // page shows another item 5 than the head it holds names.
        let (stubs, tips) = chain(7);
        let mut first = page_now(&stubs[3..4], 2, head(&tips[7]), true);
        first.checkpoint = Some(head(&tips[6]));
        let mut view = away(&stubs, &tips, &[(5, 39)]);
        view.feed_page(&first, 2, true).unwrap();
        let (other, _) = tips[4]
            .append(5, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let next = page_now(&[other], 4, head(&tips[7]), true);
        assert!(view.feed_page(&next, 4, true).is_err());
    }

    #[test]
    fn test_chain_view_a_gap_ends_at_the_first_stub_shown() {
        // Stubs go oldest first. A page that shows one linked to the verified chain, or one
        // the app verified, and then breaks the chain hides what the service still keeps, or
        // tells another history: a rollback for every app, however old its position.
        let (stubs, tips) = chain(8);
        let (forked, _) = tips[1]
            .append(2, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let (back_in_time, _) = tips[2]
            .append(3, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let shown = [
            (1, vec![forked]),
            (1, vec![stubs[1].clone(), stubs[7].clone()]),
            (1, vec![stubs[1].clone()]),
            (2, vec![stubs[2].clone(), stubs[7].clone()]),
            (2, vec![stubs[2].clone()]),
            (2, vec![back_in_time]),
        ];
        for (case, (after, items)) in shown.into_iter().enumerate() {
            for (multi_device, restore) in [
                (false, None),
                (true, None),
                (false, Some(RestorePending::Cursor)),
            ] {
                let mut p = page_now(&items, after, head(&tips[8]), false);
                p.checkpoint = Some(head(&tips[8]));
                p.scanned_through = 8;
                let mut view = away(&stubs, &tips, &[]);
                view.restore = restore;
                let read = view.feed_page(&p, after, multi_device);
                assert!(matches!(read, Err(AppError::Alarm(_))), "{case}: {read:?}");
            }
        }
    }

    #[test]
    fn test_chain_view_an_honest_gap_ends_with_the_feed_at_its_head() {
        // The service let go of everything up to the first stub shown, behind its checkpoint
        // or right up to it, or of every stub. The feed ends at its head, on the page of the
        // gap or the one after: no app takes it for a rollback.
        let (stubs, tips) = chain(8);
        for (first, checkpoint) in [(5, 7), (8, 7), (9, 8)] {
            for two_pages in [false, true] {
                for multi_device in [false, true] {
                    let mut p = page_now(&stubs[first - 1..], 1, head(&tips[8]), two_pages);
                    p.checkpoint = Some(head(&tips[checkpoint]));
                    p.scanned_through = 8;
                    let mut view = away(&stubs, &tips, &[(2, 1), (6, 2)]);
                    let gap = view.feed_page(&p, 1, multi_device).unwrap().gap;
                    assert_eq!(gap, Some((2, checkpoint as u64)));
                    if two_pages {
                        let mut end = page_now(&[], 8, head(&tips[8]), false);
                        end.checkpoint = p.checkpoint;
                        let gap = view.feed_page(&end, 8, multi_device).unwrap().gap;
                        assert_eq!(gap, None);
                    }
                    assert_eq!(view.verified_seq(), 8);
                }
            }
        }
    }

    #[test]
    fn test_chain_view_a_proof_behind_the_position_matches_the_verified_chain() {
        let (stubs, tips) = chain(3);
        let mut view = away(&stubs, &tips, &[]);
        view.hold(2, tips[2].chain_hash, None).unwrap();
        assert!(view.hold(2, [1; 32], None).is_err());
        assert!(view.held.is_empty());
    }

    #[test]
    fn test_chain_view_a_checkpoint_at_the_head_is_that_head() {
        let (stubs, tips) = chain(6);
        let (_, fork) = tips[5]
            .append(6, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        for (checkpoint, agrees) in [(&tips[6], true), (&fork, false)] {
            let mut p = page_now(&[], 2, head(&tips[6]), false);
            p.checkpoint = Some(head(checkpoint));
            p.scanned_through = 6;
            let mut view = away(&stubs, &tips, &[]);
            assert_eq!(view.feed_page(&p, 2, false).is_ok(), agrees);
        }
    }

    #[test]
    fn test_chain_view_a_page_judged_again_later_changes_nothing() {
        // A page kept for a sender's look-up is applied twice. The first time brings the gap
        // and drops the mark of an item too old to miss; the second finds neither, and still
        // judges by the page's own time, whenever it comes.
        let (stubs, tips) = chain(7);
        let mut last = page_now(&stubs[6..], 2, head(&tips[7]), false);
        last.checkpoint = Some(head(&tips[6]));
        let mut view = away(&stubs, &tips, &[(4, 1)]);
        assert_eq!(view.held.len(), 1);
        assert!(view.feed_page(&last, 2, false).unwrap().gap.is_some());
        assert!(view.held.is_empty());
        let (newest_at, position) = (view.newest_at, view.verified_seq());
        assert_eq!(view.feed_page(&last, 2, false).unwrap().gap, None);
        assert!(view.held.is_empty());
        assert_eq!((view.newest_at, view.verified_seq()), (newest_at, position));
    }

    #[test]
    fn test_chain_view_checkpoint_beyond_waits_for_more_stubs() {
        let (stubs, tips) = chain(6);
        let mut view = ChainView::from_start(1);
        let mut p = page(&stubs[..3], 0, head(&tips[6]), true);
        p.checkpoint = Some(head(&tips[5]));
        view.feed_page(&p, 0, false).unwrap();
        let p2 = page(&stubs[3..], 3, head(&tips[6]), false);
        view.feed_page(&p2, 3, false).unwrap();
        assert_eq!(view.verified_seq(), 6);
        assert_eq!(view.gap, None);
    }

    #[test]
    fn test_chain_view_forgets_hashes_behind_a_floor() {
        let (stubs, tips) = chain(100);
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs, 0, head(&tips[100]), false), 0, false)
            .unwrap();
        // Too few hashes behind the floor: nothing goes.
        assert!(!view.forget_behind(10));
        assert_eq!(view.hash_at(5), Some(tips[5].chain_hash));
        assert!(view.forget_behind(90));
        assert_eq!(view.hash_at(89), None);
        assert_eq!(view.hash_at(90), Some(tips[90].chain_hash));
        assert!(!view.forget_behind(90));
        // A head behind the floor can't be compared; one at a kept `seq` still is.
        let mut stale = head(&tips[5]);
        stale.chain_hash = [1; 32];
        view.observe_head(stale, None).unwrap();
        let mut forged = head(&tips[95]);
        forged.chain_hash = [1; 32];
        assert!(view.observe_head(forged, None).is_err());
        // A re-read from the floor on is still matched.
        let (forked, _) = tips[94]
            .append(95, START, ItemType::Identity, [99; 32], None)
            .unwrap();
        let error = view
            .feed_page(&page(&[forked], 94, head(&tips[100]), false), 94, false)
            .unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)));
        // The tip's hash is always kept.
        assert!(!view.forget_behind(500));
        assert_eq!(view.hash_at(100), Some(tips[100].chain_hash));
    }

    #[tokio::test]
    async fn test_chain_view_persists_by_difference_and_reloads() {
        let (stubs, tips) = chain(5);
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/a", store.clone());
        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..3], 0, head(&tips[3]), false), 0, false)
            .unwrap();
        let mut tx = Tx::new("client/a");
        view.write(&mut tx).unwrap();
        tx.commit(&store).await.unwrap();
        view.feed_page(&page(&stubs[3..], 3, head(&tips[5]), false), 3, false)
            .unwrap();
        let mut tx = Tx::new("client/a");
        view.write(&mut tx).unwrap();
        // Only the record and the two new hashes are written.
        assert_eq!(format!("{tx:?}").matches("Put(").count(), 3);
        tx.commit(&store).await.unwrap();
        let mut loaded = ChainView::load(&reader).await.unwrap().unwrap();
        assert_eq!(loaded.verified_seq(), 5);
        assert_eq!(loaded.read_through, (1, 5));
        assert_eq!(loaded.hash_at(4), view.hash_at(4));
        loaded.switch_service();
        assert_eq!(loaded.read_through, (1, 5));
        let (record, at, batches) = loaded.export();
        let restored = ChainView::import(
            record,
            at.into_iter().collect(),
            batches.into_iter().collect(),
        )
        .unwrap();
        assert_eq!(restored.read_through, (1, 5));
        // The reloaded view goes on checking: a head that doesn't match is refused.
        let mut bad = head(&tips[4]);
        bad.chain_hash = [1; 32];
        assert!(loaded.observe_head(bad, None).is_err());
    }

    #[tokio::test]
    async fn test_chain_view_double_write_with_pruning_and_uncommitted_reload_guard() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (stubs, tips) = chain(70);
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/a", store.clone());
        let reload = Arc::new(AtomicBool::new(false));

        let mut view = ChainView::from_start(1);
        view.feed_page(&page(&stubs[..64], 0, head(&tips[64]), false), 0, false)
            .unwrap();
        let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
        view.write(&mut tx).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));

        // Two writes in a single transaction with pruning in between must delete keys
        // added in the first write and pruned before the second write, leaving no orphan row.
        let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
        view.feed_page(&page(&stubs[64..], 64, head(&tips[70]), false), 64, false)
            .unwrap();
        view.write(&mut tx).unwrap();
        assert!(view.forget_behind(67));
        view.write(&mut tx).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));

        let loaded = ChainView::load(&reader).await.unwrap().unwrap();
        assert_eq!(loaded.hash_at(65), None);
        assert_eq!(loaded.hash_at(66), None);
        assert_eq!(loaded.hash_at(67), view.hash_at(67));
        assert_eq!(loaded.hash_at(70), view.hash_at(70));

        // Dropping a transaction after `ChainView::write` arms reload because `saved` advanced.
        {
            let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
            view.write(&mut tx).unwrap();
        }
        assert!(reload.load(Ordering::Acquire));
    }
}
