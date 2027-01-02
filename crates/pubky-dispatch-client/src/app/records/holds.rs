//! Joint ownership of pending deletion observations, receipts, and put-back holds
//! (Dispatch spec 8.2, 10.3).
//!
//! `DeletionHolds` encapsulates the three jointly constrained maps (`delobs/`, `delack/`, and
//! `hold/`) behind private fields so cross-map invariants cannot be bypassed by callers:
//! - On normal transitions, an active observation in `deletions` never coexists with a
//!   `put_back` hold or a `receipt` for the same deletion ID.
//! - Service cursor clamping (`min_cursor_floor`) considers both protecting holds and
//!   undecided dated observations together.
//! - Every in-memory mutation staged alongside a transaction arms `tx.arm_reload()`, so a
//!   dropped or failed transaction forces a store reload before further reads.

use std::collections::BTreeSet;
use std::ops::RangeBounds;

use pubky_dispatch_core::ops::RecordVersion;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::shared::ApplicationRef;
use pubky_dispatch_core::sig::SignedDoc;

use super::store::{DutyCursor, RecordStore};
use crate::app::batch::PendingBatch;
use crate::app::deletion::{self, Id, Observation, Receipt};
use crate::app::events::Duty;
use crate::app::put_back::{self, GenerationEnd, RecordHold};
use crate::app::renewal::RenewalChanges;
use crate::app::state::{Cursor, Reader, Tx};
use crate::app::{AppError, FeedPosition, PutBack};

/// Verified feed-stub identity and timestamps used to date retained deletions and holds.
#[derive(Clone, Copy)]
pub(in crate::app) struct StubDate {
    pub(in crate::app) generation: u64,
    pub(in crate::app) seq: u64,
    pub(in crate::app) item_hash: [u8; 32],
    pub(in crate::app) server_time: u64,
    pub(in crate::app) page_time_ms: u64,
}

/// Private owner of pending deletion observations (`delobs/`), completed deletion receipts
/// (`delack/`), and active put-back holds (`hold/`).
#[derive(Clone, Debug, Default)]
pub(crate) struct DeletionHolds {
    deletions: deletion::Observations,
    receipts: deletion::Receipts,
    put_backs: put_back::Holds,
}

impl DeletionHolds {
    /// Construct from restored maps after restore-time validation.
    pub(in crate::app) fn from_parts(
        deletions: deletion::Observations,
        receipts: deletion::Receipts,
        put_backs: put_back::Holds,
    ) -> Self {
        Self {
            deletions,
            receipts,
            put_backs,
        }
    }

    /// Load all three maps from the durable store.
    pub(in crate::app) async fn load(reader: &Reader) -> Result<Self, AppError> {
        Ok(Self {
            deletions: deletion::load(reader).await?,
            receipts: deletion::load_receipts(reader).await?,
            put_backs: put_back::load(reader).await?,
        })
    }

    /// Stage all three maps into a restore commit (Dispatch spec 12.4).
    pub(in crate::app) fn stage_restore(&self, tx: &mut Tx) -> Result<(), AppError> {
        for observed in self.deletions.values() {
            tx.put(&observed.store_key(), observed)?;
        }
        for receipt in self.receipts.values() {
            tx.put(&receipt.store_key(), receipt)?;
        }
        for hold in self.put_backs.values() {
            tx.put(&hold.store_key(), hold)?;
        }
        Ok(())
    }

    /// Clear all in-memory deletion observations, receipts, and put-back holds.
    pub(in crate::app) fn clear(&mut self) {
        self.deletions.clear();
        self.receipts.clear();
        self.put_backs.clear();
    }

    /// Apply deferred certificate-renewal put-back removals and receipts once the renewal
    /// transaction has committed.
    pub(in crate::app) fn apply_renewal_changes(
        &mut self,
        removed_put_backs: impl IntoIterator<Item = Id>,
        receipts: deletion::Receipts,
    ) {
        for id in receipts.keys() {
            self.deletions.remove(id);
        }
        self.receipts.extend(receipts);
        for key in removed_put_backs {
            self.put_backs.remove(&key);
        }
    }

    // ---------------------------------------------------------------------------------
    // Read-only views

    /// Read-only view of pending deletion observations.
    pub(in crate::app) fn deletion_map(&self) -> &deletion::Observations {
        &self.deletions
    }

    /// Read-only view of committed deletion receipts.
    pub(in crate::app) fn receipt_map(&self) -> &deletion::Receipts {
        &self.receipts
    }

    /// Read-only view of active put-back holds.
    pub(in crate::app) fn put_back_map(&self) -> &put_back::Holds {
        &self.put_backs
    }

    pub(in crate::app) fn has_pending(&self) -> bool {
        !self.deletions.is_empty() || !self.put_backs.is_empty()
    }

    pub(in crate::app) fn has_work_for_owner(&self, owner: &str) -> bool {
        self.deletions.values().any(|v| v.owner == owner)
            || self
                .put_backs
                .values()
                .any(|v| v.observation.owner == owner)
    }

    pub(in crate::app) fn put_back(&self, id: &Id) -> Option<&RecordHold> {
        self.put_backs.get(id)
    }

    pub(in crate::app) fn deletions(&self) -> impl Iterator<Item = &Observation> {
        self.deletions.values()
    }

    pub(in crate::app) fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.receipts.values()
    }

    pub(in crate::app) fn put_backs(&self) -> impl Iterator<Item = &RecordHold> {
        self.put_backs.values()
    }

    pub(in crate::app) fn put_backs_at_key<'a>(
        &'a self,
        key: &'a [u8; 32],
    ) -> impl Iterator<Item = &'a RecordHold> {
        self.put_backs
            .range((*key, RecordVersion::NONE, [0; 32])..)
            .take_while(move |(id, _)| &id.0 == key)
            .map(|(_, hold)| hold)
    }

    pub(in crate::app) fn owed_deletions(&self) -> impl Iterator<Item = &Observation> {
        self.deletions.values().chain(
            self.put_backs
                .values()
                .filter(|h| h.observing)
                .map(|h| &h.observation),
        )
    }

    pub(in crate::app) fn has_earlier_owed_deletion(
        &self,
        records: &RecordStore<'_>,
        key: [u8; 32],
        owner: Option<&str>,
        applied: ApplicationRef,
    ) -> bool {
        let at = records.feed_order(applied.generation, applied.seq);
        self.owed_deletions().any(|d| {
            (d.key == key || owner == Some(d.owner.as_str()))
                && records.feed_order(d.generation, d.seq) < at
        })
    }

    /// Highest feed sequence a service cursor move may reach without passing any protecting
    /// put-back hold (other than `applying`) or undecided dated deletion observation
    /// (Dispatch spec 10.3).
    pub(in crate::app) fn min_cursor_floor(&self, cursor: Cursor, applying: Option<&Id>) -> u64 {
        let authorized = self.put_backs.values().filter_map(|h| {
            (h.protects
                && h.observation.generation == cursor.generation
                && Some(&h.observation.id()) != applying)
                .then_some(&h.observation)
        });
        let undecided = self.deletions.values().filter(|d| {
            d.page_time_ms.is_some()
                && d.generation == cursor.generation
                && d.seq > cursor.at_service
        });
        authorized
            .chain(undecided)
            .map(|d| d.seq.saturating_sub(1))
            .min()
            .unwrap_or(u64::MAX)
    }

    pub(in crate::app) fn backup_deletions(&self) -> Vec<Observation> {
        self.deletions.values().cloned().collect()
    }

    pub(in crate::app) fn backup_put_backs(&self) -> Vec<RecordHold> {
        self.put_backs.values().cloned().collect()
    }

    pub(in crate::app) fn layer_receipts(&self, owner: &str) -> Vec<Receipt> {
        self.receipts
            .values()
            .filter(|r| r.owner == owner)
            .cloned()
            .collect()
    }

    /// Check whether a signed absence at `through` is current over any protecting put-back hold
    /// at `key` (Dispatch spec 10.3). Returns `Ok(Err(reason))` on rollback.
    pub(in crate::app) fn check_absence(
        &self,
        records: &RecordStore<'_>,
        cursor_generation: u64,
        key: &[u8; 32],
        through: FeedPosition,
    ) -> Result<Result<bool, &'static str>, AppError> {
        let mut current = true;
        for hold in self
            .put_backs_at_key(key)
            .filter(|h| h.protects && h.observation.generation == cursor_generation)
        {
            let obs = &hold.observation;
            if !records.cert.holds_scope(&obs.put()?.policy.read_scope) {
                return Ok(Ok(false));
            }
            let at = FeedPosition {
                generation: obs.generation,
                seq: obs.seq,
            };
            if hold.needs_cursor || !records.covers(through, at) {
                current = false;
            } else {
                return Ok(Err(
                    "Dispatch spec 10.3: a record held for replacement is absent",
                ));
            }
        }
        Ok(Ok(current))
    }

    // ---------------------------------------------------------------------------------
    // Staged mutations

    /// Whether `id` is already tracked in pending deletions, receipts, or active put-back holds.
    pub(in crate::app) fn knows(&self, id: &Id) -> bool {
        self.deletions.contains_key(id)
            || self.receipts.contains_key(id)
            || self.put_backs.contains_key(id)
    }

    /// Stage a new pending deletion observation if `id` is absent from all three maps.
    /// Returns `true` if inserted and staged into `tx`.
    pub(in crate::app) fn stage_deletion(
        &mut self,
        observed: Observation,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let id = observed.id();
        if self.knows(&id) {
            return Ok(false);
        }
        tx.put(&observed.store_key(), &observed)?;
        self.deletions.insert(id, observed);
        tx.arm_reload();
        Ok(true)
    }

    /// Remove a pending deletion observation from memory and stage its deletion in `tx`.
    pub(in crate::app) fn remove_deletion(
        &mut self,
        id: &Id,
        tx: &mut Tx,
    ) -> Result<Option<Observation>, AppError> {
        let Some(observed) = self.deletions.get(id) else {
            return Ok(None);
        };
        tx.delete(&observed.store_key())?;
        let observed = self.deletions.remove(id);
        tx.arm_reload();
        Ok(observed)
    }

    fn stage_receipt(&mut self, receipt: Receipt, tx: &mut Tx) -> Result<(), AppError> {
        let id = receipt.id();
        tx.put(&receipt.store_key(), &receipt)?;
        if let Some(observed) = self.deletions.get(&id) {
            tx.delete(&observed.store_key())?;
        }
        self.deletions.remove(&id);
        self.receipts.insert(id, receipt);
        tx.arm_reload();
        Ok(())
    }

    /// Retire every receipt at `key` matching `obsolete` and stage its deletion in `tx`.
    pub(in crate::app) fn retire_receipts_at(
        &mut self,
        key: [u8; 32],
        tx: &mut Tx,
        obsolete: impl Fn(&Receipt) -> bool,
    ) -> Result<(), AppError> {
        let ids: Vec<Id> = self
            .receipts
            .range((key, RecordVersion::NONE, [0; 32])..)
            .take_while(|(id, _)| id.0 == key)
            .filter_map(|(id, r)| obsolete(r).then_some(*id))
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        tx.arm_reload();
        for id in &ids {
            if let Some(receipt) = self.receipts.get(id) {
                tx.delete(&receipt.store_key())?;
            }
        }
        for id in &ids {
            self.receipts.remove(id);
        }
        Ok(())
    }

    /// Retire deletion receipts at `key` superseded by another write `(hash, at)` in feed order.
    pub(in crate::app) fn retire_for_successor(
        &mut self,
        records: &RecordStore<'_>,
        key: [u8; 32],
        hash: [u8; 32],
        at: RecordVersion,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let order = records.feed_order(at.generation, at.version);
        self.retire_receipts_at(key, tx, |r| {
            hash != r.delete.item_hash && order >= records.feed_order(r.generation, r.seq)
        })
    }

    /// Retire deletion receipts at `key` whose read scope is held by `cert`.
    pub(in crate::app) fn retire_for_scope(
        &mut self,
        key: [u8; 32],
        cert: &AppCert,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        self.retire_receipts_at(key, tx, |r| cert.holds_scope(&r.read_scope))
    }

    /// Keep, in `tx`, that the owner was told its wait for `observed` ended so a later feed
    /// page or view showing the same delete starts no second wait.
    pub(in crate::app) fn stage_ended_receipt(
        &mut self,
        observed: &Observation,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        self.stage_receipt(receipt_for_observation(observed)?, tx)
    }

    /// Stage an authorized release tombstone (`holdend/`) alongside the ended receipt for `observed`.
    pub(in crate::app) fn stage_authorized_release(
        &mut self,
        observed: &Observation,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.put(&put_back::released_key(observed), &())?;
        self.stage_ended_receipt(observed, tx)
    }

    /// Validate `hold` against `records` and return its store key and encoded bytes once.
    pub(in crate::app) fn encode_validated_put_back(
        hold: &RecordHold,
        records: &RecordStore<'_>,
    ) -> Result<(String, Vec<u8>), AppError> {
        let writer = hold.check(
            records.protocols,
            &records.meta.identity,
            records.naming,
            records.cert,
        )?;
        if !hold.observation.role_counts(&writer, None)? {
            return Err(crate::app::corrupt());
        }
        Ok((hold.store_key(), crate::app::state::encode(hold)?))
    }

    /// Validate `hold` against `records` and stage it into `tx`, removing any superseded
    /// pending observation for the same ID.
    pub(in crate::app) fn stage_validated_put_back(
        &mut self,
        hold: RecordHold,
        records: &RecordStore<'_>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let (key, encoded) = Self::encode_validated_put_back(&hold, records)?;
        self.stage_preencoded_put_back(hold, &key, encoded, tx)
    }

    /// Stage a pre-validated, pre-encoded put-back hold into `tx` and memory, deleting any
    /// shadowed deletion observation and arming reload without re-encoding `hold`.
    pub(in crate::app) fn stage_preencoded_put_back(
        &mut self,
        hold: RecordHold,
        key: &str,
        encoded: Vec<u8>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let id = hold.observation.id();
        tx.put_raw(key, encoded)?;
        if let Some(observed) = self.deletions.get(&id) {
            tx.delete(&observed.store_key())?;
        }
        self.deletions.remove(&id);
        self.put_backs.insert(id, hold);
        tx.arm_reload();
        Ok(())
    }

    /// Mark `hold` as waiting (staging [`Duty::PutBackWaits`] once) and validate/stage it in `tx`.
    pub(in crate::app) fn stage_waiting_put_back(
        &mut self,
        mut hold: RecordHold,
        records: &RecordStore<'_>,
        duty: DutyCursor,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if !hold.waited {
            let obs = &hold.observation;
            tx.stage_duty(
                duty.next,
                duty.epoch,
                vec![obs.owner.clone()],
                Duty::PutBackWaits {
                    key: obs.key,
                    delete: obs.delete,
                },
            )?;
            hold.waited = true;
        }
        self.stage_validated_put_back(hold, records, tx)
    }

    /// Find deletion observations and put-back holds in `ids` whose original writer no longer
    /// qualifies under `records.own_doc` (Dispatch spec 12.4).
    pub(in crate::app) fn find_unqualified_grants(
        &self,
        ids: impl RangeBounds<Id> + Clone,
        records: &RecordStore<'_>,
    ) -> Result<(BTreeSet<Id>, Vec<Id>), AppError> {
        let doc = records.own_doc;
        let mut skipped = BTreeSet::new();
        for (id, observed) in self.deletions.range(ids.clone()) {
            let writer = observed.check(records.protocols, &doc.identity(), records.naming)?;
            if !observed.role_counts(&writer, Some(doc))? {
                skipped.insert(*id);
            }
        }
        let mut skipped_holds = Vec::new();
        for (id, hold) in self.put_backs.range(ids) {
            if !hold.writer_still_qualifies(records.protocols, doc, records.naming, records.cert)? {
                skipped_holds.push(*id);
            }
        }
        Ok((skipped, skipped_holds))
    }

    /// Date retained deletion observations and put-back holds whose original operation matches
    /// a verified feed stub, dropping unqualified observations directly and returning
    /// `(dropped_ids, invalid_holds)`.
    pub(in crate::app) fn date_from_stub(
        &mut self,
        records: &RecordStore<'_>,
        stub: StubDate,
        tx: &mut Tx,
    ) -> Result<(BTreeSet<Id>, Vec<RecordHold>), AppError> {
        let doc = records.own_doc;
        let stamp = |obs: &mut Observation| {
            let changed =
                obs.date(stub.server_time) | !obs.authenticated | obs.page_time_ms.is_none();
            obs.authenticated = true;
            obs.page_time_ms = obs.page_time_ms.or(Some(stub.page_time_ms));
            changed
        };
        let matching = |o: &Observation| {
            o.is_original_op_stub(stub.generation, stub.seq, stub.item_hash)
                .map(|m| m.then(|| o.id()))
                .transpose()
        };
        let del_ids: Vec<Id> = self
            .deletions
            .values()
            .filter_map(matching)
            .collect::<Result<_, _>>()?;
        let mut dropped = BTreeSet::new();
        for id in del_ids {
            let Some(mut obs) = self.deletions.get(&id).cloned() else {
                continue;
            };
            let changed = stamp(&mut obs);
            let writer = obs.check(records.protocols, &doc.identity(), records.naming)?;
            if !obs.role_counts(&writer, Some(doc))? {
                self.remove_deletion(&id, tx)?;
                dropped.insert(id);
            } else if changed {
                tx.put(&obs.store_key(), &obs)?;
                self.deletions.insert(id, obs);
                tx.arm_reload();
            }
        }
        let hold_ids: Vec<Id> = self
            .put_backs
            .values()
            .filter_map(|h| matching(&h.observation))
            .collect::<Result<_, _>>()?;
        let mut invalid_holds = Vec::new();
        for id in hold_ids {
            let Some(mut hold) = self.put_backs.get(&id).cloned() else {
                continue;
            };
            let changed = stamp(&mut hold.observation);
            if !hold.writer_still_qualifies(records.protocols, doc, records.naming, records.cert)? {
                invalid_holds.push(hold);
            } else if changed {
                self.stage_validated_put_back(hold, records, tx)?;
            }
        }
        Ok((dropped, invalid_holds))
    }

    /// Apply the collection owner's answer to a first deletion observation (or retry),
    /// enforcing the local-write size bound, receipt staging, earlier-generation refusal,
    /// and hold-state transition in `tx`.
    pub(in crate::app) fn apply_observation_answer(
        &mut self,
        mut hold: RecordHold,
        result: Result<Option<PutBack>, AppError>,
        records: &RecordStore<'_>,
        duty: DutyCursor,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        use PutBack::{Observe, Prepare, Write};
        let defer = |this: &mut Self, mut hold: RecordHold, tx: &mut Tx| -> Result<(), AppError> {
            if !this.put_backs.contains_key(&hold.observation.id()) {
                this.stage_deletion(hold.observation, tx)?;
                return Ok(());
            }
            hold.observing = true;
            if hold.can_only_end(records.meta.generation) {
                this.stage_validated_put_back(hold, records, tx)
            } else {
                this.stage_waiting_put_back(hold, records, duty, tx)
            }
        };
        let answer = match result {
            Ok(mut answer) => {
                let writes = match &mut answer {
                    Some(Observe { observed } | Prepare { observed } | Write { observed, .. }) => {
                        std::mem::take(observed)
                    }
                    None => Vec::new(),
                };
                if crate::app::local_writes_bytes(&writes) > crate::app::MAX_STEP_LOCAL_BYTES {
                    return defer(self, hold, tx);
                }
                if !writes.is_empty() {
                    tx.local(&crate::app::protocols::qualify(
                        &hold.observation.owner,
                        writes,
                    ))?;
                    self.stage_ended_receipt(&hold.observation, tx)?;
                }
                answer
            }
            Err(AppError::Protocol(_)) => return defer(self, hold, tx),
            Err(error) => return Err(error),
        };
        let id = hold.observation.id();
        self.remove_deletion(&id, tx)?;
        hold.observing = false;
        let held = self.put_backs.contains_key(&id);
        let keeps = match &answer {
            Some(Prepare { .. } | Write { .. }) => true,
            None => held,
            Some(Observe { .. }) => false,
        };
        if keeps
            && hold.pending.as_ref().is_none_or(|p| p.kept_ms.is_none())
            && hold.can_only_end(records.meta.generation)
        {
            let reason = GenerationEnd::for_generation(
                records.own_doc.body().recovery_from,
                hold.observation.generation,
            )
            .reason();
            return self.finish_ended_put_back(&id, &hold.observation, reason, None, duty, tx);
        }
        if hold.pending.as_ref().is_some_and(|p| p.kept_ms.is_some()) {
            return self.stage_validated_put_back(hold, records, tx);
        }
        match answer {
            Some(Prepare { .. }) => self.stage_waiting_put_back(hold, records, duty, tx),
            Some(Write { .. }) => self.stage_validated_put_back(hold, records, tx),
            Some(Observe { .. }) if held => {
                self.stage_authorized_release(&hold.observation, tx)?;
                self.forget_put_back(&id, tx).map(|_| ())
            }
            None if held => self.stage_waiting_put_back(hold, records, duty, tx),
            Some(Observe { .. }) | None => self.forget_put_back(&id, tx).map(|_| ()),
        }
    }

    /// Stage the ended receipt, [`Duty::PutBackRefused`], and hold removal for an ended hold
    /// after any sent publication has been displaced.
    pub(in crate::app) fn finish_ended_put_back(
        &mut self,
        id: &Id,
        deletion: &Observation,
        reason: &str,
        sent: Option<[u8; 16]>,
        duty: DutyCursor,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        self.stage_ended_receipt(deletion, tx)?;
        stage_put_back_refused_duty(id, deletion, reason, sent, duty, tx)?;
        self.forget_put_back(id, tx).map(|_| ())
    }

    /// Stage ending a put-back hold disallowed by a renewed certificate without mutating
    /// in-memory holds; the caller applies `changes` only once `tx` commits.
    pub(in crate::app) fn stage_ended_put_back_for_renewal(
        &self,
        deletion: &Observation,
        reason: &str,
        sent: Option<[u8; 16]>,
        duty: DutyCursor,
        changes: &mut RenewalChanges,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let id = deletion.id();
        let receipt = receipt_for_observation(deletion)?;
        tx.put(&receipt.store_key(), &receipt)?;
        changes.insert_receipt(receipt.id(), receipt);
        stage_put_back_refused_duty(&id, deletion, reason, sent, duty, tx)?;
        if let Some(hold) = self.put_backs.get(&id) {
            tx.delete(&hold.store_key())?;
            changes.remove_put_back(id);
        }
        Ok(())
    }

    /// Remove an active put-back hold and stage its deletion in `tx`.
    pub(in crate::app) fn forget_put_back(
        &mut self,
        id: &Id,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let Some(hold) = self.put_backs.get(id) else {
            return Ok(false);
        };
        tx.delete(&hold.store_key())?;
        self.put_backs.remove(id);
        tx.arm_reload();
        Ok(true)
    }

    /// Clear `pending` and `cursor_generation` on an existing put-back hold in memory after its
    /// signed batch has been handed off to kept-batch storage within `tx`.
    pub(in crate::app) fn clear_pending_on_hold(&mut self, id: &Id, tx: &mut Tx) -> bool {
        let Some(held) = self.put_backs.get_mut(id) else {
            return false;
        };
        held.pending = None;
        held.cursor_generation = None;
        tx.arm_reload();
        true
    }

    /// Propagate a newly verified delete timestamp, certificate, authentication state, and proof
    /// to any pending deletion observation or put-back hold matching `(key, item_hash)`.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::app) fn date_matching(
        &mut self,
        key: &[u8; 32],
        item_hash: [u8; 32],
        time: u64,
        cert: Option<&AppCert>,
        authenticated_version: Option<RecordVersion>,
        proof: Option<&SignedDoc>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let upgrade = |d: &mut Observation| {
            if d.key != *key || d.delete.item_hash != item_hash {
                return false;
            }
            d.date(time);
            if let Some(cert) = cert {
                d.cert = cert.signed().clone();
                if let Some(version) = authenticated_version {
                    d.authenticated |= d.delete.version == version;
                }
            }
            if let Some(proof) = proof {
                d.proof = Some(proof.clone());
            }
            true
        };
        for observed in self.deletions.values_mut() {
            let mut updated = observed.clone();
            if upgrade(&mut updated) {
                tx.put(&updated.store_key(), &updated)?;
                *observed = updated;
                tx.arm_reload();
            }
        }
        for hold in self.put_backs.values_mut() {
            let mut updated = hold.clone();
            if upgrade(&mut updated.observation) {
                tx.put(&updated.store_key(), &updated)?;
                *hold = updated;
                tx.arm_reload();
            }
        }
        Ok(())
    }

    /// Stamp `page_time_ms` on any undated pending deletion observation whose feed position and
    /// hash match a verified feed envelope.
    pub(in crate::app) fn stamp_page_time(
        &mut self,
        generation: u64,
        seq: u64,
        item_hash: [u8; 32],
        page_time_ms: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        for d in self.deletions.values_mut().filter(|d| {
            d.generation == generation
                && d.seq == seq
                && d.delete.item_hash == item_hash
                && d.page_time_ms.is_none()
        }) {
            let mut updated = d.clone();
            updated.page_time_ms = Some(page_time_ms);
            tx.put(&updated.store_key(), &updated)?;
            *d = updated;
            tx.arm_reload();
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------------
    // Restore-build helpers (invoked before `stage_restore` writes the final snapshot)

    /// Merge restored sent-batch metadata into an existing in-memory hold when their batch
    /// bodies match. Returns `true` if a matching hold was updated.
    pub(in crate::app) fn merge_restored_pending(
        &mut self,
        id: &Id,
        pending: &Option<PendingBatch>,
        cursor_generation: Option<u64>,
    ) -> bool {
        let Some(kept) = self.put_backs.get_mut(id) else {
            return false;
        };
        if !kept
            .pending
            .as_ref()
            .is_some_and(|p| pending.as_ref().is_some_and(|sent| sent.body == p.body))
        {
            return false;
        }
        kept.cursor_generation = kept.cursor_generation.or(cursor_generation);
        if kept.pending.as_ref().is_some_and(|p| p.kept_ms.is_none()) {
            kept.pending = pending.clone();
        }
        true
    }

    /// Remove a hold that was released in place and install its restored receipt if carried.
    /// Returns whether a receipt is now present in memory.
    pub(in crate::app) fn settle_restored_release(
        &mut self,
        id: &Id,
        receipt: Option<Receipt>,
    ) -> bool {
        self.put_backs.remove(id);
        if let Some(receipt) = receipt {
            self.deletions.remove(id);
            self.receipts.insert(*id, receipt);
            true
        } else {
            self.receipts.contains_key(id)
        }
    }

    /// Clear `pending` and `cursor_generation` on an in-memory hold matching `body` during
    /// restore settlement reconciliation, returning its store keys if present so the caller can
    /// decide whether to remove the hold entirely.
    pub(in crate::app) fn clear_restored_settlement_pending(
        &mut self,
        id: &Id,
        body: &[u8],
    ) -> Option<(String, String)> {
        let hold = self.put_backs.get_mut(id)?;
        if !hold.pending.as_ref().is_some_and(|p| p.body == body) {
            return None;
        }
        hold.pending = None;
        hold.cursor_generation = None;
        Some((hold.store_key(), hold.observation.store_key()))
    }

    /// Remove an in-memory hold during restore before `stage_restore` commits the snapshot.
    pub(in crate::app) fn drop_restored_hold(&mut self, id: &Id) {
        self.put_backs.remove(id);
    }
}

fn receipt_for_observation(observed: &Observation) -> Result<Receipt, AppError> {
    Ok(Receipt::new(
        observed.key,
        observed.delete,
        observed.owner.clone(),
        observed.put()?.policy.read_scope.clone(),
        observed.generation,
        observed.seq,
    ))
}

fn stage_put_back_refused_duty(
    id: &Id,
    deletion: &Observation,
    reason: &str,
    sent: Option<[u8; 16]>,
    duty: DutyCursor,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tx.stage_duty(
        duty.next,
        duty.epoch,
        vec![deletion.owner.clone()],
        Duty::PutBackRefused {
            key: id.0,
            delete: deletion.delete,
            reason: reason.to_owned(),
            batch_id: sent.map(|batch_id| pubky_dispatch_core::enc::b64(&batch_id)),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use pubky_dispatch_core::ops::{OpKind, SignedOp};

    use super::*;
    use crate::app::ProtocolSet;
    use crate::app::checked::CheckedWrites;
    use crate::app::protocol::LocalWrite;
    use crate::app::records::DeleteBase;
    use crate::app::state::Meta;
    use crate::store::{MemoryStore, StoreHandle};

    impl DeletionHolds {
        fn stage_put_back(&mut self, hold: RecordHold, tx: &mut Tx) -> Result<(), AppError> {
            let id = hold.observation.id();
            tx.put(&hold.store_key(), &hold)?;
            if let Some(observed) = self.deletions.remove(&id) {
                tx.delete(&observed.store_key())?;
            }
            self.put_backs.insert(id, hold);
            tx.arm_reload();
            Ok(())
        }
        pub(in crate::app) fn contains_deletion(&self, id: &Id) -> bool {
            self.deletions.contains_key(id)
        }
        pub(in crate::app) fn contains_receipt(&self, id: &Id) -> bool {
            self.receipts.contains_key(id)
        }
        pub(in crate::app) fn contains_put_back(&self, id: &Id) -> bool {
            self.put_backs.contains_key(id)
        }
        pub(in crate::app) fn receipt(&self, id: &Id) -> Option<&Receipt> {
            self.receipts.get(id)
        }
        pub(in crate::app) fn first_put_back_id(&self) -> Option<Id> {
            self.put_backs.keys().next().copied()
        }
        pub(in crate::app) fn deletion_len(&self) -> usize {
            self.deletions.len()
        }
        pub(in crate::app) fn receipt_len(&self) -> usize {
            self.receipts.len()
        }
        pub(in crate::app) fn put_back_len(&self) -> usize {
            self.put_backs.len()
        }
        pub(in crate::app) fn deletions_is_empty(&self) -> bool {
            self.deletions.is_empty()
        }
        pub(in crate::app) fn receipts_is_empty(&self) -> bool {
            self.receipts.is_empty()
        }
        pub(in crate::app) fn put_backs_is_empty(&self) -> bool {
            self.put_backs.is_empty()
        }
        pub(in crate::app) fn put_back_mut(&mut self, id: &Id) -> Option<&mut RecordHold> {
            self.put_backs.get_mut(id)
        }
        pub(in crate::app) fn insert_put_back_for_test(&mut self, hold: RecordHold) {
            self.put_backs.insert(hold.observation.id(), hold);
        }
        pub(in crate::app) fn clone_deletions_for_test(&self) -> deletion::Observations {
            self.deletions.clone()
        }
    }

    fn sample_observation(key: [u8; 32], generation: u64, seq: u64, hash: [u8; 32]) -> Observation {
        Observation {
            key,
            owner: "sample".into(),
            collection: "items".into(),
            delete: DeleteBase {
                version: RecordVersion::new(generation, seq),
                item_hash: hash,
            },
            operation: SignedDoc::from_parts(b"op", &[1; 64]),
            proof: None,
            authenticated: true,
            cert: SignedDoc::from_parts(b"cert", &[2; 64]),
            generation,
            seq,
            page_time_ms: Some(1_000),
            held: true,
            seen: None,
            predecessor: None,
            written_at_ms: Some(1_000),
            time_proved: true,
        }
    }

    fn sample_hold(obs: Observation, protects: bool) -> RecordHold {
        RecordHold {
            observation: obs,
            protects,
            needs_cursor: false,
            waited: false,
            observing: false,
            pending: None,
            cursor_generation: None,
        }
    }

    fn sample_receipt(obs: &Observation) -> Receipt {
        Receipt::new(
            obs.key,
            obs.delete,
            obs.owner.clone(),
            "scope-a".into(),
            obs.generation,
            obs.seq,
        )
    }

    #[tokio::test]
    async fn test_deletion_holds_mutual_exclusion_and_reload_guard() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reload = Arc::new(AtomicBool::new(false));
        let mut holds = DeletionHolds::default();

        let obs = sample_observation([1; 32], 1, 10, [2; 32]);
        let id = obs.id();

        // Staging a new deletion inserts it, writes `delobs/`, and arms reload on uncommitted drop.
        {
            let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
            assert!(holds.stage_deletion(obs.clone(), &mut tx).unwrap());
            assert!(holds.contains_deletion(&id));
            assert!(!holds.stage_deletion(obs.clone(), &mut tx).unwrap());
            // Dropping `tx` uncommitted triggers reload.
        }
        assert!(reload.swap(false, Ordering::SeqCst));

        // Promoting to a put-back hold removes the pending deletion and deletes `delobs/`.
        let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
        holds
            .stage_put_back(sample_hold(obs.clone(), true), &mut tx)
            .unwrap();
        assert!(!holds.contains_deletion(&id));
        assert!(holds.contains_put_back(&id));
        assert_eq!(tx.pending_state(&obs.store_key()), Some(false));
        assert_eq!(
            tx.pending_state(&sample_hold(obs.clone(), true).store_key()),
            Some(true)
        );
        // Once held as a put-back, `stage_deletion` refuses to re-introduce a duplicate observation.
        assert!(!holds.stage_deletion(obs.clone(), &mut tx).unwrap());
        tx.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::SeqCst));

        // A receipt can coexist with an active put-back hold (owner committed observed writes),
        // while removing any pending deletion observation for another ID.
        let obs2 = sample_observation([3; 32], 1, 12, [4; 32]);
        let id2 = obs2.id();
        let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
        assert!(holds.stage_deletion(obs2.clone(), &mut tx).unwrap());
        holds.stage_receipt(sample_receipt(&obs), &mut tx).unwrap();
        holds.stage_receipt(sample_receipt(&obs2), &mut tx).unwrap();
        assert!(holds.contains_put_back(&id));
        assert!(holds.contains_receipt(&id));
        assert!(!holds.contains_deletion(&id2));
        assert!(holds.contains_receipt(&id2));
        assert!(!holds.stage_deletion(obs2.clone(), &mut tx).unwrap());
        tx.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::SeqCst));

        // Retiring receipts for a specific key removes only that key's receipts and arms reload.
        let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
        holds
            .retire_receipts_at(obs2.key, &mut tx, |_| true)
            .unwrap();
        assert!(!holds.contains_receipt(&id2));
        assert!(holds.contains_receipt(&id));
        tx.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::SeqCst));
    }

    #[test]
    fn test_deletion_holds_min_cursor_floor_combines_holds_and_undecided_deletions() {
        let mut holds = DeletionHolds::default();
        let mut tx = Tx::new("client/a");

        // Protecting hold at seq 20 in generation 2.
        let obs_hold = sample_observation([1; 32], 2, 20, [10; 32]);
        let hold_id = obs_hold.id();
        holds
            .stage_put_back(sample_hold(obs_hold, true), &mut tx)
            .unwrap();

        // Non-protecting hold at seq 12 in generation 2 must NOT clamp the cursor.
        let obs_unprotected = sample_observation([2; 32], 2, 12, [11; 32]);
        holds
            .stage_put_back(sample_hold(obs_unprotected, false), &mut tx)
            .unwrap();

        // Protecting hold from earlier generation 1 must NOT clamp generation 2's cursor.
        let obs_old_gen = sample_observation([3; 32], 1, 5, [12; 32]);
        holds
            .stage_put_back(sample_hold(obs_old_gen, true), &mut tx)
            .unwrap();

        // Undated pending deletion at seq 14 must NOT clamp until dated on a feed page.
        let mut obs_undated = sample_observation([4; 32], 2, 14, [13; 32]);
        obs_undated.page_time_ms = None;
        holds.stage_deletion(obs_undated, &mut tx).unwrap();

        // Dated pending deletion already at or behind `cursor.at_service` (seq 15 <= 15) must NOT clamp.
        let obs_passed = sample_observation([5; 32], 2, 15, [14; 32]);
        holds.stage_deletion(obs_passed, &mut tx).unwrap();

        // Dated undecided deletion ahead of `at_service` at seq 18 clamps to 17.
        let obs_undecided = sample_observation([6; 32], 2, 18, [15; 32]);
        holds.stage_deletion(obs_undecided, &mut tx).unwrap();

        let cursor = Cursor {
            generation: 2,
            seq: 15,
            at_service: 15,
            deferred_since_ms: None,
            time_ms: 0,
            sent: 0,
        };
        assert_eq!(holds.min_cursor_floor(cursor, None), 17);

        // Removing the undecided deletion leaves the protecting hold at seq 20 -> floor 19.
        holds
            .remove_deletion(&([6; 32], RecordVersion::new(2, 18), [15; 32]), &mut tx)
            .unwrap();
        assert_eq!(holds.min_cursor_floor(cursor, None), 19);

        // Applying that hold's own replacement excludes it from clamping itself -> u64::MAX.
        assert_eq!(holds.min_cursor_floor(cursor, Some(&hold_id)), u64::MAX);
    }

    #[test]
    fn test_deletion_holds_renewal_changes_defer_until_apply_and_clear() {
        use pubky_dispatch_core::ident::Policy;
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::ops::{BatchRef, IdInputs, OpBody, RecordPut};
        use pubky_dispatch_core::sealed::SealedValue;

        use crate::app::events::EPOCH_LEN;
        use crate::app::records::Collection;
        use crate::app::state::DutyEpoch;

        let id_key = IdentityKey::from_secret([41; 32]);
        let writer_keys = AppKeys::from_secrets([42; 32], [43; 32]);
        let naming = id_key.naming_key();
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let coll_id = collection.id(&id_key.public(), &naming);
        let blind = naming.record_blind(&coll_id, b"rec-renew");
        let rec_key = naming
            .record_key(&coll_id, b"rec-renew", &collection.policy)
            .unwrap();
        let scope_key = id_key.scope_key(1, "sample");
        let sealed =
            SealedValue::seal(&scope_key, &id_key.public(), 1, "sample", &rec_key, b"").unwrap();
        let op = SignedOp::sign(
            &writer_keys,
            OpBody {
                identity: id_key.public(),
                app_id: Some(writer_keys.app_id_bytes()),
                generation: 1,
                batch: BatchRef {
                    id: [9; 16],
                    count: 1,
                },
                conditions: Vec::new(),
                kind: OpKind::RecordPut(RecordPut {
                    key: rec_key,
                    collection: coll_id,
                    policy: collection.policy,
                    expected_version: RecordVersion::new(1, 29),
                    value_sealed: sealed,
                    id_inputs: IdInputs { blinded_key: blind },
                }),
            },
        )
        .unwrap();
        let mut obs = sample_observation(rec_key, 1, 30, op.item_hash().unwrap());
        obs.operation = op.signed().clone();
        let id = obs.id();

        let mut holds = DeletionHolds::default();
        let mut tx = Tx::new("client/a");
        holds
            .stage_put_back(sample_hold(obs.clone(), true), &mut tx)
            .unwrap();

        // Staging a renewal put-back ending takes `&DeletionHolds` and does NOT mutate
        // in-memory maps or cursor until `RenewalChanges::apply` runs post-commit.
        let mut cursor = Cursor::default();
        let mut renew_tx = Tx::new("client/a");
        let mut changes = RenewalChanges::new(cursor);
        changes.cursor_mut().sent = 30;
        let duty = DutyCursor {
            next: 1,
            epoch: DutyEpoch {
                epoch: [1; EPOCH_LEN],
            },
        };
        holds
            .stage_ended_put_back_for_renewal(
                &obs,
                "permission_missing",
                None,
                duty,
                &mut changes,
                &mut renew_tx,
            )
            .unwrap();
        assert!(holds.contains_put_back(&id));
        assert!(!holds.contains_receipt(&id));
        assert_eq!(cursor.sent, 0);
        assert!(renew_tx.staged_next_duty().is_some());

        changes.apply(&mut cursor, &mut holds);
        assert!(!holds.contains_put_back(&id));
        assert!(holds.contains_receipt(&id));
        assert_eq!(cursor.sent, 30);

        holds.clear();
        assert!(!holds.has_pending());
        assert!(holds.deletions_is_empty());
        assert!(holds.receipts_is_empty());
        assert!(holds.put_backs_is_empty());
    }

    struct SampleProtocol(crate::app::records::Collection);

    impl crate::app::protocol::Protocol for SampleProtocol {
        fn name(&self) -> String {
            "sample".into()
        }
        fn has_keys(&self, _: &str) -> bool {
            true
        }
        fn sent_between_own_apps(&self, _: &str) -> bool {
            false
        }
        fn check_scopes(
            &self,
            _: &pubky_dispatch_core::message::Message,
            _: &AppCert,
            _: &AppCert,
        ) -> Result<(), String> {
            Ok(())
        }
        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }
        fn check_body(&self, _: &crate::app::protocol::ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(
            &self,
            _: &crate::app::protocol::ResendNeeded,
        ) -> Result<Vec<crate::app::protocol::LocalWrite>, crate::app::protocol::StoreFailure>
        {
            Ok(Vec::new())
        }
        fn missed(
            &self,
            _: &crate::app::protocol::MissedEntries,
        ) -> Result<Vec<crate::app::protocol::LocalWrite>, crate::app::protocol::StoreFailure>
        {
            Ok(Vec::new())
        }
        fn collections(&self) -> Vec<crate::app::records::Collection> {
            vec![self.0.clone()]
        }
    }

    #[tokio::test]
    async fn test_date_matching_before_earlier_owed_deletion_reloads_on_dropped_tx_and_replays() {
        use pubky_dispatch_core::ident::Policy;
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::{
            AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox,
        };

        use crate::app::records::Collection;

        let ns = "client/holds-replay";
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new(ns, store.clone());

        let id_key = IdentityKey::from_secret([71; 32]);
        let own_keys = AppKeys::from_secrets([72; 32], [73; 32]);
        let own_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let naming = id_key.naming_key();
        let doc = IdentityDoc::sign(
            &id_key,
            IdentityBody::first(
                id_key.public(),
                [1; 16],
                Inbox::new("https://dispatch.example", [2; 32]),
                IdentityPolicy::default(),
            ),
        )
        .unwrap();
        let meta = Meta {
            identity: id_key.public(),
            app_id: own_keys.app_id_bytes(),
            origin: "https://dispatch.example".into(),
            generation: 1,
            service_key: [2; 32],
        };
        let checked = CheckedWrites::default();
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let protocols = ProtocolSet::new(vec![Arc::new(SampleProtocol(collection))]).unwrap();
        let records = RecordStore::new(
            &reader, &meta, &doc, &naming, &own_cert, &checked, &protocols,
        );

        let k1 = [11; 32];
        let k2 = [22; 32];
        let h2 = [33; 32];
        let d1 = sample_observation(k1, 1, 2, [44; 32]);
        let d1_id = d1.id();
        let mut d2 = sample_observation(k2, 1, 5, h2);
        d2.written_at_ms = None;
        d2.time_proved = false;
        let d2_id = d2.id();

        let mut seed_holds = DeletionHolds::default();
        let mut seed_tx = Tx::new(ns);
        assert!(seed_holds.stage_deletion(d1, &mut seed_tx).unwrap());
        assert!(seed_holds.stage_deletion(d2, &mut seed_tx).unwrap());
        seed_tx.commit(&store).await.unwrap();

        let app_ref_5 = ApplicationRef {
            generation: 1,
            seq: 5,
            item_hash: h2,
        };

        // 1. Date D2 in a transaction that drops uncommitted: reload fires and store stays undated.
        let mut holds = DeletionHolds::load(&reader).await.unwrap();
        let reload = Arc::new(AtomicBool::new(false));
        let mut tx = Tx::new_with_reload(ns, Arc::clone(&reload));
        holds
            .date_matching(&k2, h2, 500, None, None, None, &mut tx)
            .unwrap();
        assert!(holds.has_earlier_owed_deletion(&records, k2, Some("sample"), app_ref_5));
        assert!(!tx.is_empty());
        assert!(!reload.load(Ordering::Acquire));
        drop(tx);
        assert!(reload.load(Ordering::Acquire));

        let mut reloaded = DeletionHolds::load(&reader).await.unwrap();
        let stored_d2 = reloaded.deletion_map().get(&d2_id).unwrap();
        assert_eq!(stored_d2.written_at_ms, None);
        assert!(!stored_d2.time_proved);

        // 2. Reset reload, replay date_matching, and commit cleanly.
        reload.store(false, Ordering::Release);
        let mut tx2 = Tx::new_with_reload(ns, Arc::clone(&reload));
        reloaded
            .date_matching(&k2, h2, 500, None, None, None, &mut tx2)
            .unwrap();
        tx2.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));

        let mut committed = DeletionHolds::load(&reader).await.unwrap();
        let stored_d2 = committed.deletion_map().get(&d2_id).unwrap();
        assert_eq!(stored_d2.written_at_ms, Some(500));
        assert!(stored_d2.time_proved);
        assert!(committed.has_earlier_owed_deletion(&records, k2, Some("sample"), app_ref_5));

        // 3. Removing earlier owed deletion D1 clears has_earlier_owed_deletion for D2.
        let mut tx3 = Tx::new(ns);
        assert!(
            committed
                .remove_deletion(&d1_id, &mut tx3)
                .unwrap()
                .is_some()
        );
        tx3.commit(&store).await.unwrap();
        assert!(!committed.has_earlier_owed_deletion(&records, k2, Some("sample"), app_ref_5));
    }

    #[test]
    fn test_holds_date_from_stub_check_absence_and_apply_observation_answer() {
        use pubky_dispatch_core::ident::Policy;
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::ops::{BatchRef, IdInputs, OpBody, RecordPut};
        use pubky_dispatch_core::records::{
            AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox, ListedApp, RemovedApp,
        };
        use pubky_dispatch_core::sealed::SealedValue;

        use crate::app::events::EPOCH_LEN;
        use crate::app::records::Collection;
        use crate::app::state::DutyEpoch;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let id_key = IdentityKey::from_secret([51; 32]);
        let own_keys = AppKeys::from_secrets([52; 32], [53; 32]);
        let writer_keys = AppKeys::from_secrets([54; 32], [55; 32]);
        let own_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let writer_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                writer_keys.signing_public(),
                writer_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let naming = id_key.naming_key();
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let protocols =
            ProtocolSet::new(vec![Arc::new(SampleProtocol(collection.clone()))]).unwrap();
        let coll_id = collection.id(&id_key.public(), &naming);
        let blind = naming.record_blind(&coll_id, b"rec-1");
        let rec_key = naming
            .record_key(&coll_id, b"rec-1", &collection.policy)
            .unwrap();
        let scope_key = id_key.scope_key(1, "sample");
        let sealed =
            SealedValue::seal(&scope_key, &id_key.public(), 1, "sample", &rec_key, b"").unwrap();
        let op = SignedOp::sign(
            &writer_keys,
            OpBody {
                identity: id_key.public(),
                app_id: Some(writer_keys.app_id_bytes()),
                generation: 1,
                batch: BatchRef {
                    id: [3; 16],
                    count: 1,
                },
                conditions: Vec::new(),
                kind: OpKind::RecordPut(RecordPut {
                    key: rec_key,
                    collection: coll_id,
                    policy: collection.policy.clone(),
                    expected_version: RecordVersion::new(1, 5),
                    value_sealed: sealed,
                    id_inputs: IdInputs { blinded_key: blind },
                }),
            },
        )
        .unwrap();
        let hash = op.item_hash().unwrap();
        let obs = Observation {
            key: rec_key,
            owner: "sample".into(),
            collection: "sample".into(),
            delete: DeleteBase {
                version: RecordVersion::new(1, 7),
                item_hash: hash,
            },
            operation: op.signed().clone(),
            proof: None,
            authenticated: false,
            cert: writer_cert.signed().clone(),
            generation: 1,
            seq: 7,
            page_time_ms: None,
            held: true,
            seen: None,
            predecessor: None,
            written_at_ms: None,
            time_proved: false,
        };
        let id = obs.id();
        let checked = CheckedWrites::default();
        let make_doc = |removed_at: Option<u64>| {
            let mut body = IdentityBody::first(
                id_key.public(),
                [0; 16],
                Inbox::new("https://dispatch.example", [9; 32]),
                IdentityPolicy::default(),
            );
            body.apps.push(ListedApp {
                app_id: own_cert.app_id(),
                cert: own_cert.hash(),
            });
            if let Some(distrust_from) = removed_at {
                body.removed.push(RemovedApp {
                    app_id: writer_cert.app_id(),
                    distrust_from,
                });
            }
            IdentityDoc::sign(&id_key, body).unwrap()
        };
        let doc1 = make_doc(None);
        let meta1 = Meta {
            identity: id_key.public(),
            app_id: own_cert.app_id(),
            generation: 1,
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
        };
        let meta2 = Meta {
            generation: 2,
            ..meta1.clone()
        };
        let reader = Reader::new("client/h", store.clone());
        let records1 = RecordStore::new(
            &reader, &meta1, &doc1, &naming, &own_cert, &checked, &protocols,
        );
        let records2 = RecordStore::new(
            &reader, &meta2, &doc1, &naming, &own_cert, &checked, &protocols,
        );
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [5; EPOCH_LEN],
            },
        );

        // 1. Oversized local writes from owner defer the observation back into `deletions`.
        let mut holds = DeletionHolds::default();
        let mut tx = Tx::new("client/h");
        let hold = RecordHold::from_observation(obs.clone(), 0);
        holds
            .apply_observation_answer(
                hold.clone(),
                Ok(Some(PutBack::Prepare {
                    observed: vec![LocalWrite::Put {
                        key: b"k".to_vec(),
                        value: vec![0u8; crate::app::MAX_STEP_LOCAL_BYTES + 1],
                    }],
                })),
                &records1,
                duty,
                &mut tx,
            )
            .unwrap();
        assert!(holds.contains_deletion(&id));
        assert!(!holds.contains_put_back(&id));

        // 2. Earlier-generation hold with PutBack::Prepare ends immediately with PutBackRefused.
        let mut tx = Tx::new("client/h");
        holds
            .apply_observation_answer(
                hold.clone(),
                Ok(Some(PutBack::Prepare { observed: vec![] })),
                &records2,
                duty,
                &mut tx,
            )
            .unwrap();
        assert!(!holds.contains_deletion(&id));
        assert!(!holds.contains_put_back(&id));
        assert!(holds.contains_receipt(&id));
        assert!(tx.staged_next_duty().is_some());

        // 3. Same-generation PutBack::Prepare stages waiting hold; subsequent Observe authorizes release.
        let mut holds = DeletionHolds::default();
        let mut tx = Tx::new("client/h");
        holds
            .apply_observation_answer(
                hold.clone(),
                Ok(Some(PutBack::Prepare { observed: vec![] })),
                &records1,
                duty,
                &mut tx,
            )
            .unwrap();
        assert!(holds.put_back(&id).unwrap().waited);
        let mut tx = Tx::new("client/h");
        holds
            .apply_observation_answer(
                holds.put_back(&id).unwrap().clone(),
                Ok(Some(PutBack::Observe { observed: vec![] })),
                &records1,
                duty,
                &mut tx,
            )
            .unwrap();
        assert!(!holds.contains_put_back(&id));
        assert!(holds.contains_receipt(&id));
        assert_eq!(tx.pending_state(&put_back::released_key(&obs)), Some(true));

        // 4. `check_absence`: protected hold before absence returns Ok(false); at/past returns rollback Err.
        let mut holds = DeletionHolds::default();
        let mut protected_hold = hold.clone();
        protected_hold.protects = true;
        let mut tx = Tx::new("client/h");
        holds
            .stage_validated_put_back(protected_hold, &records1, &mut tx)
            .unwrap();
        assert_eq!(
            holds
                .check_absence(
                    &records1,
                    1,
                    &rec_key,
                    FeedPosition {
                        generation: 1,
                        seq: 6
                    }
                )
                .unwrap(),
            Ok(false)
        );
        assert!(
            holds
                .check_absence(
                    &records1,
                    1,
                    &rec_key,
                    FeedPosition {
                        generation: 1,
                        seq: 7
                    }
                )
                .unwrap()
                .is_err()
        );

        // 5. `date_from_stub`: removed writer whose distrust_from <= server_time is dropped into `invalid_holds`.
        let doc_removed = make_doc(Some(500));
        let reader_removed = Reader::new("client/h", store);
        let records_removed = RecordStore::new(
            &reader_removed,
            &meta1,
            &doc_removed,
            &naming,
            &own_cert,
            &checked,
            &protocols,
        );
        let mut tx = Tx::new("client/h");
        let (_, invalid_holds) = holds
            .date_from_stub(
                &records_removed,
                StubDate {
                    generation: 1,
                    seq: 7,
                    item_hash: hash,
                    server_time: 600,
                    page_time_ms: 650,
                },
                &mut tx,
            )
            .unwrap();
        assert_eq!(invalid_holds.len(), 1);
        assert_eq!(invalid_holds[0].observation.id(), id);
    }
}
