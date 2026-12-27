//! Holding the service cursor until the collection owner verifies publication (Dispatch spec 8.2, 10.3).

use std::collections::{BTreeMap, BTreeSet};

use super::deletion::{Id, Observation};

use pubky_dispatch_core::http::{ErrorCode, Retry};
use pubky_dispatch_core::ops::{Condition, OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::shared::ApplicationRef;
use serde::{Deserialize, Serialize};

use super::batch::PendingBatch;
use super::events::Duty;
use super::order::Handover;
use super::records::{self, DeleteBase};
use super::state::{Reader, Tx};
use super::{Alarm, App, AppError, Batch, Position, ProtocolSet, PutBack, Refusal};
use crate::error::ClientError;

pub(super) const PREFIX: &str = "hold/";
pub(super) const RELEASED_PREFIX: &str = "holdend/";

fn released_key(observed: &Observation) -> String {
    observed.key_in(RELEASED_PREFIX)
}

/// A collection waiting for publication at an exact signed deletion.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub(super) struct RecordHold {
    pub(super) observation: Observation,
    pub(super) protects: bool,
    pub(super) needs_cursor: bool,
    pub(super) waited: bool,
    /// The owner has yet to save its first observation.
    pub(super) observing: bool,
    pub(super) pending: Option<PendingBatch>,
    /// Generation of the cursor included with the first conditional send.
    pub(super) cursor_generation: Option<u64>,
}

impl RecordHold {
    pub(super) fn store_key(&self) -> String {
        self.observation.key_in(PREFIX)
    }

    fn writable(&self, cert: &AppCert) -> Result<bool, AppError> {
        let policy = self.observation.put()?.policy;
        Ok(policy.allows_write(self.observation.delete.version, false, cert))
    }
    pub(super) fn condition(&self) -> Condition {
        Condition::RecordCurrent {
            key: self.observation.key,
            revision: ApplicationRef {
                generation: self.observation.generation,
                seq: self.observation.seq,
                item_hash: self.observation.delete.item_hash,
            },
            deleted: true,
        }
    }

    fn target(op: &SignedOp) -> Result<(DeleteBase, ApplicationRef, bool), AppError> {
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Err(super::corrupt());
        };
        let [
            Condition::RecordCurrent {
                key,
                revision,
                deleted,
            },
        ] = op.body().conditions.as_slice()
        else {
            return Err(super::corrupt());
        };
        if *key != put.key {
            return Err(super::corrupt());
        }
        let (revision, deleted) = (*revision, *deleted);
        Ok((
            DeleteBase {
                version: put.expected_version,
                item_hash: revision.item_hash,
            },
            revision,
            deleted,
        ))
    }

    /// A confirmed application of this owner's original direct replacement.
    fn directly_replaced_by(&self, revision: ApplicationRef) -> Result<bool, AppError> {
        let Some(pending) = self.pending.as_ref().filter(|p| p.kept_ms.is_some()) else {
            return Ok(false);
        };
        let batch = Batch::from_body(pending.body.clone())?;
        let [op] = batch.ops() else {
            return Err(super::corrupt());
        };
        Ok(op.body().generation == revision.generation
            && op.item_hash()? == revision.item_hash
            && op.body().conditions.as_slice() == std::slice::from_ref(&self.condition()))
    }

    pub(super) fn check(
        &self,
        protocols: &ProtocolSet,
        identity: &[u8; 32],
        naming: &pubky_dispatch_core::ident::NamingKey,
        own: &AppCert,
    ) -> Result<AppCert, AppError> {
        let cert = self.observation.check(protocols, identity, naming)?;
        if self.cursor_generation.is_some()
            && self.pending.as_ref().is_none_or(|p| p.kept_ms.is_none())
        {
            return Err(super::corrupt());
        }
        if let Some(pending) = &self.pending {
            let deletion = self.observation.put()?;
            let (_, op) = checked_replacement(pending, identity, own)?;
            let OpKind::RecordPut(put) = &op.body().kind else {
                return Err(super::corrupt());
            };
            let member = super::Collection::new(&self.observation.collection, deletion.policy);
            let (target, at, deleted) = Self::target(&op)?;
            let authorized = if deleted {
                op.body().conditions.contains(&self.condition())
                    && target == self.observation.delete
            } else {
                at.generation == self.observation.generation
                    && at.seq > self.observation.seq
                    && target.version == RecordVersion::new(at.generation, at.seq)
            };
            if pending.protocol.is_some()
                || pending.record_deletion.is_some()
                || op.body().generation != at.generation
                || self
                    .cursor_generation
                    .is_some_and(|g| !deleted || g != op.body().generation)
                || !authorized
                || put.key != self.observation.key
                || records::check_record_address(put, &member, identity, naming, None).is_some()
            {
                return Err(super::corrupt());
            }
        }
        Ok(cert)
    }
}

/// A replacement is one existing-record write signed by this installation.
fn checked_replacement(
    pending: &PendingBatch,
    identity: &[u8; 32],
    own: &AppCert,
) -> Result<(Batch, SignedOp), AppError> {
    let batch = Batch::from_body(pending.body.clone()).map_err(|_| super::corrupt())?;
    let [op] = batch.ops() else {
        return Err(super::corrupt());
    };
    let verified = SignedOp::verify(
        op.signed(),
        &own.signing_key(),
        identity,
        Some(&own.app_id()),
    )
    .map_err(|_| super::corrupt())?;
    if batch.cursor().is_some()
        || pending.first_send.is_some()
        || !pending.local.is_empty()
        || !pending.queued.is_empty()
        || !pending.invites.is_empty()
        || !pending.deadlines.is_empty()
        || !matches!(&op.body().kind, OpKind::RecordPut(put) if !put.expected_version.is_none() && !put.value_sealed.looks_like_delete())
    {
        return Err(super::corrupt());
    }
    Ok((batch, verified))
}

/// A sent publication whose original application is still unknown travels with a backup.
pub(super) async fn settlements(reader: &Reader) -> Result<Vec<PendingBatch>, AppError> {
    Ok(reader
        .scan::<PendingBatch>(super::batch::PENDING_PREFIX)
        .await?
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| p.record_deletion.is_some())
        .collect())
}

/// The most holds of earlier generations one commit ends (`App::end_earlier_put_backs`):
/// each writes about a kibibyte beside its kept batch, which the kept batches' own cap bounds,
/// so a generation change stays within one commit.
pub(super) const MAX_HOLDS_ENDED_PER_COMMIT: usize = 1024;

/// How the generation of a hold that [`App::end_earlier_put_backs`] ends was left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GenerationEnd {
    /// The identity declared the generation lost (Dispatch spec 12.6).
    ProviderLoss,
    /// The app followed a cooperative move or a key change in place (Dispatch spec 12.5).
    Followed,
}

impl GenerationEnd {
    /// The reason [`Duty::PutBackRefused`] gives.
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::ProviderLoss => "provider_loss",
            Self::Followed => "generation_changed",
        }
    }
}

/// The batch ID of the replacement `hold` sent, if it sent one.
fn sent_batch(hold: &RecordHold) -> Result<Option<[u8; 16]>, AppError> {
    match hold.pending.as_ref().filter(|p| p.kept_ms.is_some()) {
        Some(pending) => Batch::from_body(pending.body.clone())?
            .id()
            .map(Some)
            .ok_or_else(super::corrupt),
        None => Ok(None),
    }
}

/// Whether this observation may proceed to the ordinary record check.
pub(super) enum Publication {
    PendingObservation,
    Observed,
    Selected,
    Covered(ApplicationRef),
}

pub(super) type Holds = BTreeMap<Id, RecordHold>;

pub(super) fn at_key<'a>(
    holds: &'a Holds,
    key: &'a [u8; 32],
) -> impl Iterator<Item = &'a RecordHold> {
    holds
        .range((*key, RecordVersion::NONE, [0; 32])..)
        .take_while(move |(id, _)| &id.0 == key)
        .map(|(_, hold)| hold)
}

pub(super) async fn load(reader: &Reader) -> Result<Holds, AppError> {
    let mut holds = Holds::new();
    for (suffix, hold) in reader.scan::<RecordHold>(PREFIX).await? {
        if hold.store_key().strip_prefix(PREFIX) != Some(&suffix)
            || holds.insert(hold.observation.id(), hold).is_some()
        {
            return Err(super::corrupt());
        }
    }
    Ok(holds)
}

/// Calls left out of a restore and the sent replacements whose outcomes are still unknown.
#[derive(Default)]
pub(super) struct SkippedHolds {
    pub(super) ids: BTreeSet<Id>,
    pub(super) receipts: super::deletion::Receipts,
    sent: BTreeMap<[u8; 16], RecordHold>,
    pub(super) released: BTreeMap<Id, (RecordHold, bool)>,
}

impl SkippedHolds {
    fn skip(&mut self, hold: RecordHold) -> Result<(), AppError> {
        self.ids.insert(hold.observation.id());
        if let Some(id) = sent_batch(&hold)? {
            let kept = self.sent.entry(id).or_insert_with(|| hold.clone());
            if kept.pending.as_ref().map(|p| &p.body) != hold.pending.as_ref().map(|p| &p.body) {
                return Err(super::corrupt());
            }
            kept.cursor_generation = kept.cursor_generation.or(hold.cursor_generation);
        }
        Ok(())
    }
}

/// An in-place restore keeps the work the installation accepted after the backup as
/// well as the backup's. The next verified page reconciles its service cursor.
pub(super) async fn restore(
    previous: Option<(&Reader, Holds)>,
    backed_up: &[RecordHold],
    protocols: &ProtocolSet,
    meta: &super::state::Meta,
    cert: &AppCert,
    grants: &super::deletion::RestoreGrants<'_>,
    layers: &[super::ProtocolLayer],
) -> Result<(Holds, SkippedHolds), AppError> {
    let mut holds = Holds::new();
    let mut skipped = SkippedHolds::default();
    for hold in backed_up {
        let writer = hold.check(protocols, &meta.identity, grants.naming, cert)?;
        let mut hold = hold.clone();
        if !hold.observation.restore_evidence(grants, &writer)? {
            skipped.skip(hold)?;
            continue;
        }
        hold.observing |= !layers
            .iter()
            .any(|layer| layer.protocol == hold.observation.owner);
        if holds.insert(hold.observation.id(), hold).is_some() {
            return Err(super::corrupt());
        }
    }
    if let Some((reader, local_holds)) = previous {
        let lost = super::identity::held_copy(reader, &meta.identity)
            .await?
            .and_then(|(doc, _)| doc.body().recovery_from);
        let cursor: Option<super::state::Cursor> = reader.get(super::key::CURSOR).await?;
        for hold in backed_up {
            let deletion = &hold.observation;
            if lost.is_some_and(|g| deletion.generation <= g) {
                holds.remove(&deletion.id());
                continue;
            }
            // A local unanswered observation precedes a prepared replacement in the backup.
            // A completed release, by contrast, ends the old hold.
            let passed = cursor
                .is_some_and(|c| c.generation >= deletion.generation && c.seq >= deletion.seq);
            let absent = !local_holds.contains_key(&deletion.id())
                && !reader.exists(&deletion.store_key()).await?;
            let (released, receipt) = if absent {
                let released = reader.get::<()>(&released_key(deletion)).await?;
                let receipt_key = deletion.key_in(super::deletion::RECEIPTS);
                let receipt = reader.get::<super::deletion::Receipt>(&receipt_key).await?;
                if let Some(receipt) = &receipt
                    && (!receipt.valid()
                        || receipt.store_key() != receipt_key
                        || receipt.owner != deletion.owner)
                {
                    return Err(super::corrupt());
                }
                (released, receipt)
            } else {
                (None, None)
            };
            if absent
                && (released.is_some()
                    || receipt.is_some()
                    || passed
                    || records::HeldRecord::registered(
                        reader.get(&records::record_key_of(&deletion.key)).await?,
                        &deletion.key,
                        &meta.identity,
                        grants.naming,
                        protocols,
                        None,
                        &super::checked::CheckedWrites::default(),
                    )?
                    .and_then(|r| r.delete_base())
                        == Some(deletion.delete))
            {
                if let Some(receipt) = receipt {
                    skipped.receipts.insert(deletion.id(), receipt);
                }
                if released.is_some() || skipped.receipts.contains_key(&deletion.id()) {
                    if let Some(id) = sent_batch(hold)? {
                        skipped.sent.remove(&id);
                    }
                    skipped
                        .released
                        .insert(deletion.id(), (hold.clone(), released.is_some()));
                }
                holds.remove(&deletion.id());
            }
        }
        for (key, mut hold) in local_holds {
            let writer = hold.check(protocols, &meta.identity, grants.naming, cert)?;
            if !hold.observation.retain_local(grants, &writer)? {
                skipped.skip(hold)?;
                continue;
            }
            let same = holds.get(&key);
            if let Some(backup) = same {
                if hold.observation.page_time_ms.is_none()
                    && backup.observation.page_time_ms.is_some()
                {
                    hold.observation.page_time_ms = backup.observation.page_time_ms;
                    hold.protects = backup.protects;
                }
                if hold.pending.as_ref().is_none_or(|p| p.kept_ms.is_none())
                    && backup.pending.as_ref().is_some_and(|p| p.kept_ms.is_some())
                {
                    hold.pending = backup.pending.clone();
                    hold.cursor_generation = backup.cursor_generation;
                }
            }
            hold.observing = same.is_none_or(|backup| {
                backup.observing || backup.observation.page_time_ms != hold.observation.page_time_ms
            });
            holds.insert(key, hold);
        }
    }
    // Only a hold of the restored generation protects a position, so only those share one
    // sequence of positions. One of an earlier generation, from the backup or the store,
    // protects nothing and waits for no cursor: it ends at its observation or at the first
    // try that meets it (`App::end_earlier_put_backs`), its replacement kept or dropped there.
    let mut positions = std::collections::BTreeSet::new();
    for hold in holds.values_mut() {
        if hold.observation.generation < meta.generation {
            hold.protects = false;
        }
        if hold.protects && !positions.insert(hold.observation.seq) {
            return Err(super::corrupt());
        }
        hold.needs_cursor = hold.protects;
    }
    Ok((holds, skipped))
}

fn waits(error: &AppError) -> bool {
    error.failed_on_the_way()
        || matches!(error, AppError::Refused(Refusal::NotNow(_)))
        || error
            .code()
            .is_some_and(|code| code == ErrorCode::TooLarge || code.retry() != Retry::No)
        // An unknown code whose status asks to try again later (Dispatch wire 7.6).
        || matches!(
            error.unkept(),
            AppError::Dispatch(answer @ ClientError::UnknownCode { .. })
                if answer.retry().is_some()
        )
}

impl App {
    pub(super) async fn end_skipped_publications(
        &mut self,
        mut skipped: SkippedHolds,
        previous: Option<&Reader>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        for (id, mut hold) in skipped.sent {
            let cursor = hold.cursor_generation.map(|g| (g, hold.observation.seq));
            if self
                .restore_replacement_end(previous, &id, cursor, tx)
                .await?
            {
                continue;
            }
            if let Some(kept) = self.state.put_backs.get_mut(&hold.observation.id())
                && kept.pending.as_ref().is_some_and(|p| {
                    hold.pending
                        .as_ref()
                        .is_some_and(|sent| sent.body == p.body)
                })
            {
                kept.cursor_generation = kept.cursor_generation.or(hold.cursor_generation);
                if kept.pending.as_ref().is_some_and(|p| p.kept_ms.is_none()) {
                    kept.pending = hold.pending;
                }
                continue;
            }
            if let Some(Some(mut pending)) =
                tx.pending_get::<PendingBatch>(&super::batch::pending_key(&id))?
            {
                if let Some(seq) = self.sent_cursor_move(&mut hold) {
                    pending.cursor_seq = Some(seq);
                    super::batch::put_kept(tx, &id, &pending)?;
                }
                continue;
            }
            self.displace_publication(&mut hold, None, tx).await?;
        }
        for (key, (hold, _)) in skipped.released {
            if let Some(id) = sent_batch(&hold)? {
                let cursor = hold.cursor_generation.map(|g| (g, hold.observation.seq));
                self.restore_replacement_end(previous, &id, cursor, tx)
                    .await?;
            }
            self.state.put_backs.remove(&key);
            let has_receipt = tx
                .renewal
                .as_ref()
                .map_or(&self.state.deletion_receipts, |r| &r.receipts)
                .contains_key(&key);
            if let Some(receipt) = skipped.receipts.remove(&key) {
                let receipts = tx
                    .renewal
                    .as_mut()
                    .map_or(&mut self.state.deletion_receipts, |r| &mut r.receipts);
                receipts.insert(key, receipt);
            } else if !has_receipt {
                self.keep_ended_receipt(&hold.observation, tx)?;
            }
        }
        Ok(())
    }

    pub(super) async fn restore_record_settlements(
        &mut self,
        backed_up: &[PendingBatch],
        previous: Option<&Reader>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let mut candidates = backed_up.to_vec();
        if let Some(reader) = previous {
            candidates.extend(settlements(reader).await?);
        }
        candidates.sort_by_key(|pending| pending.queued_n);
        let mut kept_bytes = 0;
        let mut ended: std::collections::BTreeSet<[u8; 16]> = std::collections::BTreeSet::new();
        for pending in candidates {
            let delete = pending.record_deletion.ok_or_else(super::corrupt)?;
            let owner = pending.protocol.as_deref().ok_or_else(super::corrupt)?;
            let protocol = self.protocols.get(owner).ok_or_else(super::corrupt)?;
            let identity = &self.state.meta.identity;
            let (batch, op) = checked_replacement(&pending, identity, &self.state.cert)?;
            let id = batch.id().ok_or_else(super::corrupt)?;
            let OpKind::RecordPut(put) = &op.body().kind else {
                return Err(super::corrupt());
            };
            let (target, at, deleted) = RecordHold::target(&op)?;
            let target_matches = op.body().generation == at.generation
                && target.version == RecordVersion::new(at.generation, at.seq)
                && if deleted {
                    target == delete
                } else {
                    at.generation == delete.version.generation && at.seq > delete.version.version
                };

            let owns_record = protocol.collections().iter().any(|collection| {
                records::check_record_address(put, collection, identity, &self.state.naming, None)
                    .is_none()
            });
            // A cursor move it carried went through its own delete, never past it.
            let cursor_matches = pending
                .cursor_seq
                .is_none_or(|seq| deleted && seq == at.seq);
            if pending.kept_ms.is_none()
                || delete.version.is_none()
                || !target_matches
                || !owns_record
                || !cursor_matches
            {
                return Err(super::corrupt());
            }
            // A copy of one already ended here, as one of a lost sequence, ends once.
            if ended.contains(&id) {
                continue;
            }
            if let Some(Some(other)) =
                tx.pending_get::<PendingBatch>(&super::batch::pending_key(&id))?
            {
                if other.body != pending.body
                    || other.local != pending.local
                    || other.protocol != pending.protocol
                    || other.record_deletion != Some(delete)
                    || other.kept_ms != pending.kept_ms
                {
                    return Err(super::corrupt());
                }
                // Of two copies, the one that knows of a cursor move keeps it.
                if other.cursor_seq < pending.cursor_seq {
                    let mut merged = other;
                    merged.cursor_seq = pending.cursor_seq;
                    super::batch::put_kept(tx, &id, &merged)?;
                }
                continue;
            }

            let duty = (put.key, delete.version, delete.item_hash);
            if let Some(hold) = self.state.put_backs.get_mut(&duty)
                && hold
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.body == pending.body)
            {
                hold.pending = None;
                hold.cursor_generation = None;
                if let Some(reader) = previous
                    && reader
                        .get::<PendingBatch>(&super::batch::pending_key(&id))
                        .await?
                        .is_some_and(|p| {
                            p.body == pending.body && p.record_deletion == Some(delete)
                        })
                    && !reader.exists(&hold.store_key()).await?
                    && !reader.exists(&hold.observation.store_key()).await?
                {
                    self.state.put_backs.remove(&duty);
                }
            }
            // One of a sequence the restored identity declares lost can never be settled:
            // the new sequence holds no batch of it (Dispatch spec 12.6). Dropped, its outcome
            // unknown, and told, from the backup alone: the store being replaced is not read.
            if !self.current_sequence(op.body().generation) {
                ended.insert(id);
                self.end_kept_batch(
                    &id,
                    &pending,
                    super::kept::Ended::Dropped(super::KeptBatchDrop::Uncertain),
                    tx,
                )?;
                self.keep_duty_for(
                    tx,
                    vec![owner.to_owned()],
                    Duty::KeptBatchDropped { batch_id: id },
                )?;
                continue;
            }
            Self::stage_signed_batch(&id, &pending, &batch, &mut kept_bytes, tx)?;
        }
        Ok(())
    }

    pub(super) async fn retry_put_backs(
        &mut self,
        attempted: &mut std::collections::BTreeSet<Id>,
        budget: &super::CallBudget,
    ) -> Result<(), AppError> {
        let mut due: Vec<_> = self
            .state
            .put_backs
            .values()
            .map(|hold| (hold.observation.seq, hold.observation.id()))
            .collect();
        due.sort_unstable();
        for (_, key) in due {
            self.check_deletion_grants(key..=key).await?;
            let Some(hold) = self.state.put_backs.get(&key).cloned() else {
                continue;
            };
            // A hold of an earlier generation waits for no cursor: its try ends it.
            let waits_for_cursor = hold.needs_cursor && !self.can_only_end(&hold);
            if waits_for_cursor || hold.observing || attempted.contains(&key) {
                continue;
            }
            // The read's first is tried whatever the time, as in its other steps, so that no
            // read after another leaves them all.
            if !attempted.is_empty() && self.spent(budget) {
                break;
            }
            attempted.insert(key);
            Box::pin(self.try_put_back(hold)).await?;
        }
        Ok(())
    }

    /// Whether `hold` is of a generation before the app's: no later write of that generation
    /// can follow, so it can only end, at its observation or its next try (Dispatch spec 10.3).
    /// Every path that would protect, ask its owner about, select, displace or wait for a
    /// hold asks this first.
    pub(super) fn can_only_end(&self, hold: &RecordHold) -> bool {
        hold.observation.generation < self.state.meta.generation
    }

    pub(super) async fn saw_put_back_write(
        &mut self,
        key: &[u8; 32],
        due: Option<&Id>,
        revision: ApplicationRef,
        write: Option<(&records::Accepted, Option<&super::RecordRepair>)>,
        feed_time: Option<(u64, Option<u64>)>,
        tx: &mut Tx,
    ) -> Result<Publication, AppError> {
        let id = due.copied().or_else(|| {
            at_key(&self.state.put_backs, key)
                .find(|h| {
                    h.observation.generation == revision.generation
                        && h.observation.seq == revision.seq
                })
                .or_else(|| at_key(&self.state.put_backs, key).next())
                .map(|h| h.observation.id())
        });
        let Some(mut hold) = id.and_then(|id| self.state.put_backs.get(&id)).cloned() else {
            return Ok(Publication::Observed);
        };
        // A write of the record says nothing to a hold that can only end: its observation or
        // its next try ends it, naming any replacement sent.
        if self.can_only_end(&hold) {
            return Ok(Publication::Observed);
        }
        let hold_id = hold.observation.id();
        let original = &hold.observation;
        if revision.generation == original.generation
            && revision.seq == original.seq
            && revision.item_hash == original.delete.item_hash
        {
            if !hold.protects
                && let Some((time, stub_time)) = feed_time
                && revision.seq > self.state.cursor.seq
            {
                hold.protects = true;
                if let Some((write, _)) = write {
                    write.confirm_deletion(&mut hold.observation);
                } else {
                    // The feed has verified the chain stub at this hash and position.
                    hold.observation.authenticated = true;
                    if let Some(at) = stub_time {
                        hold.observation.date(at);
                    }
                }
                hold.observation.page_time_ms = Some(time);
                let doc = &self.state.own_doc;
                let writer = hold.check(
                    &self.protocols,
                    &doc.identity(),
                    &self.state.naming,
                    &self.state.cert,
                )?;
                if !hold.observation.role_counts(&writer, Some(doc))? {
                    self.displace_publication(&mut hold, None, tx).await?;
                    self.forget_put_back(&hold_id, tx)?;
                    if !self.state.deletions.contains_key(&hold_id) {
                        self.keep_duty(
                            tx,
                            Duty::RestoreLeftBehind {
                                duty_events: 0,
                                owed_calls: 1,
                                record_edits: 0,
                            },
                        )?;
                    }
                    return Ok(Publication::Observed);
                }
                self.take_put_back_observation(hold, tx)?;
            }
        } else if let Some((write, repair)) = write
            && write.value().is_some()
            && self.feed_order(revision.generation, revision.seq)
                > self.feed_order(original.generation, original.seq)
        {
            if self
                .drop_invalid_put_back(&hold_id, Some(write.revision()), tx)
                .await?
            {
                return Ok(Publication::Observed);
            }
            if hold.observing {
                return Ok(Publication::PendingObservation);
            }
            if hold.protects
                || hold.observation.page_time_ms.is_some()
                || hold.observation.seq <= self.state.cursor.seq
            {
                let decision = match write.check_publication(self, &hold.observation, repair, tx) {
                    Ok(Some(decision)) => decision,
                    Ok(None) | Err(AppError::Protocol(_)) => return Ok(Publication::Observed),
                    Err(error) => return Err(error),
                };
                let deletion = original.revision();
                let id = original.id();
                let current = write.revision();
                let decision = if hold.directly_replaced_by(current)? {
                    super::PutBackSuccessor::Covered
                } else {
                    decision
                };
                match decision {
                    super::PutBackSuccessor::Covered => {
                        self.displace_publication(&mut hold, Some(current), tx)
                            .await?;
                        self.forget_put_back(&id, tx)?;
                        if hold.protects
                            && !hold.needs_cursor
                            && self.state.cursor.seq >= hold.observation.seq.saturating_sub(1)
                        {
                            self.advance_feed_cursor(hold.observation.seq, None, tx)?;
                            tx.put(super::key::CURSOR, &self.state.cursor)?;
                        }
                        return Ok(Publication::Covered(deletion));
                    }
                    super::PutBackSuccessor::Merge { value } if write.value() != Some(&value) => {
                        let selected = self
                            .select_publication(&mut hold, current, false, &value, tx)
                            .await?;
                        self.keep_put_back(hold, tx)?;
                        if selected {
                            return Ok(Publication::Selected);
                        }
                    }
                    _ if hold.pending.is_some() => {
                        self.keep_unselected(&mut hold, current, tx).await?;
                        self.keep_waiting(hold, tx)?;
                    }
                    _ => (),
                }
            }
        }
        Ok(Publication::Observed)
    }

    /// Preserve the exact first submission when a different publication may satisfy the
    /// duty. Only its own result or its authenticated application settles that operation.
    pub(super) async fn displace_publication(
        &mut self,
        hold: &mut RecordHold,
        current: Option<ApplicationRef>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let moved = self.sent_cursor_move(hold);
        let Some(mut pending) = hold.pending.take().filter(|p| p.kept_ms.is_some()) else {
            return Ok(());
        };
        // The cursor move its first send may have made goes with the batch, kept or ended
        // (`App::end_kept_batch`).
        pending.cursor_seq = moved;
        let batch = Batch::from_body(pending.body.clone())?;
        let [op] = batch.ops() else {
            return Err(super::corrupt());
        };
        let hash = op.item_hash()?;
        let id = batch.id().ok_or_else(super::corrupt)?;
        pending.protocol = Some(hold.observation.owner.clone());
        if current.is_some_and(|at| at.generation == op.body().generation && at.item_hash == hash) {
            return self.end_kept_batch(&id, &pending, super::kept::Ended::Applied, tx);
        }
        let (_, base, _) = RecordHold::target(op)?;
        if current.is_none_or(|at| at == base) || !self.answer_decides(pending.kept_ms) {
            // An original-result retry is safe only if its old comparison cannot still
            // apply. A released or expired submission with no proof remains uncertain.
            return self.kept_batch_dropped(&id, &pending, &batch, tx).await;
        }
        pending.record_deletion = Some(hold.observation.delete);
        self.stage_kept_batch(&id, &mut pending, &batch, tx).await
    }

    /// The `seq` a hold's first send carried the cursor to, if it carried one, taken off the
    /// hold: the service may hold the cursor there (Dispatch spec 8.3). Of a lost sequence it
    /// counts for nothing ([`App::end_kept_batch`], [`App::furthest_sent`]).
    fn sent_cursor_move(&self, hold: &mut RecordHold) -> Option<u64> {
        hold.cursor_generation.take().map(|_| hold.observation.seq)
    }

    /// A repeat of an unanswered operation can still take effect while its exact
    /// target remains current. Leave it under the owner's hold until authorized.
    async fn keep_unselected(
        &mut self,
        hold: &mut RecordHold,
        current: ApplicationRef,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(pending) = &hold.pending
            && pending.kept_ms.is_some()
            && self.answer_decides(pending.kept_ms)
        {
            let batch = Batch::from_body(pending.body.clone())?;
            let [op] = batch.ops() else {
                return Err(super::corrupt());
            };
            if RecordHold::target(op)?.1 == current {
                return Ok(());
            }
        }
        self.displace_publication(hold, Some(current), tx).await
    }

    /// Sign only against the authenticated application the protocol just inspected. A
    /// repeated decision for the same value keeps the exact original operation and ID.
    async fn select_publication(
        &mut self,
        hold: &mut RecordHold,
        at: ApplicationRef,
        deleted: bool,
        value: &[u8],
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let mut put = hold.observation.put()?;
        let collection = super::Collection::new(&hold.observation.collection, put.policy.clone());
        let seen: Option<records::SeenMark> =
            self.read_in(&records::seen_key(&put.key), tx).await?;
        if value.len() > pubky_dispatch_core::sealed::MAX_JSON_LEN
            || records::refuse_unmarkable(
                &self.protocols,
                &self.state,
                put.key,
                &collection,
                value,
                seen.as_ref().map(|mark| mark.mark.as_slice()),
            )
            .is_err()
        {
            self.keep_unselected(hold, at, tx).await?;
            return Ok(false);
        }
        let when = Condition::RecordCurrent {
            key: hold.observation.key,
            revision: at,
            deleted,
        };
        if let Some(pending) = &hold.pending {
            let batch = Batch::from_body(pending.body.clone())?;
            let [op] = batch.ops() else {
                return Err(super::corrupt());
            };
            let OpKind::RecordPut(put) = &op.body().kind else {
                return Err(super::corrupt());
            };
            let sealed = &put.value_sealed;
            if op.body().conditions.as_slice() == std::slice::from_ref(&when)
                && op.body().generation == self.state.meta.generation
                && sealed.data_epoch == self.state.own_doc.data_epoch()
                && (pending.kept_ms.is_none() || self.answer_decides(pending.kept_ms))
                && let Some(key) = self.state.scope_keys.get(sealed.data_epoch, &sealed.scope)
                && matches!(sealed.open(&key, &self.state.meta.identity, &put.key)?,
                    pubky_dispatch_core::sealed::RecordValue::Json(bytes) if bytes.as_slice() == value)
            {
                return Ok(true);
            }
        }
        self.keep_unselected(hold, at, tx).await?;
        if hold.pending.is_some() {
            return Ok(false);
        }
        put.expected_version = if deleted {
            hold.observation.delete.version
        } else {
            RecordVersion::new(at.generation, at.seq)
        };
        put.value_sealed = match records::seal_record(
            &self.state,
            &put.policy,
            put.expected_version,
            &put.key,
            Some(value),
        ) {
            Ok(sealed) => sealed,
            Err(
                AppError::InvalidData(_)
                | AppError::Refused(Refusal::Usage(_) | Refusal::NotNow(_)),
            ) => return Ok(false),
            Err(error) => return Err(error),
        };
        let batch = self.sign_ops(vec![(vec![when], OpKind::RecordPut(put))], None)?;
        hold.pending = Some(PendingBatch {
            body: batch.body().to_vec(),
            ..PendingBatch::default()
        });
        Ok(true)
    }

    pub(super) async fn try_put_back(&mut self, hold: RecordHold) -> Result<(), AppError> {
        if hold.observation.generation > self.state.meta.generation {
            return Ok(());
        }
        // A try that meets a hold of an earlier generation ends that hold alone, in a commit
        // of its own: the others end at their own tries.
        if self.can_only_end(&hold) {
            let mut tx = self.tx()?;
            self.end_earlier_put_back(hold.observation.id(), &mut None, &mut tx)
                .await?;
            return self.commit(tx).await;
        }
        let id = hold.observation.id();
        self.check_deletion_grants(id..=id).await?;
        let Some(mut hold) = self.state.put_backs.get(&id).cloned() else {
            return Ok(());
        };
        if !hold.writable(&self.state.cert)? {
            return self
                .refuse_put_back(hold.observation.id(), "permission_missing")
                .await;
        }
        if hold.protects
            && !self.order.ready_at(
                &self.state,
                &hold.observation.owner,
                self.feed_order(hold.observation.generation, hold.observation.seq),
                Handover::Through,
            )
        {
            return Ok(());
        }
        if !hold.protects
            && hold.observation.page_time_ms.is_none()
            && hold.observation.seq > self.state.cursor.seq
        {
            return Ok(());
        }
        // Before the try keeps anything, a copy left behind learns of its pause (Dispatch
        // spec 3.6). A failed look leaves the hold to a later read.
        match self.check_own_key().await {
            Err(error) if waits(&error) => return Ok(()),
            looked => {
                looked?;
            }
        }
        let write = match self.current_put_back_write(&hold.observation).await {
            Ok(Some(write)) => write,
            Ok(None) => {
                // Reading the record may have refreshed `own_doc` and refused the current
                // delete; recheck the original delete's grant so the hold does not stay pending.
                self.check_deletion_grants(id..=id).await?;
                return Ok(());
            }
            Err(error) if waits(&error) || error.code() == Some(ErrorCode::PermissionMissing) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let current = write.revision();
        let deleted = current == hold.observation.revision();
        let mut tx = self.tx()?;
        let mut selected = false;
        if deleted {
            let changed = write.confirm_deletion(&mut hold.observation);
            let doc = &self.state.own_doc;
            let writer = hold.check(
                &self.protocols,
                &doc.identity(),
                &self.state.naming,
                &self.state.cert,
            )?;
            if !hold.observation.role_counts(&writer, Some(doc))? {
                self.displace_publication(&mut hold, Some(current), &mut tx)
                    .await?;
                self.forget_put_back(&id, &mut tx)?;
                if !self.state.deletions.contains_key(&id) {
                    self.keep_duty(
                        &mut tx,
                        Duty::RestoreLeftBehind {
                            duty_events: 0,
                            owed_calls: 1,
                            record_edits: 0,
                        },
                    )?;
                }
                return self.commit(tx).await;
            }
            let signed =
                SignedOp::peek(&hold.observation.operation).map_err(|_| super::corrupt())?;
            match self.consult_deletion(&hold.observation, &signed, &tx) {
                Ok(Some(PutBack::Observe { .. })) => {
                    self.displace_publication(&mut hold, Some(current), &mut tx)
                        .await?;
                    self.keep_authorized_release(&hold.observation, &mut tx)?;
                    self.forget_put_back(&id, &mut tx)?;
                }
                Ok(Some(PutBack::Write { value, .. }))
                    if hold.observation.authenticated
                        && hold.observation.generation == self.state.meta.generation
                        && signed.body().generation == current.generation
                        && hold.observation.delete.version
                            == RecordVersion::new(current.generation, current.seq) =>
                {
                    selected = self
                        .select_publication(&mut hold, current, true, &value, &mut tx)
                        .await?;
                    self.keep_put_back(hold, &mut tx)?;
                }
                Ok(_) | Err(AppError::Protocol(_)) if hold.pending.is_some() => {
                    self.keep_unselected(&mut hold, current, &mut tx).await?;
                    self.keep_waiting(hold, &mut tx)?;
                }
                Ok(_) | Err(AppError::Protocol(_)) if changed => {
                    self.keep_put_back(hold, &mut tx)?
                }
                Ok(_) | Err(AppError::Protocol(_)) => (),
                Err(error) => return Err(error),
            }
        } else {
            selected = self.take_publication_candidate(write, &id, &mut tx).await?;
        }
        // Only a decision staged by this covering read may send. Another owner can
        // still have an earlier ordered handover, even with a previously signed batch.
        if !tx.is_empty() {
            self.commit(tx).await?;
        }
        if !selected {
            return Ok(());
        }
        let mut hold = self
            .state
            .put_backs
            .get(&id)
            .cloned()
            .ok_or_else(super::corrupt)?;
        let Some(pending) = hold.pending.as_ref() else {
            return Ok(());
        };
        let body = Batch::from_body(pending.body.clone())?;
        let [op] = body.ops() else {
            return Err(super::corrupt());
        };
        let (_, at, target_deleted) = RecordHold::target(op)?;
        if at != current
            || deleted != target_deleted
            || op.body().generation != self.state.meta.generation
        {
            return Ok(());
        }
        let first = pending.kept_ms.is_none();
        // Only the original conditional application may move the cursor through its own
        // deletion. A duplicate returns the original proofs before interpreting a cursor.
        let cursor = if first {
            let seq = hold.observation.seq;
            hold.cursor_generation = (deleted
                && hold.protects
                && self.state.cursor.seq >= seq.saturating_sub(1)
                && self.state.cursor.at_service < seq
                && self.put_back_limit(Some(&id)) >= seq)
                .then_some(self.state.cursor.generation);
            hold.pending.as_mut().ok_or_else(super::corrupt)?.kept_ms = Some(self.kept_stamp());
            let mut tx = self.tx()?;
            self.keep_put_back(hold.clone(), &mut tx)?;
            self.commit(tx).await?;
            hold.cursor_generation
                .map(|generation| Position { generation, seq })
        } else {
            None
        };
        let batch = Batch::new(body.ops().to_vec(), cursor)?;
        let bounded = self.bound_service_cursor(&batch, Some(&id))?;
        match self
            .submit_body(bounded.as_ref().unwrap_or(&batch), None)
            .await
        {
            Ok(answer) => {
                let proof = answer.proofs.first().ok_or_else(super::corrupt)?;
                let mut tx = self.tx()?;
                self.cache_own_write(op, proof, &mut tx).await?;
                // The successful reply can confirm the first-send cursor. Its position
                // and chain proof survive the very commit that retires the signed hold.
                tx.put(super::key::CURSOR, &self.state.cursor)?;
                if let Some(chain) = self.state.chain.as_mut() {
                    chain.write(&mut tx)?;
                }
                self.commit(tx).await
            }
            Err(error)
                if matches!(
                    error.code(),
                    Some(
                        ErrorCode::Conflict
                            | ErrorCode::StaleKey
                            | ErrorCode::StaleEpoch
                            | ErrorCode::StaleGeneration
                    )
                ) && self.answer_decides(hold.pending.as_ref().and_then(|p| p.kept_ms)) =>
            {
                // The signed refusal decides this exact submission. The next attempt
                // must consult the current application and its owner afresh.
                let Some(mut hold) = self.state.put_backs.get(&id).cloned() else {
                    return Ok(());
                };
                if hold.pending.as_ref().is_some_and(|p| p.body == body.body()) {
                    hold.pending = None;
                    hold.cursor_generation = None;
                    let mut tx = self.tx()?;
                    self.keep_waiting(hold, &mut tx)?;
                    self.commit(tx).await?;
                }
                Ok(())
            }
            Err(error) if waits(&error) => {
                if !hold.waited {
                    let mut tx = self.tx()?;
                    self.keep_waiting(hold, &mut tx)?;
                    self.commit(tx).await?;
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(super) async fn release_put_backs_on_leave(&mut self) -> Result<(), AppError> {
        while let Some(&key) = self.state.put_backs.keys().next() {
            self.refuse_put_back(key, "left").await?;
        }
        Ok(())
    }

    pub(super) fn keep_authorized_release(
        &mut self,
        observed: &Observation,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        tx.put(&released_key(observed), &())?;
        self.keep_ended_receipt(observed, tx)
    }

    /// Release a record replacement after its protocol was told that the write waits
    /// and the owner agrees it may pass that deletion (Dispatch spec 10.3).
    ///
    /// # Errors
    ///
    /// A usage refusal if this signed deletion has no waiting replacement, or a store failure.
    pub async fn release_put_back(
        &mut self,
        key: &[u8; 32],
        version: RecordVersion,
        item_hash: &[u8; 32],
    ) -> Result<(), AppError> {
        self.ready_local().await?;
        let delete = DeleteBase {
            version,
            item_hash: *item_hash,
        };
        let id = (*key, delete.version, delete.item_hash);
        let Some(hold) = self
            .state
            .put_backs
            .get(&id)
            .filter(|hold| hold.waited && !hold.observing)
            .cloned()
        else {
            return Err(Refusal::Usage("no waiting replacement at this record".into()).into());
        };
        let mut tx = self.tx()?;
        let op = SignedOp::peek(&hold.observation.operation).map_err(|_| super::corrupt())?;
        if !matches!(
            self.consult_deletion(&hold.observation, &op, &tx)?,
            Some(PutBack::Observe { .. })
        ) {
            return Err(Refusal::NotNow("the collection still requires publication".into()).into());
        }
        let mut hold = hold;
        self.displace_publication(&mut hold, None, &mut tx).await?;
        self.keep_authorized_release(&hold.observation, &mut tx)?;
        self.forget_put_back(&id, &mut tx)?;
        self.commit(tx).await
    }

    /// A protected deletion sets the earliest position that can speak for this key.
    /// At or beyond that point the service still owes the record (Dispatch spec 10.3).
    pub(super) async fn put_back_absence_is_current(
        &mut self,
        key: &[u8; 32],
        through: super::FeedPosition,
    ) -> Result<bool, AppError> {
        let mut current = true;
        let mut protected = false;
        // Only a hold of the cursor's generation protects, as only it bounds the cursor.
        let generation = self.state.cursor.generation;
        for hold in at_key(&self.state.put_backs, key)
            .filter(|h| h.protects && h.observation.generation == generation)
        {
            if !self
                .state
                .cert
                .holds_scope(&hold.observation.put()?.policy.read_scope)
            {
                return Ok(false);
            }
            let at = super::FeedPosition {
                generation: hold.observation.generation,
                seq: hold.observation.seq,
            };
            if hold.needs_cursor || !self.covers(through, at) {
                current = false;
                continue;
            }
            protected = true;
            break;
        }
        if protected {
            let reason = "Dispatch spec 10.3: a record held for replacement is absent".into();
            return Err(self.raise(Alarm::Rollback { reason }).await);
        }
        Ok(current)
    }

    pub(super) fn keep_waiting(
        &mut self,
        mut hold: RecordHold,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if !hold.waited {
            let duty = Duty::PutBackWaits {
                key: hold.observation.key,
                delete: hold.observation.delete,
            };
            self.keep_duty_for(tx, vec![hold.observation.owner.clone()], duty)?;
            hold.waited = true;
        }
        self.keep_put_back(hold, tx)
    }

    async fn refuse_put_back(&mut self, key: Id, reason: &str) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        self.discard_put_back(key, reason, &mut tx).await?;
        self.commit(tx).await
    }

    pub(super) async fn discard_put_back(
        &mut self,
        key: Id,
        reason: &str,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let sent = match self.state.put_backs.get(&key) {
            Some(hold) => sent_batch(hold)?,
            None => return Err(super::corrupt()),
        };
        self.end_put_back(key, reason, sent, tx).await
    }

    /// End the hold `key` and tell its owner, naming the replacement `sent`, if one was.
    async fn end_put_back(
        &mut self,
        key: Id,
        reason: &str,
        sent: Option<[u8; 16]>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let mut hold = self
            .state
            .put_backs
            .get(&key)
            .cloned()
            .ok_or_else(super::corrupt)?;
        self.displace_publication(&mut hold, None, tx).await?;
        let deletion = &hold.observation;
        let duty = Duty::PutBackRefused {
            key: key.0,
            delete: deletion.delete,
            reason: reason.to_owned(),
            batch_id: sent.map(|id| pubky_dispatch_core::enc::b64(&id)),
        };
        self.keep_ended_receipt(&hold.observation, tx)?;
        self.keep_duty_for(tx, vec![deletion.owner.clone()], duty)?;
        self.forget_put_back(&key, tx)
    }

    /// How the generation `generation`, before the app's, was left: lost when the newest own
    /// `identity.json` starts the current sequence after it (Dispatch spec 12.6), else by a
    /// cooperative move or a key change in place (Dispatch spec 12.5).
    pub(super) fn generation_end(&self, generation: u64) -> GenerationEnd {
        if self
            .state
            .own_doc
            .body()
            .recovery_from
            .is_some_and(|from| generation <= from)
        {
            GenerationEnd::ProviderLoss
        } else {
            GenerationEnd::Followed
        }
    }

    /// End every hold of a generation before the app's, in `tx` (Dispatch spec 8.2, 10.3):
    /// no later write in that generation can follow, so its deletion can't be released by
    /// publication, and its replacement, signed for that generation, is never signed again
    /// for the next. The owner is told with [`Duty::PutBackRefused`], which names a
    /// replacement already sent; the held record keeps the deletion's evidence. Called at
    /// each generation change, and by a try that meets such a hold.
    ///
    /// A hold whose owner hasn't saved its first observation is left as it is: the owner
    /// still takes the deletion's evidence, and its answer ends the wait
    /// (`App::take_put_back_observation`), or, with a replacement sent, the try after it.
    /// So the generation change writes nothing for it.
    ///
    /// After a move or a key change in place ([`GenerationEnd::Followed`]) a replacement
    /// sent within the window in which its answer decides stays kept, to be sent again
    /// unchanged (Dispatch spec 12.5 "Kept batches"): the next generation applies none of
    /// the earlier one's batches, so its answer only tells whether this one was applied.
    /// One sent before that window, one the kept batches have no room for, and one sent
    /// before a provider loss, is reported dropped at once, of unknown outcome: the
    /// generation change never waits on room. An unsent one is discarded.
    ///
    /// One commit ends at most [`MAX_HOLDS_ENDED_PER_COMMIT`], so a generation change always
    /// fits one commit and the app always follows its provider. The holds left over bound no
    /// cursor move and make no absence a rollback meanwhile, both of which look only at the
    /// cursor's generation; each ends at its own try.
    pub(super) async fn end_earlier_put_backs(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        self.end_earlier_put_backs_within(MAX_HOLDS_ENDED_PER_COMMIT, tx)
            .await
    }

    /// [`App::end_earlier_put_backs`], ending at most `most` holds in `tx`.
    pub(super) async fn end_earlier_put_backs_within(
        &mut self,
        most: usize,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        // Those with a replacement sent first: their outcome is the one to settle.
        let mut ended: Vec<(bool, Id)> = self
            .state
            .put_backs
            .values()
            .filter(|hold| self.can_only_end(hold) && !hold.observing)
            .map(|hold| {
                let sent = hold.pending.as_ref().is_some_and(|p| p.kept_ms.is_some());
                (!sent, hold.observation.id())
            })
            .collect();
        ended.sort_unstable();
        // The room the kept batches leave, read once for every hold this commit ends.
        let mut room = None;
        for (_, id) in ended.into_iter().take(most) {
            self.end_earlier_put_back(id, &mut room, tx).await?;
        }
        Ok(())
    }

    /// End the hold `id` of an earlier generation, in `tx` ([`App::end_earlier_put_backs`]),
    /// keeping a replacement within `room`, the kept batches' bytes and next creation number,
    /// read when first needed.
    async fn end_earlier_put_back(
        &mut self,
        id: Id,
        room: &mut Option<(usize, u64)>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        {
            let hold = self
                .state
                .put_backs
                .get(&id)
                .cloned()
                .ok_or_else(super::corrupt)?;
            let end = self.generation_end(hold.observation.generation);
            let sent = sent_batch(&hold)?;
            if end == GenerationEnd::Followed
                && let Some(mut pending) = hold
                    .pending
                    .clone()
                    .filter(|p| self.answer_decides(p.kept_ms))
            {
                let batch = Batch::from_body(pending.body.clone())?;
                let batch_id = batch.id().ok_or_else(super::corrupt)?;
                pending.protocol = Some(hold.observation.owner.clone());
                pending.record_deletion = Some(hold.observation.delete);
                pending.cursor_seq = self.sent_cursor_move(&mut hold.clone());
                if room.is_none() {
                    *room = Some(self.kept_room(tx).await?);
                }
                let (kept, next) = room.as_mut().ok_or_else(super::corrupt)?;
                pending.queued_n = *next;
                let staged = Self::stage_signed_batch(&batch_id, &pending, &batch, kept, tx);
                if staged.is_ok() {
                    *next = next.saturating_add(1);
                }
                match staged {
                    // Kept, with the cursor move its first send may have made: the end
                    // below drops nothing.
                    Ok(()) => {
                        let held = self
                            .state
                            .put_backs
                            .get_mut(&id)
                            .ok_or_else(super::corrupt)?;
                        held.pending = None;
                        held.cursor_generation = None;
                    }
                    // No room: dropped below with the hold, of unknown outcome.
                    Err(AppError::Refused(Refusal::NotNow(_))) => {}
                    Err(error) => return Err(error),
                }
            }
            self.end_put_back(id, end.reason(), sent, tx).await?;
        }
        Ok(())
    }

    /// End the replacement holds that the renewed certificate no longer permits.
    pub(super) async fn put_backs_after_renewal(
        &mut self,
        cert: &AppCert,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let keys: Vec<_> = self.state.put_backs.keys().copied().collect();
        for key in keys {
            if !self.state.put_backs[&key].writable(cert)? {
                self.discard_put_back(key, "permission_missing", tx).await?;
            }
        }
        Ok(())
    }

    /// A delete passed by another copy of this app can only be replaced best effort.
    pub(super) async fn note_put_backs_passed(&mut self, cursor: u64) -> Result<(), AppError> {
        let passed: Vec<_> = self
            .state
            .put_backs
            .values()
            .filter(|h| {
                h.observation.generation <= self.state.meta.generation
                    && (h.needs_cursor || (h.protects && h.observation.seq <= cursor))
            })
            .map(|h| h.observation.id())
            .collect();
        for key in passed {
            let mut hold = self.state.put_backs[&key].clone();
            let mut tx = self.tx()?;
            hold.needs_cursor = false;
            hold.protects &= hold.observation.seq > cursor;
            self.keep_put_back(hold, &mut tx)?;
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// A batch may pass its own delete while every earlier hold still bounds it.
    pub(super) fn put_back_limit(&self, applying: Option<&Id>) -> u64 {
        let authorized = self
            .state
            .put_backs
            .values()
            .filter(|h| {
                h.protects
                    && h.observation.generation == self.state.cursor.generation
                    && Some(&h.observation.id()) != applying
            })
            .map(|h| &h.observation);
        let cursor = self.state.cursor;
        let undecided = self.state.deletions.values().filter(|d| {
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

    pub(super) fn bound_service_cursor(
        &self,
        batch: &Batch,
        applying: Option<&Id>,
    ) -> Result<Option<Batch>, AppError> {
        let Some(position) = batch.cursor() else {
            return Ok(None);
        };
        let limit = self.put_back_limit(applying);
        if position.seq <= limit || position.generation != self.state.cursor.generation {
            return Ok(None);
        }
        let cursor =
            (batch.ops().is_empty() || limit > self.state.cursor.at_service).then_some(Position {
                generation: position.generation,
                seq: limit,
            });
        Ok(Some(Batch::new(batch.ops().to_vec(), cursor)?))
    }

    pub(super) fn keep_put_back(&mut self, hold: RecordHold, tx: &mut Tx) -> Result<(), AppError> {
        let writer = hold.check(
            &self.protocols,
            &self.state.meta.identity,
            &self.state.naming,
            &self.state.cert,
        )?;
        if !hold.observation.role_counts(&writer, None)? {
            return Err(super::corrupt());
        }
        let at = hold.store_key();
        tx.put(&at, &hold)?;
        self.state.put_backs.insert(hold.observation.id(), hold);
        Ok(())
    }

    pub(super) fn forget_put_back(&mut self, key: &Id, tx: &mut Tx) -> Result<(), AppError> {
        if let Some(hold) = self.state.put_backs.get(key) {
            tx.delete(&hold.store_key())?;
            if let Some(renewal) = &mut tx.renewal {
                renewal.removed.push(*key);
            } else {
                self.state.put_backs.remove(key);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_put_back_waits_on_an_unknown_code_that_asks_to_try_again() {
        // By its status alone (Dispatch wire 7.6); any other is the caller's error, and the
        // hold stays.
        for (status, wait) in [
            (403, false),
            (409, false),
            (408, true),
            (425, true),
            (429, true),
            (503, true),
        ] {
            let error = AppError::Dispatch(ClientError::UnknownCode {
                status,
                code: "teapot".into(),
                retry_after: None,
            });
            assert_eq!(waits(&error), wait, "{status}");
        }
    }
}
