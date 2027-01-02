//! Holding the service cursor until the collection owner verifies publication (Dispatch spec 8.2, 10.3).

use std::collections::{BTreeMap, BTreeSet};

use super::deletion::{Id, Observation};

use pubky_dispatch_core::http::{ErrorCode, Retry};
use pubky_dispatch_core::ident::NamingKey;
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::ops::{Condition, OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::records::{AppCert, IdentityDoc};
use pubky_dispatch_core::shared::ApplicationRef;
use serde::{Deserialize, Serialize};

use super::batch::{KeptDropContext, PendingBatch};
use super::events::Duty;
use super::order::Handover;
use super::records::store::{DutyCursor, RecordStore};
use super::records::{self, DeleteBase, DeletionHolds, SealCtx};
use super::session::CommitMetaState;
use super::state::{Cursor, Meta, Reader, Tx};
use super::{App, AppError, Batch, Position, ProtocolSet, PutBack, Refusal};
use crate::clock::Clock;
use crate::error::ClientError;

pub(super) const PREFIX: &str = "hold/";
pub(super) const RELEASED_PREFIX: &str = "holdend/";

pub(in crate::app) fn released_key(observed: &Observation) -> String {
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
    /// Construct an initial hold for `observed`, protecting the cursor if dated ahead of
    /// `cursor_at_service`.
    pub(in crate::app) fn from_observation(observed: Observation, cursor_at_service: u64) -> Self {
        let protects = observed.page_time_ms.is_some() && observed.seq > cursor_at_service;
        Self {
            observation: observed,
            protects,
            needs_cursor: false,
            pending: None,
            cursor_generation: None,
            waited: false,
            observing: false,
        }
    }

    /// Whether this hold belongs to a generation before `current_generation`: no later write of
    /// that generation can follow, so it can only end (Dispatch spec 10.3).
    pub(in crate::app) fn can_only_end(&self, current_generation: u64) -> bool {
        self.observation.generation < current_generation
    }

    /// Take the `seq` carried by this hold's first conditional send, if any (Dispatch spec 8.3).
    pub(in crate::app) fn take_sent_cursor_move(&mut self) -> Option<u64> {
        self.cursor_generation.take().map(|_| self.observation.seq)
    }

    pub(super) fn store_key(&self) -> String {
        self.observation.key_in(PREFIX)
    }

    pub(in crate::app) fn writable(&self, cert: &AppCert) -> Result<bool, AppError> {
        let policy = self.observation.put()?.policy;
        Ok(policy.allows_write(self.observation.delete.version, false, cert))
    }

    /// Whether the original writer of this deletion still qualifies under `own_doc`
    /// (Dispatch spec 10.3 check 2, 12.4).
    pub(in crate::app) fn writer_still_qualifies(
        &self,
        protocols: &ProtocolSet,
        own_doc: &IdentityDoc,
        naming: &NamingKey,
        cert: &AppCert,
    ) -> Result<bool, AppError> {
        let writer = self.check(protocols, &own_doc.identity(), naming, cert)?;
        self.observation.role_counts(&writer, Some(own_doc))
    }

    /// Whether an existing pending replacement already targets `when` for `value` at the current
    /// generation and data epoch, so it can be reused without re-signing.
    pub(in crate::app) fn matches_pending_replacement(
        &self,
        when: &Condition,
        value: &[u8],
        meta: &Meta,
        data_epoch: u64,
        scope_keys: &ScopeKeys,
        answer_decides: impl FnOnce(Option<u64>) -> bool,
    ) -> Result<bool, AppError> {
        let Some(pending) = &self.pending else {
            return Ok(false);
        };
        let batch = Batch::from_body(pending.body.clone())?;
        let [op] = batch.ops() else {
            return Err(super::corrupt());
        };
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Err(super::corrupt());
        };
        let sealed = &put.value_sealed;
        if op.body().conditions.as_slice() == std::slice::from_ref(when)
            && op.body().generation == meta.generation
            && sealed.data_epoch == data_epoch
            && (pending.kept_ms.is_none() || answer_decides(pending.kept_ms))
            && let Some(key) = scope_keys.get(sealed.data_epoch, &sealed.scope)
            && matches!(
                sealed.open(&key, &meta.identity, &put.key)?,
                pubky_dispatch_core::sealed::RecordValue::Json(bytes) if bytes.as_slice() == value
            )
        {
            return Ok(true);
        }
        Ok(false)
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
    /// How `generation`, before the app's current generation, was left: lost when `recovery_from`
    /// covers it (Dispatch spec 12.6), else followed across a move or key change (Dispatch spec 12.5).
    pub(crate) fn for_generation(recovery_from: Option<u64>, generation: u64) -> Self {
        if recovery_from.is_some_and(|from| generation <= from) {
            Self::ProviderLoss
        } else {
            Self::Followed
        }
    }

    /// The reason [`Duty::PutBackRefused`] gives.
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::ProviderLoss => "provider_loss",
            Self::Followed => "generation_changed",
        }
    }
}

/// Clamp `batch`'s service cursor move so it never passes any protecting put-back hold (other
/// than `applying`) or undecided dated deletion observation.
pub(super) fn bound_service_cursor(
    holds: &records::DeletionHolds,
    cursor: super::state::Cursor,
    batch: &Batch,
    applying: Option<&Id>,
) -> Result<Option<Batch>, AppError> {
    let Some(position) = batch.cursor() else {
        return Ok(None);
    };
    let limit = holds.min_cursor_floor(cursor, applying);
    if position.seq <= limit || position.generation != cursor.generation {
        return Ok(None);
    }
    let next = (batch.ops().is_empty() || limit > cursor.at_service).then_some(Position {
        generation: position.generation,
        seq: limit,
    });
    Ok(Some(Batch::new(batch.ops().to_vec(), next)?))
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

/// Pure displacement decision for a hold's sent replacement batch.
pub(in crate::app) enum DisplacementAction {
    Applied,
    Dropped(Batch),
    Keep(Batch),
}

/// Decide how a hold's sent replacement batch (if any) must be settled when displaced.
pub(in crate::app) fn decide_displacement(
    hold: &mut RecordHold,
    current: Option<ApplicationRef>,
    answer_decides: impl FnOnce(Option<u64>) -> bool,
) -> Result<Option<([u8; 16], PendingBatch, DisplacementAction)>, AppError> {
    let moved = hold.take_sent_cursor_move();
    let Some(mut pending) = hold.pending.take().filter(|p| p.kept_ms.is_some()) else {
        return Ok(None);
    };
    pending.cursor_seq = moved;
    let batch = Batch::from_body(pending.body.clone())?;
    let [op] = batch.ops() else {
        return Err(super::corrupt());
    };
    let hash = op.item_hash()?;
    let id = batch.id().ok_or_else(super::corrupt)?;
    pending.protocol = Some(hold.observation.owner.clone());
    if current.is_some_and(|at| at.generation == op.body().generation && at.item_hash == hash) {
        return Ok(Some((id, pending, DisplacementAction::Applied)));
    }
    let (_, base, _) = RecordHold::target(op)?;
    if current.is_none_or(|at| at == base) || !answer_decides(pending.kept_ms) {
        return Ok(Some((id, pending, DisplacementAction::Dropped(batch))));
    }
    pending.record_deletion = Some(hold.observation.delete);
    Ok(Some((id, pending, DisplacementAction::Keep(batch))))
}

/// Validate one restored kept-batch replacement candidate without `App` or `RecordStore`.
pub(in crate::app) fn validate_restored_settlement(
    protocols: &ProtocolSet,
    identity: &[u8; 32],
    naming: &NamingKey,
    cert: &AppCert,
    pending: &PendingBatch,
    owner: &str,
    delete: DeleteBase,
) -> Result<(Batch, SignedOp, [u8; 32]), AppError> {
    let protocol = protocols.get(owner).ok_or_else(super::corrupt)?;
    let (batch, op) = checked_replacement(pending, identity, cert)?;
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
        records::check_record_address(put, collection, identity, naming, None).is_none()
    });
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
    let key = put.key;
    Ok((batch, op, key))
}

/// Earlier-generation non-observing hold IDs ordered sent-first for deterministic ending.
pub(in crate::app) fn earlier_hold_ids(holds: &DeletionHolds, generation: u64) -> Vec<Id> {
    let mut ended: Vec<(bool, Id)> = holds
        .put_backs()
        .filter(|hold| hold.can_only_end(generation) && !hold.observing)
        .map(|hold| {
            let sent = hold.pending.as_ref().is_some_and(|p| p.kept_ms.is_some());
            (!sent, hold.observation.id())
        })
        .collect();
    ended.sort_unstable();
    ended.into_iter().map(|(_, id)| id).collect()
}

/// Active hold IDs that `cert` no longer permits writing.
pub(in crate::app) fn disallowed_put_back_ids(
    holds: &DeletionHolds,
    cert: &AppCert,
) -> Result<Vec<Id>, AppError> {
    let mut ids = Vec::new();
    for (id, hold) in holds.put_back_map() {
        if !hold.writable(cert)? {
            ids.push(*id);
        }
    }
    Ok(ids)
}

/// Active hold IDs in `generation` whose cursor wait or protection is cleared by `cursor`.
pub(in crate::app) fn passed_put_back_ids(
    holds: &DeletionHolds,
    generation: u64,
    cursor: u64,
) -> Vec<Id> {
    holds
        .put_back_map()
        .iter()
        .filter(|(_, h)| {
            h.observation.generation == generation
                && (h.needs_cursor || (h.protects && h.observation.seq <= cursor))
        })
        .map(|(id, _)| *id)
        .collect()
}

/// Pre-validated, pre-encoded passed put-back hold ready to size and stage once into a [`Tx`].
pub(in crate::app) struct PreparedPassedHold {
    hold: RecordHold,
    key: String,
    encoded: Vec<u8>,
    size: u64,
}

impl PreparedPassedHold {
    /// Exact batch byte contribution of staging this hold (including any shadowed deletion
    /// delete in `holds`).
    pub(in crate::app) fn size(&self) -> u64 {
        self.size
    }

    /// Stage the pre-encoded hold into `holds` and `tx`, arming reload.
    pub(in crate::app) fn stage(
        self,
        holds: &mut DeletionHolds,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        holds.stage_preencoded_put_back(self.hold, &self.key, self.encoded, tx)
    }
}

/// Validate and pre-encode an updated passed hold once so callers know its exact write size
/// before making batch room and staging it into `tx`.
pub(in crate::app) fn prepare_passed_hold(
    ns: &str,
    records: &RecordStore<'_>,
    holds: &DeletionHolds,
    id: &Id,
    cursor: u64,
) -> Result<Option<PreparedPassedHold>, AppError> {
    let Some(mut hold) = holds.put_back(id).cloned() else {
        return Ok(None);
    };
    hold.needs_cursor = false;
    hold.protects &= hold.observation.seq > cursor;
    let (key, encoded) = DeletionHolds::encode_validated_put_back(&hold, records)?;
    let mut size = ns
        .len()
        .saturating_add(key.len())
        .saturating_add(encoded.len());
    if let Some(observed) = holds.deletion_map().get(id) {
        size = size
            .saturating_add(ns.len())
            .saturating_add(observed.store_key().len());
    }
    Ok(Some(PreparedPassedHold {
        hold,
        key,
        encoded,
        size: u64::try_from(size).unwrap_or(u64::MAX),
    }))
}

/// Narrow context required to settle displaced put-back replacement batches without [`App`].
#[derive(Clone, Copy)]
pub(super) struct DisplacementCtx<'a> {
    pub(super) drop: KeptDropContext<'a>,
    pub(super) verified_service_ms: u64,
    pub(super) duty: DutyCursor,
}

impl<'a> DisplacementCtx<'a> {
    /// Assemble a [`DisplacementCtx`] from disjoint durable state fields without borrowing [`App`].
    pub(super) fn from_parts(
        meta: &'a Meta,
        cert: &'a AppCert,
        own_doc: &IdentityDoc,
        commit: &CommitMetaState,
        protocols: &'a ProtocolSet,
        clock: &'a dyn Clock,
    ) -> Self {
        Self {
            drop: KeptDropContext {
                meta,
                cert,
                protocols,
                recovery_from: own_doc.body().recovery_from,
                clock,
            },
            verified_service_ms: commit.highest_service_ms(),
            duty: DutyCursor::new(commit.next_duty, commit.duty_epoch),
        }
    }

    fn kept_window_now(&self) -> u64 {
        self.drop.clock.now_ms().max(self.verified_service_ms)
    }

    fn is_current_sequence(self, generation: u64) -> bool {
        self.drop.recovery_from.is_none_or(|lost| generation > lost)
    }
}

/// Preserve or drop a hold's sent replacement batch into `cursor` and `tx` without [`App`].
/// Returns the displaced sent batch ID, if `hold` had one.
pub(super) async fn stage_displace_publication(
    reader: &Reader,
    ctx: DisplacementCtx<'_>,
    hold: &mut RecordHold,
    current: Option<ApplicationRef>,
    cursor: &mut Cursor,
    tx: &mut Tx,
) -> Result<Option<[u8; 16]>, AppError> {
    let Some((id, mut pending, action)) = decide_displacement(hold, current, |kept_ms| {
        super::provider::answer_decides(ctx.kept_window_now(), kept_ms)
    })?
    else {
        return Ok(None);
    };
    match action {
        DisplacementAction::Applied => super::kept::stage_end_kept_batch(
            cursor,
            ctx.drop.recovery_from,
            ctx.drop.clock.now_ms(),
            &id,
            &pending,
            super::kept::Ended::Applied,
            tx,
        )?,
        DisplacementAction::Dropped(batch) => {
            super::batch::stage_kept_batch_dropped(
                reader,
                ctx.drop,
                (ctx.duty.next, ctx.duty.epoch),
                cursor,
                &id,
                &pending,
                &batch,
                tx,
            )
            .await?
        }
        DisplacementAction::Keep(batch) => {
            super::batch::stage_kept_batch(reader, &id, &mut pending, &batch, tx).await?
        }
    }
    Ok(Some(id))
}

/// Stage ending every put-back hold that `cert` no longer permits writing, recording cursor
/// and hold changes into `changes` and `tx` without mutating `holds` or borrowing [`App`].
pub(super) async fn stage_put_backs_after_renewal(
    reader: &Reader,
    ctx: DisplacementCtx<'_>,
    holds: &DeletionHolds,
    cert: &AppCert,
    changes: &mut super::renewal::RenewalChanges,
    tx: &mut Tx,
) -> Result<(), AppError> {
    for key in disallowed_put_back_ids(holds, cert)? {
        let mut hold = holds.put_back(&key).cloned().ok_or_else(super::corrupt)?;
        let sent =
            stage_displace_publication(reader, ctx, &mut hold, None, changes.cursor_mut(), tx)
                .await?;
        holds.stage_ended_put_back_for_renewal(
            &hold.observation,
            "permission_missing",
            sent,
            ctx.duty,
            changes,
            tx,
        )?;
    }
    Ok(())
}

/// Settle put-back holds skipped during restore: carry known replacement ends, merge active
/// pending sends, displace remaining sent replacements, and record release receipts.
pub(super) async fn end_skipped_publications(
    reader: &Reader,
    ctx: DisplacementCtx<'_>,
    holds: &mut DeletionHolds,
    cursor: &mut Cursor,
    mut skipped: SkippedHolds,
    previous: Option<&Reader>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    for (id, mut hold) in skipped.sent {
        let cursor_pos = hold.cursor_generation.map(|g| (g, hold.observation.seq));
        let is_current = cursor_pos.is_some_and(|(g, _)| ctx.is_current_sequence(g));
        if super::kept::stage_restore_replacement_end(
            previous,
            cursor,
            is_current,
            &id,
            cursor_pos.map(|(_, s)| s),
            tx,
        )
        .await?
        {
            continue;
        }
        if holds.merge_restored_pending(
            &hold.observation.id(),
            &hold.pending,
            hold.cursor_generation,
        ) {
            continue;
        }
        if let Some(Some(mut pending)) =
            tx.pending_get::<PendingBatch>(&super::batch::pending_key(&id))?
        {
            if let Some(seq) = hold.take_sent_cursor_move() {
                pending.cursor_seq = Some(seq);
                super::batch::put_kept(tx, &id, &pending)?;
            }
            continue;
        }
        stage_displace_publication(reader, ctx, &mut hold, None, cursor, tx).await?;
    }
    for (key, (hold, _)) in skipped.released {
        if let Some(id) = sent_batch(&hold)? {
            let cursor_pos = hold.cursor_generation.map(|g| (g, hold.observation.seq));
            let is_current = cursor_pos.is_some_and(|(g, _)| ctx.is_current_sequence(g));
            super::kept::stage_restore_replacement_end(
                previous,
                cursor,
                is_current,
                &id,
                cursor_pos.map(|(_, s)| s),
                tx,
            )
            .await?;
        }
        let receipt = skipped.receipts.remove(&key);
        if !holds.settle_restored_release(&key, receipt) {
            holds.stage_ended_receipt(&hold.observation, tx)?;
        }
    }
    Ok(())
}

/// Merge and stage restored put-back replacement settlements from the backup and optional
/// in-place previous store without borrowing [`App`].
pub(super) async fn restore_record_settlements(
    ctx: DisplacementCtx<'_>,
    naming: &NamingKey,
    holds: &mut DeletionHolds,
    cursor: &mut Cursor,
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
    let mut ended: BTreeSet<[u8; 16]> = BTreeSet::new();
    for pending in candidates {
        let delete = pending.record_deletion.ok_or_else(super::corrupt)?;
        let owner = pending.protocol.as_deref().ok_or_else(super::corrupt)?;
        let (batch, op, put_key) = validate_restored_settlement(
            ctx.drop.protocols,
            &ctx.drop.meta.identity,
            naming,
            ctx.drop.cert,
            &pending,
            owner,
            delete,
        )?;
        let id = batch.id().ok_or_else(super::corrupt)?;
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

        let duty_id = (put_key, delete.version, delete.item_hash);
        let cleared = holds.clear_restored_settlement_pending(&duty_id, &pending.body);
        if let Some((hold_key, obs_key)) = cleared
            && let Some(reader) = previous
            && reader
                .get::<PendingBatch>(&super::batch::pending_key(&id))
                .await?
                .is_some_and(|p| p.body == pending.body && p.record_deletion == Some(delete))
            && !reader.exists(&hold_key).await?
            && !reader.exists(&obs_key).await?
        {
            holds.drop_restored_hold(&duty_id);
        }
        // One of a sequence the restored identity declares lost can never be settled:
        // the new sequence holds no batch of it (Dispatch spec 12.6). Dropped, its outcome
        // unknown, and told, from the backup alone: the store being replaced is not read.
        if !ctx.is_current_sequence(op.body().generation) {
            ended.insert(id);
            let now = ctx.drop.clock.now_ms();
            super::kept::stage_end_kept_batch(
                cursor,
                ctx.drop.recovery_from,
                now,
                &id,
                &pending,
                super::kept::Ended::Dropped(super::KeptBatchDrop::Uncertain),
                tx,
            )?;
            tx.stage_duty(
                ctx.duty.next,
                ctx.duty.epoch,
                vec![owner.to_owned()],
                Duty::KeptBatchDropped { batch_id: id },
            )?;
            continue;
        }
        super::batch::stage_signed_batch(&id, &pending, &batch, &mut kept_bytes, tx)?;
    }
    Ok(())
}

impl App {
    fn stage_put_back(
        &mut self,
        hold: RecordHold,
        waiting: bool,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let duty = self.duty_cursor();
        let (view, holds) = self.record_callback_and_holds();
        if waiting {
            holds.stage_waiting_put_back(hold, &view.records, duty, tx)
        } else {
            holds.stage_validated_put_back(hold, &view.records, tx)
        }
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
            self.state
                .holds
                .put_backs_at_key(key)
                .find(|h| {
                    h.observation.generation == revision.generation
                        && h.observation.seq == revision.seq
                })
                .or_else(|| self.state.holds.put_backs_at_key(key).next())
                .map(|h| h.observation.id())
        });
        let Some(mut hold) = id.and_then(|id| self.state.holds.put_back(&id)).cloned() else {
            return Ok(Publication::Observed);
        };
        // A write of the record says nothing to a hold that can only end: its observation or
        // its next try ends it, naming any replacement sent.
        if hold.can_only_end(self.state.meta.generation) {
            return Ok(Publication::Observed);
        }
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
                if self.drop_invalid_put_back(&mut hold, None, tx).await? {
                    return Ok(Publication::Observed);
                }
                let duty = self.duty_cursor();
                let (view, holds) = self.record_callback_and_holds();
                records::writer::take_put_back_observation(&view, holds, duty, hold, tx)?;
            }
        } else if let Some((write, repair)) = write
            && write.value().is_some()
            && self.feed_order(revision.generation, revision.seq)
                > self.feed_order(original.generation, original.seq)
        {
            // The successor supplies no new evidence about the original deletion.
            // Check the retained hold, if still present (Dispatch spec 10.3 check 2).
            let stored = self.state.holds.put_back(&original.id()).cloned();
            if let Some(mut stored) = stored
                && self
                    .drop_invalid_put_back(&mut stored, Some(write.revision()), tx)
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
                let decision = match write.check_publication(
                    &self.record_callback_view(),
                    &hold.observation,
                    repair,
                    tx,
                ) {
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
                        self.state.holds.forget_put_back(&id, tx)?;
                        if hold.protects
                            && !hold.needs_cursor
                            && self.state.cursor.seq >= hold.observation.seq.saturating_sub(1)
                        {
                            let limit = self.state.holds.min_cursor_floor(self.state.cursor, None);
                            let state = &mut *self.state;
                            state.feed.advance_cursor(
                                &mut state.cursor,
                                hold.observation.seq,
                                None,
                                limit,
                                tx,
                            )?;
                            tx.put(super::key::CURSOR, &self.state.cursor)?;
                        }
                        return Ok(Publication::Covered(deletion));
                    }
                    super::PutBackSuccessor::Merge { value } if write.value() != Some(&value) => {
                        let selected = self
                            .select_publication(&mut hold, current, false, &value, tx)
                            .await?;
                        self.stage_put_back(hold, false, tx)?;
                        if selected {
                            return Ok(Publication::Selected);
                        }
                    }
                    _ if hold.pending.is_some() => {
                        self.keep_unselected(&mut hold, current, tx).await?;
                        self.stage_put_back(hold, true, tx)?;
                    }
                    _ => (),
                }
            }
        }
        Ok(Publication::Observed)
    }

    /// Check the original writer against the evidence just read, including any
    /// newly proved deletion time (Dispatch spec 10.3 check 2). If the writer
    /// no longer qualifies, settle any sent replacement before removing the hold.
    async fn drop_invalid_put_back(
        &mut self,
        hold: &mut RecordHold,
        current: Option<ApplicationRef>,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let records = self.records();
        if hold.writer_still_qualifies(
            records.protocols,
            records.own_doc,
            records.naming,
            records.cert,
        )? {
            return Ok(false);
        }
        let id = hold.observation.id();
        self.displace_publication(hold, current, tx).await?;
        self.state.holds.forget_put_back(&id, tx)?;
        if !self.state.holds.deletion_map().contains_key(&id) {
            let duty = self.duty_cursor();
            tx.stage_duty(
                duty.next,
                duty.epoch,
                self.protocols.names(),
                Duty::RestoreLeftBehind {
                    duty_events: 0,
                    owed_calls: 1,
                    record_edits: 0,
                },
            )?;
        }
        Ok(true)
    }

    /// Preserve the exact first submission when a different publication may satisfy the
    /// duty. Only its own result or its authenticated application settles that operation.
    pub(super) async fn displace_publication(
        &mut self,
        hold: &mut RecordHold,
        current: Option<ApplicationRef>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let state = &mut *self.state;
        let ctx = DisplacementCtx::from_parts(
            &state.meta,
            &state.cert,
            &state.own_doc,
            &state.commit,
            &self.protocols,
            self.env.clock.as_ref(),
        );
        stage_displace_publication(
            self.session.reader_ref(),
            ctx,
            hold,
            current,
            &mut state.cursor,
            tx,
        )
        .await?;
        Ok(())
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
            .holds
            .put_back(&key)
            .cloned()
            .ok_or_else(super::corrupt)?;
        self.displace_publication(&mut hold, None, tx).await?;
        let duty = self.duty_cursor();
        self.state
            .holds
            .finish_ended_put_back(&key, &hold.observation, reason, sent, duty, tx)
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
        let unmarkable = {
            let records = self.records();
            let seen: Option<records::SeenMark> = records
                .reader
                .get_in_tx(&records::seen_key(&put.key), tx)
                .await?;
            value.len() > pubky_dispatch_core::sealed::MAX_JSON_LEN
                || records::record_mark(
                    records.protocols,
                    records.meta.identity,
                    records.naming,
                    put.key,
                    &collection,
                    value,
                    (seen.as_ref().map(|mark| mark.mark.as_slice()), None),
                )
                .is_err()
        };
        if unmarkable {
            self.keep_unselected(hold, at, tx).await?;
            return Ok(false);
        }
        let when = Condition::RecordCurrent {
            key: hold.observation.key,
            revision: at,
            deleted,
        };
        let already_matches = hold.matches_pending_replacement(
            &when,
            value,
            &self.state.meta,
            self.state.own_doc.data_epoch(),
            &self.state.scope_keys,
            |kept_ms| self.answer_decides(kept_ms),
        )?;
        if already_matches {
            return Ok(true);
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
        put.value_sealed = {
            let seal_ctx = SealCtx {
                identity: self.state.meta.identity,
                generation: self.state.meta.generation,
                data_epoch: self.state.own_doc.data_epoch(),
                cert: &self.state.cert,
                scope_keys: &self.state.scope_keys,
            };
            match records::seal_record(
                seal_ctx,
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
            }
        };
        let batch = self.sign_ops(vec![(vec![when], OpKind::RecordPut(put))], None)?;
        hold.pending = Some(PendingBatch {
            body: batch.body().to_vec(),
            ..PendingBatch::default()
        });
        Ok(true)
    }

    /// End every hold of a generation before the app's, in `tx` (Dispatch spec 8.2, 10.3).
    pub(super) async fn end_earlier_put_backs(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        self.end_earlier_put_backs_within(MAX_HOLDS_ENDED_PER_COMMIT, tx)
            .await
    }

    /// [`Self::end_earlier_put_backs`], ending at most `most` holds in `tx`.
    pub(super) async fn end_earlier_put_backs_within(
        &mut self,
        most: usize,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let ended = earlier_hold_ids(&self.state.holds, self.state.meta.generation);
        let mut room = None;
        for id in ended.into_iter().take(most) {
            self.end_earlier_put_back(id, &mut room, tx).await?;
        }
        Ok(())
    }

    /// End the hold `id` of an earlier generation, in `tx`.
    async fn end_earlier_put_back(
        &mut self,
        id: Id,
        room: &mut Option<(usize, u64)>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let hold = self
            .state
            .holds
            .put_back(&id)
            .cloned()
            .ok_or_else(super::corrupt)?;
        let end = GenerationEnd::for_generation(
            self.state.own_doc.body().recovery_from,
            hold.observation.generation,
        );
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
            pending.cursor_seq = hold.cursor_generation.map(|_| hold.observation.seq);
            if room.is_none() {
                *room = Some(super::batch::read_kept_room(self.session.reader_ref(), tx).await?);
            }
            let (kept, next) = room.as_mut().ok_or_else(super::corrupt)?;
            pending.queued_n = *next;
            let staged = super::batch::stage_signed_batch(&batch_id, &pending, &batch, kept, tx);
            if staged.is_ok() {
                *next = next.saturating_add(1);
            }
            match staged {
                Ok(()) => {
                    if !self.state.holds.clear_pending_on_hold(&id, tx) {
                        return Err(super::corrupt());
                    }
                }
                Err(AppError::Refused(Refusal::NotNow(_))) => {}
                Err(error) => return Err(error),
            }
        }
        self.end_put_back(id, end.reason(), sent, tx).await
    }

    pub(super) async fn release_put_backs_on_leave(&mut self) -> Result<(), AppError> {
        while let Some(key) = self.state.holds.put_back_map().keys().next().copied() {
            let sent = match self.state.holds.put_back(&key) {
                Some(hold) => sent_batch(hold)?,
                None => return Err(super::corrupt()),
            };
            let mut tx = self.tx()?;
            self.end_put_back(key, "left", sent, &mut tx).await?;
            self.commit(tx).await?;
        }
        Ok(())
    }

    pub(super) async fn retry_put_backs(
        &mut self,
        attempted: &mut BTreeSet<Id>,
        budget: &super::CallBudget,
    ) -> Result<(), AppError> {
        let mut due: Vec<_> = self
            .state
            .holds
            .put_backs()
            .map(|hold| (hold.observation.seq, hold.observation.id()))
            .collect();
        due.sort_unstable();
        for (_, key) in due {
            self.check_deletion_grants(key..=key).await?;
            let Some(hold) = self.state.holds.put_back(&key).cloned() else {
                continue;
            };
            let waits_for_cursor =
                hold.needs_cursor && !hold.can_only_end(self.state.meta.generation);
            if waits_for_cursor || hold.observing || attempted.contains(&key) {
                continue;
            }
            if !attempted.is_empty() && self.spent(budget) {
                break;
            }
            attempted.insert(key);
            Box::pin(self.try_put_back(hold)).await?;
        }
        Ok(())
    }

    pub(super) async fn try_put_back(&mut self, hold: RecordHold) -> Result<(), AppError> {
        if hold.observation.generation > self.state.meta.generation {
            return Ok(());
        }
        if hold.can_only_end(self.state.meta.generation) {
            let mut tx = self.tx()?;
            self.end_earlier_put_back(hold.observation.id(), &mut None, &mut tx)
                .await?;
            return self.commit(tx).await;
        }
        let id = hold.observation.id();
        self.check_deletion_grants(id..=id).await?;
        let Some(mut hold) = self.state.holds.put_back(&id).cloned() else {
            return Ok(());
        };
        if !hold.writable(&self.state.cert)? {
            let mut tx = self.tx()?;
            let sent = sent_batch(&hold)?;
            self.end_put_back(id, "permission_missing", sent, &mut tx)
                .await?;
            return self.commit(tx).await;
        }
        if hold.protects
            && !self.order.ready_at(
                self.state.feed_epoch(),
                self.state.cursor,
                &self.state.holds,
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
        match self.check_own_key().await {
            Err(error) if waits(&error) => return Ok(()),
            looked => {
                looked?;
            }
        }
        let write = match self.current_put_back_write(&hold.observation).await {
            Ok(Some(write)) => write,
            Ok(None) => {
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
            if self
                .drop_invalid_put_back(&mut hold, Some(current), &mut tx)
                .await?
            {
                return self.commit(tx).await;
            }
            let signed =
                SignedOp::peek(&hold.observation.operation).map_err(|_| super::corrupt())?;
            match records::writer::with_deletion(
                &self.record_callback_view(),
                &hold.observation,
                &signed,
                &tx,
                |owner, input, cx| owner.record_put_back(input, cx),
            ) {
                Ok(Some(PutBack::Observe { .. })) => {
                    self.displace_publication(&mut hold, Some(current), &mut tx)
                        .await?;
                    self.state
                        .holds
                        .stage_authorized_release(&hold.observation, &mut tx)?;
                    self.state.holds.forget_put_back(&id, &mut tx)?;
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
                    self.stage_put_back(hold, false, &mut tx)?;
                }
                Ok(_) | Err(AppError::Protocol(_)) if hold.pending.is_some() => {
                    self.keep_unselected(&mut hold, current, &mut tx).await?;
                    self.stage_put_back(hold, true, &mut tx)?;
                }
                Ok(_) | Err(AppError::Protocol(_)) if changed => {
                    self.stage_put_back(hold, false, &mut tx)?;
                }
                Ok(_) | Err(AppError::Protocol(_)) => (),
                Err(error) => return Err(error),
            }
        } else {
            selected = self.take_publication_candidate(write, &id, &mut tx).await?;
        }
        if tx.has_effects() {
            self.commit_with_scopes(tx).await?;
        }
        if !selected {
            return Ok(());
        }
        let mut hold = self
            .state
            .holds
            .put_back(&id)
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
        let cursor = if first {
            let seq = hold.observation.seq;
            hold.cursor_generation = (deleted
                && hold.protects
                && self.state.cursor.seq >= seq.saturating_sub(1)
                && self.state.cursor.at_service < seq
                && self
                    .state
                    .holds
                    .min_cursor_floor(self.state.cursor, Some(&id))
                    >= seq)
                .then_some(self.state.cursor.generation);
            hold.pending.as_mut().ok_or_else(super::corrupt)?.kept_ms = Some(self.kept_stamp());
            let mut tx = self.tx()?;
            self.stage_put_back(hold.clone(), false, &mut tx)?;
            self.commit(tx).await?;
            hold.cursor_generation
                .map(|generation| Position { generation, seq })
        } else {
            None
        };
        let batch = Batch::new(body.ops().to_vec(), cursor)?;
        let bounded =
            bound_service_cursor(&self.state.holds, self.state.cursor, &batch, Some(&id))?;
        match self
            .submit_body(bounded.as_ref().unwrap_or(&batch), None)
            .await
        {
            Ok(answer) => {
                let proof = answer.proofs.first().ok_or_else(super::corrupt)?;
                let mut tx = self.tx()?;
                self.cache_own_write(op, proof, &mut tx).await?;
                tx.put(super::key::CURSOR, &self.state.cursor)?;
                if let Some(chain) = self.state.chain.as_mut() {
                    chain.write(&mut tx)?;
                }
                self.commit_with_scopes(tx).await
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
                let Some(mut hold) = self.state.holds.put_back(&id).cloned() else {
                    return Ok(());
                };
                if hold.pending.as_ref().is_some_and(|p| p.body == body.body()) {
                    hold.pending = None;
                    hold.cursor_generation = None;
                    let mut tx = self.tx()?;
                    self.stage_put_back(hold, true, &mut tx)?;
                    self.commit(tx).await?;
                }
                Ok(())
            }
            Err(error) if waits(&error) => {
                if !hold.waited {
                    let mut tx = self.tx()?;
                    self.stage_put_back(hold, true, &mut tx)?;
                    self.commit(tx).await?;
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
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
        let Some(mut hold) = self
            .state
            .holds
            .put_back(&id)
            .filter(|hold| hold.waited && !hold.observing)
            .cloned()
        else {
            return Err(Refusal::Usage("no waiting replacement at this record".into()).into());
        };
        let mut tx = self.tx()?;
        let op = SignedOp::peek(&hold.observation.operation).map_err(|_| super::corrupt())?;
        if !matches!(
            records::writer::with_deletion(
                &self.record_callback_view(),
                &hold.observation,
                &op,
                &tx,
                |owner, input, cx| owner.record_put_back(input, cx),
            )?,
            Some(PutBack::Observe { .. })
        ) {
            return Err(Refusal::NotNow("the collection still requires publication".into()).into());
        }
        self.displace_publication(&mut hold, None, &mut tx).await?;
        self.state
            .holds
            .stage_authorized_release(&hold.observation, &mut tx)?;
        self.state.holds.forget_put_back(&id, &mut tx)?;
        self.commit(tx).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::ops::{BatchRef, IdInputs, OpBody, RecordPut};
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityPolicy, Inbox, ListedApp,
    };
    use pubky_dispatch_core::sealed::SealedValue;

    use super::*;
    use crate::app::checked::CheckedWrites;
    use crate::app::duty_delivery::EventDelivery;
    use crate::app::events::EPOCH_LEN;
    use crate::app::order::FeedEpoch;
    use crate::app::protocol::{
        LocalWrite, MissedEntries, Protocol, ReceivedMessage, ResendNeeded, StoreFailure,
    };
    use crate::app::session::StoreSession;
    use crate::app::state::{DutyEpoch, Meta, key};
    use crate::error::StoreError;
    use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

    struct TestProto(crate::app::Collection);
    impl Protocol for TestProto {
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
        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn collections(&self) -> Vec<crate::app::Collection> {
            vec![self.0.clone()]
        }
    }

    #[tokio::test]
    async fn test_put_back_end_earlier_after_renewal_and_passed_without_app() {
        let id_key = IdentityKey::from_secret([81; 32]);
        let own_keys = AppKeys::from_secrets([82; 32], [83; 32]);
        let writer_keys = AppKeys::from_secrets([84; 32], [85; 32]);
        let service_key = IdentityKey::from_secret([86; 32]).public();
        let cert_full = AppCert::issue(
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
        let cert_narrow = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["other".into()],
                &[],
                200,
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
        let mut body = IdentityBody::first(
            id_key.public(),
            [0; 16],
            Inbox::new("https://example.invalid", service_key),
            IdentityPolicy::default(),
        );
        body.version = 2;
        body.generation = 2;
        body.apps.push(ListedApp {
            app_id: cert_full.app_id(),
            cert: cert_full.hash(),
        });
        body.apps.push(ListedApp {
            app_id: writer_cert.app_id(),
            cert: writer_cert.hash(),
        });
        let doc = IdentityDoc::sign(&id_key, body).unwrap();
        let naming = id_key.naming_key();
        let coll = crate::app::Collection::new("sample", Policy::new("sample", &["sample"]));
        let protocols = ProtocolSet::new(vec![Arc::new(TestProto(coll.clone()))]).unwrap();
        let make_hold = |natural: &[u8], generation: u64, seq: u64| {
            let cid = coll.id(&id_key.public(), &naming);
            let blind = naming.record_blind(&cid, natural);
            let key = naming.record_key(&cid, natural, &coll.policy).unwrap();
            let scope_key = id_key.scope_key(1, "sample");
            let put = RecordPut {
                key,
                collection: cid,
                policy: coll.policy.clone(),
                expected_version: RecordVersion::new(generation, seq - 1),
                value_sealed: SealedValue::seal(
                    &scope_key,
                    &id_key.public(),
                    1,
                    "sample",
                    &key,
                    b"",
                )
                .unwrap(),
                id_inputs: IdInputs { blinded_key: blind },
            };
            let op = SignedOp::sign(
                &writer_keys,
                OpBody {
                    identity: id_key.public(),
                    app_id: Some(writer_keys.app_id_bytes()),
                    generation,
                    batch: BatchRef {
                        id: [1; 16],
                        count: 1,
                    },
                    conditions: Vec::new(),
                    kind: OpKind::RecordPut(put),
                },
            )
            .unwrap();
            let obs = Observation {
                key,
                owner: "sample".into(),
                collection: "sample".into(),
                delete: DeleteBase {
                    version: RecordVersion::new(generation, seq),
                    item_hash: op.item_hash().unwrap(),
                },
                operation: op.signed().clone(),
                proof: None,
                authenticated: true,
                cert: writer_cert.signed().clone(),
                generation,
                seq,
                page_time_ms: Some(200),
                held: true,
                seen: None,
                predecessor: None,
                written_at_ms: Some(200),
                time_proved: true,
            };
            let mut hold = RecordHold::from_observation(obs, 0);
            hold.needs_cursor = true;
            hold
        };
        let earlier = make_hold(b"k1", 1, 5);
        let current = make_hold(b"k2", 2, 10);
        let id_earlier = earlier.observation.id();
        let id_current = current.observation.id();
        let ns = "client/test";
        let backing = Arc::new(MemoryStore::new());
        let seed_store = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let meta = Meta {
            identity: id_key.public(),
            app_id: cert_full.app_id(),
            origin: "https://example.invalid".into(),
            service_key,
            generation: 2,
        };
        let checked = CheckedWrites::default();
        let reader = Reader::new(ns, seed_store.clone());
        let records = RecordStore::new(
            &reader, &meta, &doc, &naming, &cert_full, &checked, &protocols,
        );
        let mut holds = DeletionHolds::default();
        let mut seed_tx = Tx::new(ns);
        holds
            .stage_validated_put_back(earlier, &records, &mut seed_tx)
            .unwrap();
        holds
            .stage_validated_put_back(current, &records, &mut seed_tx)
            .unwrap();
        seed_tx.commit(&seed_store).await.unwrap();

        // 1. Earlier-generation selection picks only generation-1 hold.
        assert_eq!(earlier_hold_ids(&holds, 2), vec![id_earlier]);

        // 2. Passed cursor selects generation-2 hold, pre-encodes exact updated size on an
        // already-dirty page tx backed by the same seeded FaultStore, arms reload on failure,
        // reloads the unpassed hold from disk, and converges cleanly on retry.
        assert_eq!(passed_put_back_ids(&holds, 2, 12), vec![id_current]);
        let prepared = prepare_passed_hold(ns, &records, &holds, &id_current, 12)
            .unwrap()
            .expect("current hold is passed");
        let expected_size = prepared.size();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [19; EPOCH_LEN],
        };
        let mut fail_tx = session.page_tx();
        fail_tx
            .put(
                key::CURSOR,
                &Cursor {
                    generation: 2,
                    seq: 12,
                    ..Cursor::default()
                },
            )
            .unwrap();
        assert!(session.has_dirty_page_tx());
        let prior_size = fail_tx.size();
        let mut failing_holds = holds.clone();
        prepared.stage(&mut failing_holds, &mut fail_tx).unwrap();
        assert_eq!(fail_tx.size(), prior_size + expected_size);
        let err = session
            .test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(fail_tx)
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.needs_reload());
        assert!(!session.has_dirty_page_tx());

        // Reload holds from the same backing store and replay the passed-hold update from them.
        let mut reloaded = DeletionHolds::load(&session.reader()).await.unwrap();
        assert!(reloaded.put_back(&id_current).unwrap().needs_cursor);
        assert!(reloaded.put_back(&id_current).unwrap().protects);
        assert!(
            session
                .reader()
                .get::<Cursor>(key::CURSOR)
                .await
                .unwrap()
                .is_none()
        );

        session.clear_reloaded();
        let prepared = prepare_passed_hold(ns, &records, &reloaded, &id_current, 12)
            .unwrap()
            .expect("reloaded hold replays cleanly");
        let mut tx = session.page_tx();
        prepared.stage(&mut reloaded, &mut tx).unwrap();
        assert_eq!(tx.size(), expected_size);
        session
            .test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap();
        assert!(!session.needs_reload());
        let durable = DeletionHolds::load(&session.reader()).await.unwrap();
        for holds_view in [&reloaded, &durable] {
            let after_pass = holds_view.put_back(&id_current).unwrap();
            assert!(!after_pass.needs_cursor);
            assert!(!after_pass.protects);
        }

        // 3. Reducing renewal flags holds whose collection is no longer writable.
        let mut disallowed = disallowed_put_back_ids(&reloaded, &cert_narrow).unwrap();
        disallowed.sort_unstable();
        let mut expected = vec![id_earlier, id_current];
        expected.sort_unstable();
        assert_eq!(disallowed, expected);
    }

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

    struct CountingClock {
        now_ms: u64,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingClock {
        fn new(now_ms: u64) -> Self {
            Self {
                now_ms,
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::Acquire)
        }
    }

    impl Clock for CountingClock {
        fn now_ms(&self) -> u64 {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.now_ms
        }
    }

    struct SettlementFixture {
        id_key: IdentityKey,
        own_keys: AppKeys,
        writer_keys: AppKeys,
        own_cert: AppCert,
        writer_cert: AppCert,
        naming: NamingKey,
        coll: crate::app::Collection,
        protocols: ProtocolSet,
        meta: Meta,
        doc: IdentityDoc,
    }

    impl SettlementFixture {
        fn new(generation: u64, recovery_from: Option<u64>) -> Self {
            let id_key = IdentityKey::from_secret([91; 32]);
            let own_keys = AppKeys::from_secrets([92; 32], [93; 32]);
            let writer_keys = AppKeys::from_secrets([94; 32], [95; 32]);
            let service_key = IdentityKey::from_secret([96; 32]).public();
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
            let mut body = IdentityBody::first(
                id_key.public(),
                [0; 16],
                Inbox::new("https://example.invalid", service_key),
                IdentityPolicy::default(),
            );
            body.version = 2;
            body.generation = generation;
            body.recovery_from = recovery_from;
            body.apps.push(ListedApp {
                app_id: own_cert.app_id(),
                cert: own_cert.hash(),
            });
            body.apps.push(ListedApp {
                app_id: writer_cert.app_id(),
                cert: writer_cert.hash(),
            });
            let doc = IdentityDoc::sign(&id_key, body).unwrap();
            let naming = id_key.naming_key();
            let coll = crate::app::Collection::new("sample", Policy::new("sample", &["sample"]));
            let protocols = ProtocolSet::new(vec![Arc::new(TestProto(coll.clone()))]).unwrap();
            let meta = Meta {
                identity: id_key.public(),
                app_id: own_cert.app_id(),
                origin: "https://example.invalid".into(),
                service_key,
                generation,
            };
            Self {
                id_key,
                own_keys,
                writer_keys,
                own_cert,
                writer_cert,
                naming,
                coll,
                protocols,
                meta,
                doc,
            }
        }

        fn make_hold(&self, natural: &[u8], generation: u64, seq: u64) -> RecordHold {
            let cid = self.coll.id(&self.id_key.public(), &self.naming);
            let blind = self.naming.record_blind(&cid, natural);
            let key = self
                .naming
                .record_key(&cid, natural, &self.coll.policy)
                .unwrap();
            let scope_key = self.id_key.scope_key(1, "sample");
            let put = RecordPut {
                key,
                collection: cid,
                policy: self.coll.policy.clone(),
                expected_version: RecordVersion::new(generation, seq - 1),
                value_sealed: SealedValue::seal(
                    &scope_key,
                    &self.id_key.public(),
                    1,
                    "sample",
                    &key,
                    b"",
                )
                .unwrap(),
                id_inputs: IdInputs { blinded_key: blind },
            };
            let op = SignedOp::sign(
                &self.writer_keys,
                OpBody {
                    identity: self.id_key.public(),
                    app_id: Some(self.writer_keys.app_id_bytes()),
                    generation,
                    batch: BatchRef {
                        id: [1; 16],
                        count: 1,
                    },
                    conditions: Vec::new(),
                    kind: OpKind::RecordPut(put),
                },
            )
            .unwrap();
            let obs = Observation {
                key,
                owner: "sample".into(),
                collection: "sample".into(),
                delete: DeleteBase {
                    version: RecordVersion::new(generation, seq),
                    item_hash: op.item_hash().unwrap(),
                },
                operation: op.signed().clone(),
                proof: None,
                authenticated: true,
                cert: self.writer_cert.signed().clone(),
                generation,
                seq,
                page_time_ms: Some(200),
                held: true,
                seen: None,
                predecessor: None,
                written_at_ms: Some(200),
                time_proved: true,
            };
            RecordHold::from_observation(obs, 0)
        }

        fn make_replacement(
            &self,
            hold: &RecordHold,
            batch_id: [u8; 16],
            kept_ms: u64,
            queued_n: u64,
            cursor_seq: Option<u64>,
        ) -> ([u8; 16], PendingBatch) {
            let mut put = hold.observation.put().unwrap();
            let scope_key = self.id_key.scope_key(1, "sample");
            put.expected_version = hold.observation.delete.version;
            put.value_sealed = SealedValue::seal(
                &scope_key,
                &self.id_key.public(),
                1,
                "sample",
                &put.key,
                br#"{"restored":true}"#,
            )
            .unwrap();
            let when = Condition::RecordCurrent {
                key: hold.observation.key,
                revision: hold.observation.revision(),
                deleted: true,
            };
            let op = SignedOp::sign(
                &self.own_keys,
                OpBody {
                    identity: self.id_key.public(),
                    app_id: Some(self.own_keys.app_id_bytes()),
                    generation: hold.observation.generation,
                    batch: BatchRef {
                        id: batch_id,
                        count: 1,
                    },
                    conditions: vec![when],
                    kind: OpKind::RecordPut(put),
                },
            )
            .unwrap();
            let batch = Batch::new(vec![op], None).unwrap();
            let id = batch.id().unwrap();
            let pending = PendingBatch {
                body: batch.body().to_vec(),
                kept_ms: Some(kept_ms),
                queued_n,
                protocol: Some("sample".into()),
                record_deletion: Some(hold.observation.delete),
                cursor_seq,
                ..PendingBatch::default()
            };
            (id, pending)
        }

        fn displacement_ctx<'a>(
            &'a self,
            clock: &'a dyn Clock,
            duty: DutyCursor,
        ) -> DisplacementCtx<'a> {
            let commit = CommitMetaState {
                service_time: None,
                alarm: None,
                next_duty: duty.next,
                duty_epoch: duty.epoch,
            };
            DisplacementCtx::from_parts(
                &self.meta,
                &self.own_cert,
                &self.doc,
                &commit,
                &self.protocols,
                clock,
            )
        }
    }

    #[tokio::test]
    async fn test_restore_record_settlements_without_app() {
        let ns = "client/settle";
        let fx = SettlementFixture::new(2, Some(1));
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [31; EPOCH_LEN],
            },
        );

        let mut hold_a = fx.make_hold(b"k-a", 2, 10);
        let (id_a, pending_a_backup) = fx.make_replacement(&hold_a, [0xA1; 16], 1_000, 1, None);
        hold_a.pending = Some(PendingBatch {
            body: pending_a_backup.body.clone(),
            kept_ms: Some(1_000),
            ..PendingBatch::default()
        });
        let mut pending_a_prev = pending_a_backup.clone();
        pending_a_prev.queued_n = 2;
        pending_a_prev.cursor_seq = Some(10);

        let hold_b = fx.make_hold(b"k-b", 2, 12);
        let (id_b, pending_b) = fx.make_replacement(&hold_b, [0xB2; 16], 1_100, 3, None);

        // Seed previous store with pending_a_prev (and NO hold/obs key -> triggers drop_restored_hold).
        let prev_store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let prev_reader = Reader::new(ns, prev_store.clone());
        let mut seed_tx = Tx::new(ns);
        crate::app::batch::put_kept(&mut seed_tx, &id_a, &pending_a_prev).unwrap();
        seed_tx.commit(&prev_store).await.unwrap();

        let checked = CheckedWrites::default();
        let records = RecordStore::new(
            &prev_reader,
            &fx.meta,
            &fx.doc,
            &fx.naming,
            &fx.own_cert,
            &checked,
            &fx.protocols,
        );
        let mut holds = DeletionHolds::default();
        let mut hold_seed = Tx::new(ns);
        holds
            .stage_validated_put_back(hold_a.clone(), &records, &mut hold_seed)
            .unwrap();
        let mut cursor = Cursor {
            generation: 2,
            seq: 12,
            sent: 5,
            ..Cursor::default()
        };

        // 1. Current-sequence merge orders by queued_n, takes max(cursor_seq), drops restored
        // hold when previous has matching pending and no hold/obs key, and reads clock lazily (0).
        let clock = CountingClock::new(5_000);
        let ctx = fx.displacement_ctx(&clock, duty);
        let mut tx = Tx::new(ns);
        restore_record_settlements(
            ctx,
            &fx.naming,
            &mut holds,
            &mut cursor,
            &[pending_b.clone(), pending_a_backup.clone()],
            Some(&prev_reader),
            &mut tx,
        )
        .await
        .unwrap();
        assert_eq!(clock.calls(), 0);
        assert!(holds.put_back(&hold_a.observation.id()).is_none());
        let merged_a = tx
            .pending_get::<PendingBatch>(&crate::app::batch::pending_key(&id_a))
            .unwrap()
            .flatten()
            .unwrap();
        assert_eq!(merged_a.cursor_seq, Some(10));
        assert_eq!(merged_a.queued_n, 1);
        let written_b = tx
            .pending_get::<PendingBatch>(&crate::app::batch::pending_key(&id_b))
            .unwrap()
            .flatten()
            .unwrap();
        assert_eq!(written_b.queued_n, 3);
        assert_eq!(
            tx.pending_get::<u64>(crate::app::batch::KEPT_NEXT).unwrap(),
            Some(Some(4))
        );

        // 2. Duplicate ID with mismatched kept_ms returns StoreError::Corrupt.
        let mut bad_dup = pending_b.clone();
        bad_dup.kept_ms = Some(9_999);
        let mut tx_bad = Tx::new(ns);
        let err = restore_record_settlements(
            ctx,
            &fx.naming,
            &mut holds,
            &mut cursor,
            &[pending_b, bad_dup],
            None,
            &mut tx_bad,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Corrupt)));

        // 3. Lost-sequence duplicate ends once with Uncertain, stages one KeptBatchDropped duty,
        // samples clock lazily once, and leaves cursor.sent untouched.
        let hold_lost = fx.make_hold(b"k-lost", 1, 7);
        let (id_lost, pending_lost) = fx.make_replacement(&hold_lost, [0xC3; 16], 900, 1, Some(7));
        let target_store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let target_reader = Reader::new(ns, target_store.clone());
        let mut tx_lost = Tx::new(ns);
        restore_record_settlements(
            ctx,
            &fx.naming,
            &mut holds,
            &mut cursor,
            &[pending_lost.clone(), pending_lost],
            None,
            &mut tx_lost,
        )
        .await
        .unwrap();
        assert_eq!(clock.calls(), 1);
        assert_eq!(cursor.sent, 5);
        tx_lost.commit(&target_store).await.unwrap();
        assert_eq!(
            crate::app::kept::read_kept_batch(target_reader.read_only(), ns, &clock, id_lost)
                .unwrap(),
            Some(crate::app::KeptBatchStatus::Dropped {
                dropped_at_ms: 5_000,
                reason: crate::app::KeptBatchDrop::Uncertain,
            })
        );
        assert_eq!(
            target_reader
                .get::<crate::app::events::KeptDuty>(&key::duty(1))
                .await
                .unwrap(),
            Some(crate::app::events::KeptDuty {
                to: vec!["sample".into()],
                duty: Duty::KeptBatchDropped { batch_id: id_lost },
            })
        );
        assert_eq!(
            target_reader
                .get::<crate::app::events::KeptDuty>(&key::duty(2))
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn test_end_skipped_publications_without_app() {
        let ns = "client/skip";
        let fx = SettlementFixture::new(2, Some(1));
        let clock = CountingClock::new(4_000);
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [32; EPOCH_LEN],
            },
        );
        let ctx = fx.displacement_ctx(&clock, duty);

        let prev_store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let prev_reader = Reader::new(ns, prev_store.clone());
        let target_store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let target_reader = Reader::new(ns, target_store.clone());

        // Path 1 (sent): previous store has Applied end -> carries end & advances cursor.sent.
        let mut hold_ended = fx.make_hold(b"s-ended", 2, 20);
        let (id_ended, pending_ended) =
            fx.make_replacement(&hold_ended, [0xD1; 16], 1_000, 1, Some(20));
        hold_ended.pending = Some(pending_ended.clone());
        hold_ended.cursor_generation = Some(2);

        // Path 2 (sent): active matching hold in `holds` (unsent copy with same body) -> merges
        // sent pending (`kept_ms`) and `cursor_generation`.
        let mut hold_active = fx.make_hold(b"s-active", 2, 21);
        let (id_active, pending_active) =
            fx.make_replacement(&hold_active, [0xD2; 16], 1_000, 2, None);
        let active_id = hold_active.observation.id();
        let mut hold_active_skipped = hold_active.clone();
        hold_active_skipped.pending = Some(pending_active.clone());
        hold_active_skipped.cursor_generation = Some(2);
        hold_active.pending = Some(PendingBatch {
            body: pending_active.body,
            kept_ms: None,
            ..PendingBatch::default()
        });

        // Path 3 (sent): pending already staged in `tx` -> copies cursor_seq from skipped hold.
        let mut hold_in_tx = fx.make_hold(b"s-tx", 2, 22);
        let (id_in_tx, pending_in_tx) =
            fx.make_replacement(&hold_in_tx, [0xD3; 16], 1_000, 3, None);
        hold_in_tx.pending = Some(pending_in_tx.clone());
        hold_in_tx.cursor_generation = Some(2);

        // Path 4 (sent): unmatched hold -> falls through to stage_displace_publication.
        let mut hold_displaced = fx.make_hold(b"s-disp", 2, 23);
        let (id_displaced, pending_displaced) =
            fx.make_replacement(&hold_displaced, [0xD4; 16], 1_000, 4, None);
        hold_displaced.pending = Some(pending_displaced);

        // Released path A: known end in previous + matching receipt in skipped.receipts.
        let mut hold_rel_receipt = fx.make_hold(b"r-rec", 2, 25);
        let (id_rel_ended, pending_rel_ended) =
            fx.make_replacement(&hold_rel_receipt, [0xD5; 16], 1_000, 5, Some(25));
        hold_rel_receipt.pending = Some(pending_rel_ended.clone());
        hold_rel_receipt.cursor_generation = Some(2);
        let rel_receipt_id = hold_rel_receipt.observation.id();

        // Released path B: no receipt in skipped.receipts -> calls stage_ended_receipt.
        let hold_rel_plain = fx.make_hold(b"r-plain", 2, 26);
        let rel_plain_id = hold_rel_plain.observation.id();

        // Seed previous store with Applied ends for id_ended and id_rel_ended.
        let mut prev_tx = Tx::new(ns);
        let mut scratch_cursor = Cursor {
            generation: 2,
            ..Cursor::default()
        };
        crate::app::kept::stage_end_kept_batch(
            &mut scratch_cursor,
            Some(1),
            3_500,
            &id_ended,
            &pending_ended,
            crate::app::kept::Ended::Applied,
            &mut prev_tx,
        )
        .unwrap();
        crate::app::kept::stage_end_kept_batch(
            &mut scratch_cursor,
            Some(1),
            3_600,
            &id_rel_ended,
            &pending_rel_ended,
            crate::app::kept::Ended::Applied,
            &mut prev_tx,
        )
        .unwrap();
        prev_tx.commit(&prev_store).await.unwrap();

        let checked = CheckedWrites::default();
        let records = RecordStore::new(
            &target_reader,
            &fx.meta,
            &fx.doc,
            &fx.naming,
            &fx.own_cert,
            &checked,
            &fx.protocols,
        );
        let mut holds = DeletionHolds::default();
        let mut seed_holds_tx = Tx::new(ns);
        holds
            .stage_validated_put_back(hold_active, &records, &mut seed_holds_tx)
            .unwrap();

        let mut skipped = SkippedHolds::default();
        skipped.sent.insert(id_ended, hold_ended);
        skipped.sent.insert(id_active, hold_active_skipped);
        skipped.sent.insert(id_in_tx, hold_in_tx);
        skipped.sent.insert(id_displaced, hold_displaced);
        skipped.receipts.insert(
            rel_receipt_id,
            crate::app::deletion::Receipt::new(
                hold_rel_receipt.observation.key,
                hold_rel_receipt.observation.delete,
                "sample".into(),
                "sample".into(),
                2,
                25,
            ),
        );
        skipped
            .released
            .insert(rel_receipt_id, (hold_rel_receipt, false));
        skipped
            .released
            .insert(rel_plain_id, (hold_rel_plain, false));

        let mut cursor = Cursor {
            generation: 2,
            seq: 26,
            sent: 10,
            ..Cursor::default()
        };
        let mut tx = Tx::new(ns);
        crate::app::batch::put_kept(&mut tx, &id_in_tx, &pending_in_tx).unwrap();
        end_skipped_publications(
            &target_reader,
            ctx,
            &mut holds,
            &mut cursor,
            skipped,
            Some(&prev_reader),
            &mut tx,
        )
        .await
        .unwrap();
        tx.commit(&target_store).await.unwrap();

        // Path 1 & Released A carried Applied ends and advanced cursor.sent to 25.
        assert_eq!(cursor.sent, 25);
        assert_eq!(
            crate::app::kept::read_kept_batch(target_reader.read_only(), ns, &clock, id_ended)
                .unwrap(),
            Some(crate::app::KeptBatchStatus::Applied {
                applied_at_ms: 3_500
            })
        );
        assert_eq!(
            crate::app::kept::read_kept_batch(target_reader.read_only(), ns, &clock, id_rel_ended)
                .unwrap(),
            Some(crate::app::KeptBatchStatus::Applied {
                applied_at_ms: 3_600
            })
        );

        // Path 2 merged pending (`kept_ms`) and `cursor_generation` into the active hold.
        let merged_hold = holds.put_back(&active_id).unwrap();
        assert_eq!(
            merged_hold.pending.as_ref().and_then(|p| p.kept_ms),
            Some(1_000)
        );
        assert_eq!(merged_hold.cursor_generation, Some(2));

        // Path 3 updated cursor_seq on the tx-staged pending batch.
        let updated_in_tx = target_reader
            .get::<PendingBatch>(&crate::app::batch::pending_key(&id_in_tx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated_in_tx.cursor_seq, Some(22));

        // Path 4 displaced the unmatched hold into an Uncertain drop with a KeptBatchDropped duty.
        assert_eq!(
            crate::app::kept::read_kept_batch(target_reader.read_only(), ns, &clock, id_displaced)
                .unwrap(),
            Some(crate::app::KeptBatchStatus::Dropped {
                dropped_at_ms: 4_000,
                reason: crate::app::KeptBatchDrop::Uncertain,
            })
        );
        assert_eq!(
            target_reader
                .get::<crate::app::events::KeptDuty>(&key::duty(1))
                .await
                .unwrap(),
            Some(crate::app::events::KeptDuty {
                to: vec!["sample".into()],
                duty: Duty::KeptBatchDropped {
                    batch_id: id_displaced,
                },
            })
        );

        // Both released holds recorded receipts (one via settle_restored_release, one via stage_ended_receipt).
        assert!(holds.contains_receipt(&rel_receipt_id));
        assert!(holds.contains_receipt(&rel_plain_id));
    }
}
