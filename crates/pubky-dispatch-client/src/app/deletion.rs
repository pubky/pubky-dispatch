//! A collection owner's observation of a signed record deletion (Dispatch spec 8.2).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::{b64, serde_b64};
use pubky_dispatch_core::ops::{Condition, OpKind, RecordPut, RecordVersion, SignedOp};
use pubky_dispatch_core::records::{AppCert, IdentityDoc};
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};

use super::events::Duty;
use super::order::{FeedOrder, Kept};
use super::records::store::{DutyCursor, RecordStore};
use super::records::{self, DeleteBase, DeletionHolds};
use super::state::{Reader, Tx};
use super::{AppError, ProtocolSet};

pub(super) const PREFIX: &str = "delobs/";
pub(super) const RECEIPTS: &str = "delack/";

pub(super) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[PREFIX, RECEIPTS])
}

/// Space for the signed delete, sealed predecessor, their certificates and proof,
/// the outstanding signed batch, its successor merge, the owner's local writes and mark.
pub(super) const ROOM: u64 = 9 << 20;
const _: () = assert!(
    2 * pubky_dispatch_core::ops::MAX_OP_BYTES as u64
        + (128 << 10)
        + ((2 * pubky_dispatch_core::ops::MAX_OP_BYTES
            + super::MAX_STEP_LOCAL_BYTES
            + super::MAX_SEEN_MARK_BYTES) as u64
            * 4
            / 3)
        < ROOM
        && ROOM < crate::store::MAX_VALUE_BYTES
);

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Predecessor {
    pub(super) source: records::KeptOp,
    pub(super) exact: bool,
    pub(super) dated_at_expected: bool,
    /// The predecessor's time from its verified stub or proof (Dispatch wire 6.2).
    pub(super) written_at_ms: Option<u64>,
}

/// The immutable evidence still owed to the collection's owner.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Observation {
    #[serde(with = "serde_b64")]
    pub(super) key: [u8; 32],
    pub(super) owner: String,
    pub(super) collection: String,
    pub(super) delete: DeleteBase,
    pub(super) operation: SignedDoc,
    pub(super) proof: Option<SignedDoc>,
    pub(super) authenticated: bool,
    pub(super) cert: SignedDoc,
    pub(super) generation: u64,
    pub(super) seq: u64,
    pub(super) page_time_ms: Option<u64>,
    pub(super) held: bool,
    pub(super) seen: Option<records::SeenMark>,
    pub(super) predecessor: Option<Predecessor>,
    pub(super) written_at_ms: Option<u64>,
    /// A verified stub or receipt established the callback time here (Dispatch spec 12.4).
    #[serde(default)]
    pub(super) time_proved: bool,
}

impl std::fmt::Debug for Observation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observation")
            .field("owner", &self.owner)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// Original times available to every copy of a duty during this restore (Dispatch spec 12.4).
pub(super) struct RestoreGrants<'a> {
    pub(super) doc: &'a IdentityDoc,
    pub(super) naming: &'a pubky_dispatch_core::ident::NamingKey,
    dates: BTreeMap<[u8; 32], u64>,
    own_app_id: Option<[u8; 16]>,
}

impl<'a> RestoreGrants<'a> {
    pub(super) fn new<'b>(
        doc: &'a IdentityDoc,
        naming: &'a pubky_dispatch_core::ident::NamingKey,
        local: impl Iterator<Item = &'b Observation>,
        backup: impl Iterator<Item = &'b Observation>,
    ) -> Result<Self, AppError> {
        let mut dates = BTreeMap::new();
        for (observed, local) in local.map(|o| (o, true)).chain(backup.map(|o| (o, false))) {
            let deletion = SignedOp::peek(&observed.operation).map_err(|_| super::corrupt())?;
            let time = (local && observed.time_proved)
                .then_some(observed.written_at_ms)
                .flatten()
                .or_else(|| observed.portable_date(&deletion, doc).map(|d| d.time));
            if let Some(time) = time {
                dates.entry(deletion.item_hash()?).or_insert(time);
            }
        }
        Ok(Self {
            doc,
            naming,
            dates,
            own_app_id: None,
        })
    }

    /// Record the reading app's own App ID so an own uniform-policy predecessor keeps its
    /// local standing rule (Dispatch spec 10.3 check 2).
    pub(super) fn for_app(mut self, app_id: [u8; 16]) -> Self {
        self.own_app_id = Some(app_id);
        self
    }
}

impl Observation {
    pub(super) fn date(&mut self, time: u64) -> bool {
        let changed = self.written_at_ms != Some(time) || !self.time_proved;
        self.written_at_ms = Some(time);
        self.time_proved = true;
        changed
    }

    /// Whether a verified chain stub at `(generation, seq, item_hash)` is the original
    /// operation's stub, which dates the delete (Dispatch spec 10.3).
    pub(super) fn is_original_op_stub(
        &self,
        generation: u64,
        seq: u64,
        item_hash: [u8; 32],
    ) -> Result<bool, AppError> {
        if self.generation != generation
            || self.seq != seq
            || self.delete.item_hash != item_hash
            || self.delete.version != RecordVersion::new(generation, seq)
        {
            return Ok(false);
        }
        let signed = SignedOp::peek(&self.operation).map_err(|_| super::corrupt())?;
        Ok(signed.body().generation == generation)
    }

    fn portable_date(
        &self,
        op: &SignedOp,
        doc: &IdentityDoc,
    ) -> Option<pubky_dispatch_core::shared::Dated> {
        pubky_dispatch_core::shared::date_write(self.proof.as_ref()?, op, doc).ok()
    }

    pub(super) fn revision(&self) -> pubky_dispatch_core::shared::ApplicationRef {
        pubky_dispatch_core::shared::ApplicationRef {
            generation: self.generation,
            seq: self.seq,
            item_hash: self.delete.item_hash,
        }
    }

    pub(super) fn put(&self) -> Result<RecordPut, AppError> {
        let op = SignedOp::peek(&self.operation).map_err(|_| super::corrupt())?;
        match &op.body().kind {
            OpKind::RecordPut(put) => Ok(put.clone()),
            _ => Err(super::corrupt()),
        }
    }

    pub(super) fn id(&self) -> ([u8; 32], RecordVersion, [u8; 32]) {
        (self.key, self.delete.version, self.delete.item_hash)
    }

    pub(super) fn store_key(&self) -> String {
        self.key_in(PREFIX)
    }

    pub(super) fn key_in(&self, prefix: &str) -> String {
        format!(
            "{prefix}{}/{}/{}/{}",
            b64(&self.key),
            self.delete.version.generation,
            self.delete.version.version,
            b64(&self.delete.item_hash)
        )
    }

    fn prior_write(
        &self,
        doc: &IdentityDoc,
        deletion: &SignedOp,
        own_app_id: Option<[u8; 16]>,
        naming: &pubky_dispatch_core::ident::NamingKey,
    ) -> Result<Option<SignedOp>, AppError> {
        let Some(prior) = &self.predecessor else {
            return Ok(None);
        };
        let identity = doc.identity();
        let cert = AppCert::verify(&prior.source.cert, &identity).map_err(|_| super::corrupt())?;
        let op = SignedOp::verify(
            &prior.source.op,
            &cert.signing_key(),
            &identity,
            Some(&cert.app_id()),
        )
        .map_err(|_| super::corrupt())?;
        let (OpKind::RecordPut(put), OpKind::RecordPut(d)) =
            (&op.body().kind, &deletion.body().kind)
        else {
            return Err(super::corrupt());
        };
        if put.key != self.key
            || records::check_record_address(
                put,
                &super::Collection::new(&self.collection, d.policy.clone()),
                &identity,
                naming,
                None,
            )
            .is_some()
            || put.value_sealed.looks_like_delete()
            || (!put.policy.has_operation_scopes() && !put.allows_writer(&cert))
        {
            return Err(super::corrupt());
        }
        let time = prior
            .source
            .proof
            .as_ref()
            .and_then(|proof| pubky_dispatch_core::shared::date_write(proof, &op, doc).ok())
            .map(|dated| dated.time)
            .or(prior.written_at_ms);
        if !records::deletion_grant_counts(&cert, put, time, Some(doc), own_app_id) {
            return Ok(None);
        }
        Ok(Some(op))
    }

    /// An imported mark or a claimed version cannot authenticate the predecessor. A
    /// delete can name its application directly. Otherwise its service proof must
    /// establish the signed predecessor at the delete's expected version.
    pub(super) fn restore_evidence(
        &mut self,
        grants: &RestoreGrants<'_>,
        writer: &AppCert,
    ) -> Result<bool, AppError> {
        let doc = grants.doc;
        let deletion = SignedOp::peek(&self.operation).map_err(|_| super::corrupt())?;
        let OpKind::RecordPut(d) = &deletion.body().kind else {
            return Err(super::corrupt());
        };
        let dated = self.portable_date(&deletion, doc);
        self.authenticated &= dated.and_then(|dated| dated.version) == Some(self.delete.version);
        if let Some(&time) = grants.dates.get(&self.delete.item_hash) {
            self.date(time);
        } else {
            self.time_proved = false;
            self.written_at_ms = None;
        }
        if !self.role_counts(writer, Some(doc))? {
            return Ok(false);
        }
        // The backup needs a separate receipt to date the predecessor. Naming its
        // operation supplies no time for its writer's grant (Dispatch wire 6.2).
        if let Some(prior) = &mut self.predecessor {
            prior.written_at_ms = None;
        }
        let Some(op) = self.prior_write(doc, &deletion, grants.own_app_id, grants.naming)? else {
            self.predecessor = None;
            return Ok(true);
        };
        let hash = op.item_hash()?;
        let named: Vec<_> = deletion
            .body()
            .conditions
            .iter()
            .filter_map(|c| match c {
                Condition::RecordCurrent {
                    key,
                    revision,
                    deleted,
                } if *key == self.key => Some((revision, deleted)),
                _ => None,
            })
            .collect();
        let prior = self.predecessor.as_mut().ok_or_else(super::corrupt)?;
        let dated = prior
            .source
            .proof
            .as_ref()
            .and_then(|proof| pubky_dispatch_core::shared::date_write(proof, &op, doc).ok());
        prior.written_at_ms = dated.map(|d| d.time);
        let version = dated.and_then(|d| d.version);
        prior.dated_at_expected = version == Some(d.expected_version);
        let named_match = !named.is_empty()
            && named
                .iter()
                .all(|(revision, deleted)| !**deleted && revision.item_hash == hash);
        if !named_match && version.is_none_or(|v| v > d.expected_version) {
            self.predecessor = None;
        } else {
            prior.exact &= named_match
                || (named.is_empty()
                    && version == Some(d.expected_version)
                    && doc
                        .body()
                        .recovery_from
                        .is_none_or(|lost| d.expected_version.generation > lost));
        }
        Ok(true)
    }

    pub(super) fn check(
        &self,
        protocols: &ProtocolSet,
        identity: &[u8; 32],
        naming: &pubky_dispatch_core::ident::NamingKey,
    ) -> Result<AppCert, AppError> {
        let owner = protocols
            .of_collection(&self.collection)
            .ok_or_else(super::corrupt)?;
        if owner.name != self.owner
            || self.delete.version.is_none()
            || self.seq == 0
            || self
                .seen
                .as_ref()
                .is_some_and(|m| m.mark.len() > super::MAX_SEEN_MARK_BYTES)
        {
            return Err(super::corrupt());
        }
        let cert = AppCert::verify(&self.cert, identity).map_err(|_| super::corrupt())?;
        let signed = SignedOp::verify(
            &self.operation,
            &cert.signing_key(),
            identity,
            Some(&cert.app_id()),
        )
        .map_err(|_| super::corrupt())?;
        let OpKind::RecordPut(deletion) = &signed.body().kind else {
            return Err(super::corrupt());
        };
        if signed.item_hash()? != self.delete.item_hash
            || deletion.key != self.key
            || !deletion.value_sealed.looks_like_delete()
            || !owner.protocol.collections().iter().any(|c| {
                c.name == self.collection
                    && records::check_record_address(deletion, c, identity, naming, None).is_none()
            })
        {
            return Err(super::corrupt());
        }
        if let Some(prior) = &self.predecessor {
            let op = SignedOp::peek(&prior.source.op).map_err(|_| super::corrupt())?;
            let OpKind::RecordPut(put) = &op.body().kind else {
                return Err(super::corrupt());
            };
            let member = super::Collection::new(&self.collection, deletion.policy.clone());
            if put.key != self.key
                || records::check_record_address(put, &member, identity, naming, None).is_some()
            {
                return Err(super::corrupt());
            }
        }
        Ok(cert)
    }

    /// Recheck grants using the verified times available on restore, preserving
    /// locally authenticated predecessor evidence (Dispatch wire 6.2).
    pub(super) fn retain_local(
        &mut self,
        grants: &RestoreGrants<'_>,
        writer: &AppCert,
    ) -> Result<bool, AppError> {
        let doc = grants.doc;
        if let Some(&time) = grants.dates.get(&self.delete.item_hash) {
            self.date(time);
        }
        if !self.role_counts(writer, Some(doc))? {
            return Ok(false);
        }
        if self.predecessor.is_some() {
            let deletion = SignedOp::peek(&self.operation).map_err(|_| super::corrupt())?;
            if self
                .prior_write(doc, &deletion, grants.own_app_id, grants.naming)?
                .is_none()
            {
                self.predecessor = None;
            }
        }
        Ok(true)
    }

    /// Check the role at the verified write time. Loading or restoring also checks
    /// the writer's standing in the newest held identity document (Dispatch wire 6.2).
    pub(super) fn role_counts(
        &self,
        cert: &AppCert,
        doc: Option<&IdentityDoc>,
    ) -> Result<bool, AppError> {
        let op = SignedOp::peek(&self.operation).map_err(|_| super::corrupt())?;
        let OpKind::RecordPut(put) = &op.body().kind else {
            return Err(super::corrupt());
        };
        let time = self
            .written_at_ms
            .filter(|_| self.time_proved)
            .or_else(|| self.portable_date(&op, doc?).map(|d| d.time));
        Ok(
            pubky_dispatch_core::ops::check_permanent(put, op.body().generation).is_ok()
                && records::deletion_grant_counts(cert, put, time, doc, None),
        )
    }
}

pub(super) type Id = ([u8; 32], RecordVersion, [u8; 32]);
pub(super) type Observations = BTreeMap<Id, Observation>;
pub(super) type Receipts = BTreeMap<Id, Receipt>;

/// Identifies the owner's already committed writes while the delete can be read again.
/// The owner keeps the contents in its own state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Receipt {
    #[serde(with = "serde_b64")]
    pub(super) key: [u8; 32],
    pub(super) delete: DeleteBase,
    pub(super) owner: String,
    pub(super) read_scope: String,
    pub(super) generation: u64,
    pub(super) seq: u64,
}

impl Receipt {
    pub(super) fn new(
        key: [u8; 32],
        delete: DeleteBase,
        owner: String,
        read_scope: String,
        generation: u64,
        seq: u64,
    ) -> Self {
        Self {
            key,
            delete,
            owner,
            read_scope,
            generation,
            seq,
        }
    }

    pub(super) fn id(&self) -> Id {
        (self.key, self.delete.version, self.delete.item_hash)
    }

    pub(super) fn store_key(&self) -> String {
        format!(
            "{RECEIPTS}{}/{}/{}/{}",
            b64(&self.key),
            self.delete.version.generation,
            self.delete.version.version,
            b64(&self.delete.item_hash)
        )
    }

    pub(crate) fn valid(&self) -> bool {
        self.seq != 0
            && !self.delete.version.is_none()
            && pubky_dispatch_core::scopes::is_scope(&self.read_scope)
    }
}

pub(super) async fn load_receipts(reader: &Reader) -> Result<Receipts, AppError> {
    let mut receipts = Receipts::new();
    for (suffix, receipt) in reader.scan::<Receipt>(RECEIPTS).await? {
        if !receipt.valid() || receipt.store_key().strip_prefix(RECEIPTS) != Some(&suffix) {
            return Err(super::corrupt());
        }
        receipts.insert(receipt.id(), receipt);
    }
    Ok(receipts)
}

pub(super) fn layer_receipts(
    layers: &[super::LayerOut],
    pending: &mut Observations,
) -> Result<Receipts, AppError> {
    let mut receipts = Receipts::new();
    for layer in layers {
        for receipt in &layer.deletions {
            if receipt.owner != layer.name
                || !receipt.valid()
                || receipts.insert(receipt.id(), receipt.clone()).is_some()
            {
                return Err(super::corrupt());
            }
            pending.remove(&receipt.id());
        }
    }
    Ok(receipts)
}

pub(super) async fn load(reader: &Reader) -> Result<Observations, AppError> {
    let mut retained = Observations::new();
    for (suffix, observation) in reader.scan::<Observation>(PREFIX).await? {
        if observation.store_key().strip_prefix(PREFIX) != Some(&suffix) {
            return Err(super::corrupt());
        }
        retained.insert(observation.id(), observation);
    }
    Ok(retained)
}

pub(super) fn restore(
    local: Observations,
    backup: &[Observation],
    protocols: &ProtocolSet,
    grants: &RestoreGrants<'_>,
) -> Result<(Observations, BTreeSet<Id>), AppError> {
    let mut retained = Observations::new();
    let mut skipped = BTreeSet::new();
    for observed in backup {
        let mut observed = observed.clone();
        let cert = observed.check(protocols, &grants.doc.identity(), grants.naming)?;
        if !observed.restore_evidence(grants, &cert)? {
            skipped.insert(observed.id());
            continue;
        }
        if retained.insert(observed.id(), observed).is_some() {
            return Err(super::corrupt());
        }
    }
    for (id, mut local) in local {
        let cert = local.check(protocols, &grants.doc.identity(), grants.naming)?;
        if !local.retain_local(grants, &cert)? {
            skipped.insert(id);
            continue;
        }
        local.page_time_ms = local
            .page_time_ms
            .or_else(|| retained.get(&id).and_then(|b| b.page_time_ms));
        retained.insert(id, local);
    }
    Ok((retained, skipped))
}

/// Owed deletion positions formatted as [`Kept`] entries for feed ordering.
pub(in crate::app) fn deletion_positions(holds: &DeletionHolds) -> impl Iterator<Item = Kept> + '_ {
    holds.owed_deletions().map(|d| Kept {
        generation: d.generation,
        seq: d.seq,
        names: vec![d.owner.clone()],
        call: false,
        held_gap: None,
        deny: false,
    })
}

/// Owed deletion observations sorted in feed order for deterministic retry delivery.
pub(in crate::app) fn owed_deletion_ids(
    records: &RecordStore<'_>,
    holds: &DeletionHolds,
) -> Vec<(FeedOrder, Id)> {
    let mut due: Vec<_> = holds
        .owed_deletions()
        .map(|d| (records.feed_order(d.generation, d.seq), d.id()))
        .collect();
    due.sort_unstable();
    due
}

/// Stage [`Duty::RestoreLeftBehind`] for every dropped deletion ID no longer present in
/// pending observations or active put-back holds.
pub(in crate::app) fn stage_dropped_deletions(
    holds: &DeletionHolds,
    protocols: &ProtocolSet,
    duty: DutyCursor,
    mut dropped: BTreeSet<Id>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    dropped.retain(|id| {
        !holds.deletion_map().contains_key(id) && !holds.put_back_map().contains_key(id)
    });
    if !dropped.is_empty() {
        tx.stage_duty(
            duty.next,
            duty.epoch,
            protocols.names(),
            Duty::RestoreLeftBehind {
                duty_events: 0,
                owed_calls: dropped.len() as u64,
                record_edits: 0,
            },
        )?;
    }
    Ok(())
}

/// Opened predecessor payload and write metadata assembled for a [`super::RecordDeletion`] view.
pub(in crate::app) type DeletionCallbackData = (
    Option<Vec<u8>>,
    pubky_dispatch_core::ident::Policy,
    [u8; 16],
    RecordVersion,
);

/// Build the [`super::RecordDeletion`] callback payload and open any exact predecessor value
/// without borrowing `App`.
pub(in crate::app) fn build_deletion_callback_data(
    records: &RecordStore<'_>,
    scope_keys: &pubky_dispatch_core::keys::ScopeKeys,
    hold: &Observation,
    deletion: &SignedOp,
) -> Result<DeletionCallbackData, AppError> {
    let OpKind::RecordPut(put) = &deletion.body().kind else {
        return Err(super::corrupt());
    };
    let prior = hold.prior_write(
        records.own_doc,
        deletion,
        Some(records.meta.app_id),
        records.naming,
    )?;
    let opened = prior.as_ref().and_then(|op| {
        let OpKind::RecordPut(put) = &op.body().kind else {
            return None;
        };
        match put
            .value_sealed
            .open_with(scope_keys, &records.meta.identity, &hold.key)
            .ok()?
        {
            pubky_dispatch_core::sealed::RecordValue::Json(value) => Some(value),
            _ => None,
        }
    });
    let writer = deletion.body().app_id.ok_or_else(super::corrupt)?;
    Ok((opened, put.policy.clone(), writer, put.expected_version))
}
