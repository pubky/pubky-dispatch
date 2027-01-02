//! Provider loss and recovery, the app's side (Dispatch spec 12.6; Dispatch wire 7.4.14), and
//! the evidence an app keeps for the uploads of a move or a recovery.
//!
//! When the newest own `identity.json` names a new generation with `recovery_from` at least
//! the generation followed, the identity declared that generation lost. The app starts the
//! recovery in one commit, before any call: it follows the new service, starts a new cursor
//! and chain view from the start of the new sequence, keeps the old service's newest head,
//! and makes a fresh receive key, `n` higher than every `n` it registered, with the batch
//! that delivers its record and registers that key, signed once. Then, each step committed
//! as done before the next:
//!
//! 1. **Register** (step 1): the kept batch, until answered; the recovery record's time is
//!    the declaration's.
//! 2. **Upload** (step 3): the lost generation's `identity.json`, the record and claim
//!    operations it keeps with their writers' certificates and the old service's proofs,
//!    the old newest head (only while its continuity is verified) and the proofs it keeps,
//!    before its first record write, in as many pages as it takes ([`evidence`]).
//! 3. **Lists** (step 2): with `lists.manage`, the kept peers and deny list from its copy of
//!    the lists; with `lists.read`, the deny list.
//! 4. **Re-sends** (step 4): the protocol queues its re-send requests for what the
//!    counterparties' inboxes accepted after the cursor's time at the old service, and names
//!    the counterparties whose reply grants the app adds back; its local writes
//!    commit with the step, once.
//! 5. **Reply peers** (step 2): the entries added back, never for a denied identity.
//!
//! The app stays in reconcile mode until the protocol's reconciliation ends it (Dispatch spec
//! 12.6 steps 5 and 6, 12.4): the obligations from before the loss are uncertain, which is
//! the protocol's to judge with the declaration time and the residual window.

pub(super) mod answers;
mod evidence;
pub(super) mod inventory;
pub(super) mod lists;
mod plan;
mod roster;
pub(super) use plan::UploadWait;

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::chain::{
    ItemType, ServiceTransition, SignedHead, TransitionProof, Verifier,
};
use pubky_dispatch_core::enc::{b64, hash, pubky_id, serde_b64_vec};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{Condition, MAX_BATCH_ENTRIES, OpKind, Position, SignedOp};
use pubky_dispatch_core::records::{
    AppCert, CLOCK_TOLERANCE_MS, IdentityDoc, ReceiveKeyBody, ReceiveKeyRecord,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::batch::settle_list_op;
use super::chain::ChainView;
use super::context::LocalView;
use super::error::{AppError, Refusal};
use super::events::{AppEvent, Duty, KeptRefusal};
use super::identity::REVALIDATION_MS;
use super::list_settlement::outstanding_list_batches_in;
use super::order::FeedEpoch;
use super::protocol::{LocalWrite, MAX_LOSS_REPLY_PEERS, MAX_STEP_LOCAL_BYTES, local_writes_bytes};
use super::state::{Cursor, DutyEpoch, Reader, RestoreState, Tx, key};
use super::writer_certs::WriterCertCache;
use super::{App, KeptOp, SharedEvidence};
use crate::client::Batch;
use crate::client::answers::{
    EntryPart, FeedItem, FeedPage, FeedQuery, RecoveryUpload, UploadedOp,
};
use crate::error::{ClientError, StoreError};
use plan::{ListCursorSelection, ListPagePlan, UploadErrorDisposition, ValidatedEvidence};

/// How long after a declared loss an attempt at the old service may be dated, by that
/// service's own time: 35 minutes from the declaration (Dispatch spec 12.6, "Residual
/// risk"). It is the whole window, with both services' clocks in it: add no tolerance to it.
pub const LOSS_WINDOW_MS: u64 = 35 * 60 * 1000;

// What the window has to cover: the 60 seconds an app trusts its own `identity.json` before
// an attempt; the app's clock up to a tolerance ahead of the old service's time, and the
// request taken until a tolerance after its timestamp; the old service's time up to two
// tolerances ahead of true time, and the new service's up to two behind it; and the minute
// the old service may reserve, once in the time the app compared its clock with and once in
// the time it stamps.
const _: () = assert!(LOSS_WINDOW_MS >= REVALIDATION_MS + 6 * CLOCK_TOLERANCE_MS + 2 * 60_000);

/// The keys of this file's records (`STATE.md`, "Moves, recovery and push").
pub(crate) mod keys {
    use super::b64;

    /// A provider loss being followed, or followed.
    pub(crate) const LOSS: &str = "loss";

    /// The identity document at the opening of the latest loss.
    pub(super) const OPENING: &str = "loss/opening";

    /// The local key a protocol registered for future loss inventories.
    pub(crate) fn checkpoint(protocol: &str) -> String {
        format!("loss-checkpoint/{protocol}")
    }

    /// A kept operation, by its document hash.
    pub(crate) fn op(hash: &[u8; 32]) -> String {
        format!("ev/op/{}", b64(hash))
    }

    /// A kept transition proof, by its document hash.
    pub(crate) fn proof(hash: &[u8; 32]) -> String {
        format!("ev/proof/{}", b64(hash))
    }
}

/// Evidence an app keeps for the uploads of a move or a recovery (Dispatch spec 12.5 step 3,
/// 12.6 step 3): the records layer, or the protocol, hands it over as it takes it. Its
/// `Debug` shows no content.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Evidence {
    /// A signed `record.put` or claim entry, with its writer's certificate and, when held,
    /// the transition proof of its write.
    Op {
        /// The signed operation, with its sealed value.
        op: SignedDoc,
        /// Its writer's certificate.
        cert: SignedDoc,
        /// The service's transition proof, if held.
        proof: Option<SignedDoc>,
    },
    /// A transition proof kept on its own: a SETTLED or tombstone proof, the proof of a
    /// record version, or of one of the app's own attempts still open.
    Proof(SignedDoc),
}

impl std::fmt::Debug for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Evidence::Op { proof, .. } => {
                write!(f, "Evidence::Op(proof: {})", proof.is_some())
            }
            Evidence::Proof(_) => f.write_str("Evidence::Proof"),
        }
    }
}

/// A provider loss as the protocol sees it (Dispatch spec 12.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderLoss {
    /// The generation lost.
    pub lost_generation: u64,
    /// The generation recovered at.
    pub generation: u64,
    /// When the loss was declared: the recovery record's service time, in Unix
    /// milliseconds. Without that record it is the new service's time at this app's
    /// registration there, which is never earlier. 0 until the app has registered; a
    /// protocol is only ever asked with it set.
    pub declared_at_ms: u64,
    /// The acceptance time to ask re-sends from: the time of the cursor at the old service
    /// (Dispatch spec 12.6 step 4).
    pub accepted_from_ms: u64,
    /// The latest time, by the old service, that an attempt made there may carry: the
    /// declaration plus [`LOSS_WINDOW_MS`], and 0 while `declared_at_ms` is. Which
    /// obligations that makes uncertain is the protocol's (Dispatch spec 12.6 step 5).
    pub uncertain_until_ms: u64,
    /// Items counted as unverified in the signed results of the evidence upload, all its
    /// requests together (Dispatch wire 7.4.14).
    pub unverified: u64,
}

/// What the protocol does about a provider loss (Dispatch spec 12.6 steps 2 and 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LossActions {
    /// The counterparties in its records, whose reply grants the app adds back,
    /// except identities on its copy of the deny list. At most
    /// [`super::MAX_LOSS_REPLY_PEERS`] are added back, the first in key order; how many
    /// more there were is kept with the loss ([`RecoveryInfo::reply_peers_left_out`]).
    pub reply_peers: Vec<[u8; 32]>,
    /// The protocol's local writes that queue its re-send requests, committed once.
    pub local: Vec<LocalWrite>,
}

/// A provider loss the app follows or followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryInfo {
    /// The protocol's view of the loss.
    pub loss: ProviderLoss,
    /// The step the app will resume after a restart (Dispatch spec 12.6).
    pub step: RecoveryStep,
    /// Whether the app's steps of the recovery have all run.
    pub steps_done: bool,
    /// How many counterparties of [`LossActions::reply_peers`] past
    /// [`super::MAX_LOSS_REPLY_PEERS`] the app didn't add back: their writes are refused
    /// `403 not_admitted` until a write of the app's admits them again (Dispatch spec 7).
    pub reply_peers_left_out: u64,
    /// How many claim entries the app's upload left out for want of a certificate of their
    /// writer that verifies them ([`super::SharedEvidence::claim_entries_left_out`]): the
    /// writer's own app uploads them, if it still holds them.
    pub claim_entries_left_out: u64,
}

/// The steps of following a loss, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RecoveryStep {
    /// Register this installation at the followed generation.
    Register,
    /// Upload retained evidence.
    Upload,
    /// Restore the account's allow and deny lists.
    Lists,
    /// Resume the protocol's resend requests.
    Resend,
    /// Rebuild reply grants.
    ReplyPeers,
    /// All recovery steps have completed.
    Done,
}

/// `loss`: a provider loss being followed (Dispatch spec 12.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LossRecord {
    pub(crate) lost_generation: u64,
    pub(crate) generation: u64,
    pub(crate) step: RecoveryStep,
    /// The old service's newest head, while the app had verified the chain it vouches for.
    pub(crate) newest_head: Option<Value>,
    /// The acceptance time of the last entry the cursor passed at the old service.
    pub(crate) cursor_time_ms: u64,
    pub(crate) declared_at_ms: Option<u64>,
    /// The new receive key's `n`.
    pub(crate) key_n: u64,
    /// The batch of the current step, signed once and kept until answered.
    #[serde(with = "serde_b64_vec", default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) batch: Vec<u8>,
    /// The counterparties whose reply grants are still to be added back.
    pub(crate) reply_peers: Vec<String>,
    /// How many counterparties the protocol named past [`MAX_LOSS_REPLY_PEERS`], not
    /// added back.
    pub(crate) reply_peers_left_out: u64,
    /// How many kept claim entries the upload left out, without a certificate.
    pub(crate) claim_entries_left_out: u64,
    /// How many items the signed results of the evidence pages answered so far counted as
    /// unverified.
    pub(crate) unverified: u64,
    /// The place the evidence upload has reached, while pages are left
    /// ([`evidence::Page::place`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) evidence_sent: Option<[u8; 32]>,
    /// The recipients when the resend step began, in their original order.
    /// A protocol added by a later restore has no callback for this loss.
    pub(crate) callback_owners: Vec<String>,
    /// The number of those callbacks already committed with their local writes.
    pub(crate) answered: usize,
}

/// When a loss's list step may run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListUpload {
    /// As the loss gets to it: at the host's own call, and after a read's feed.
    Now,
    /// Left to the read, which runs it after its feed ([`App::list_step_after_read`]), so
    /// that a removal the feed shows is left out (Dispatch spec 12.6 step 3), or to the
    /// host's call.
    AfterFeed,
}

/// Narrow inputs for staging one protocol's `provider_lost` resend callback answer.
struct ResendAnswerInput<'a> {
    protocol: &'a str,
    identity: [u8; 32],
    may_add_reply: bool,
    denied: &'a BTreeSet<[u8; 32]>,
    actions: LossActions,
    next_duty: u64,
    duty_epoch: DutyEpoch,
}

/// Narrow inputs for staging the durable commit at the end of a loss step.
struct LossStepCommit<'a> {
    list_step: lists::ListStep,
    restored_sent: u64,
    recovered: bool,
    next_duty: u64,
    duty_epoch: DutyEpoch,
    protocol_names: &'a [String],
}

impl LossRecord {
    /// Load the stored provider loss record from `reader`, if any.
    pub(crate) async fn load(reader: &Reader) -> Result<Option<Self>, AppError> {
        reader.get(keys::LOSS).await
    }

    /// Whether a stored provider loss is unfinished and may take its next step now.
    pub(crate) async fn runs_now_in(reader: &Reader, lists: ListUpload) -> Result<bool, AppError> {
        Ok(Self::load(reader)
            .await?
            .is_some_and(|loss| loss.runs_now(lists)))
    }

    /// Stage one protocol's `provider_lost` answer into `tx` and return the next `LossRecord`
    /// state to adopt once `tx` commits, leaving `self` untouched if staging fails.
    fn stage_resend_answer(
        &self,
        input: ResendAnswerInput<'_>,
        tx: &mut Tx,
    ) -> Result<Self, AppError> {
        let mut next = self.clone();
        next.add_reply_peers(
            input
                .actions
                .reply_peers
                .iter()
                .filter(|who| {
                    input.may_add_reply && **who != input.identity && !input.denied.contains(*who)
                })
                .map(pubky_id)
                .collect(),
        );
        next.answered = next.answered.checked_add(1).ok_or_else(corrupt)?;
        if next.answered == next.callback_owners.len() {
            next.step = RecoveryStep::ReplyPeers;
            next.callback_owners.clear();
            next.answered = 0;
        }
        if local_writes_bytes(&input.actions.local) > MAX_STEP_LOCAL_BYTES {
            // Over the bound: not committed, and not asked again, since the same
            // answer would come and the recovery would never go on; the protocol
            // is told, and the loss goes on.
            let view = next.view();
            tx.stage_duty(
                input.next_duty,
                input.duty_epoch,
                vec![input.protocol.to_owned()],
                Duty::LocalWritesRefused {
                    call: KeptRefusal::Loss {
                        lost_generation: view.lost_generation,
                        generation: view.generation,
                        declared_at_ms: view.declared_at_ms,
                        unverified: view.unverified,
                        accepted_from_ms: view.accepted_from_ms,
                        uncertain_until_ms: view.uncertain_until_ms,
                    },
                },
            )?;
        } else {
            tx.local(&super::protocols::qualify(
                input.protocol,
                input.actions.local,
            ))?;
        }
        tx.put(keys::LOSS, &next)?;
        Ok(next)
    }

    /// Stage the end-of-step loss record, list-step markers, unverified-list duty, and
    /// post-recovery listing obligation into `tx`.
    async fn stage_step_commit(
        &self,
        reader: &Reader,
        input: LossStepCommit<'_>,
        tx: &mut Tx,
    ) -> Result<Option<super::records::ListDue>, AppError> {
        if input.restored_sent > 0 {
            tx.stage_duty(
                input.next_duty,
                input.duty_epoch,
                input.protocol_names.to_vec(),
                Duty::ListsUnverified {
                    kept: input.restored_sent,
                    replies: 0,
                    contributed: true,
                    left_out: super::ListsLeftOut::Nothing,
                },
            )?;
        }
        match input.list_step {
            lists::ListStep::Submitted => {
                tx.delete(lists::RESTORED_INPUT)?;
                tx.delete(lists::WAITS)?;
                // The copy read before the upload lacks what it merged: a list read is owed.
                tx.delete(super::admission::LISTS_AT)?;
                lists::submitted(tx, self.generation)?;
            }
            lists::ListStep::More(cursor) => {
                // An accepted page: what stood against the upload may have changed.
                tx.delete(lists::WAITS)?;
                cursor.save(tx)?;
            }
            lists::ListStep::Nothing => {}
        }
        tx.put(keys::LOSS, self)?;
        if !input.recovered {
            return Ok(None);
        }
        // What was listed before the loss is of the lost generation: every protocol is
        // owed the listing again, in the commit that ends the steps (Dispatch spec 12.6
        // step 4, 8.3).
        let mut due = super::records::list_due_in(reader, tx).await?;
        for name in input.protocol_names {
            due.owe(name.clone(), None);
        }
        super::records::put_list_due(tx, &due)?;
        Ok(Some(due))
    }

    pub(crate) fn done(&self) -> bool {
        self.step == RecoveryStep::Done
    }

    /// Whether the loss is unfinished and may take its next step now.
    pub(crate) fn runs_now(&self, lists: ListUpload) -> bool {
        !self.done() && !(lists == ListUpload::AfterFeed && self.step == RecoveryStep::Lists)
    }

    /// Add one protocol's counterparties to those the loss adds back: all of them sorted and
    /// once each, at most [`MAX_LOSS_REPLY_PEERS`], so the record and its batches stay
    /// within the store's sizes; and how many are left out, added to those left out
    /// before, in the same commit. A counterparty past the bound that two protocols name
    /// is counted for each.
    fn add_reply_peers(&mut self, named: Vec<String>) {
        let mut reply_peers = std::mem::take(&mut self.reply_peers);
        reply_peers.extend(named);
        reply_peers.sort();
        reply_peers.dedup();
        let left_out = reply_peers.len().saturating_sub(MAX_LOSS_REPLY_PEERS);
        reply_peers.truncate(MAX_LOSS_REPLY_PEERS);
        self.reply_peers = reply_peers;
        self.reply_peers_left_out = self
            .reply_peers_left_out
            .saturating_add(u64::try_from(left_out).unwrap_or(u64::MAX));
    }

    fn info(&self) -> RecoveryInfo {
        RecoveryInfo {
            loss: self.view(),
            step: self.step,
            steps_done: self.done(),
            reply_peers_left_out: self.reply_peers_left_out,
            claim_entries_left_out: self.claim_entries_left_out,
        }
    }

    fn view(&self) -> ProviderLoss {
        ProviderLoss {
            lost_generation: self.lost_generation,
            generation: self.generation,
            declared_at_ms: self.declared_at_ms.unwrap_or(0),
            unverified: self.unverified,
            accepted_from_ms: self.cursor_time_ms,
            uncertain_until_ms: self
                .declared_at_ms
                .map_or(0, |at| at.saturating_add(LOSS_WINDOW_MS)),
        }
    }
}

pub(super) fn corrupt() -> AppError {
    AppError::Store(StoreError::Corrupt)
}

/// The most a recovery upload may take (Dispatch wire 7.1).
fn upload_cap() -> Result<usize, AppError> {
    pubky_dispatch_core::http::body_cap("POST", "/v1/account/recovery/upload").ok_or_else(corrupt)
}

fn claim_cert_qualifies(op: &SignedDoc, cert: &AppCert, identity: &[u8; 32]) -> bool {
    cert.has_permission(Permission::ClaimsWrite)
        && SignedOp::verify_with_cert(op, cert, identity).is_ok()
}

impl App {
    // ---------------------------------------------------------------------------------
    // Evidence

    /// Keep evidence for the uploads of a move or a recovery (Dispatch spec 12.5 step 3, 12.6
    /// step 3). Each item is kept once, by its document hash. An operation must be a
    /// `record.put` or a claim entry of this identity, with its writer's certificate.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an item that doesn't read as such; a store failure.
    pub async fn keep_evidence(&mut self, items: Vec<Evidence>) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let identity = self.state.meta.identity;
            let mut tx = self.tx()?;
            for item in items {
                match plan::validate_evidence_item(&identity, item)? {
                    ValidatedEvidence::Op { hash, kept } => tx.put(&keys::op(&hash), &kept)?,
                    ValidatedEvidence::Proof { hash, proof } => {
                        tx.put(&keys::proof(&hash), &proof)?
                    }
                }
            }
            self.commit(tx).await
        })
        .await
    }

    /// Forget evidence the app no longer keeps, such as proofs past their window.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn forget_evidence(&mut self, items: &[Evidence]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let mut tx = self.tx()?;
            for item in items {
                match item {
                    Evidence::Op { op, .. } => tx.delete(&keys::op(&op.doc_hash()?))?,
                    Evidence::Proof(proof) => tx.delete(&keys::proof(&proof.doc_hash()?))?,
                }
            }
            self.commit(tx).await
        })
        .await
    }

    /// The certificate a provider-loss upload may carry for this claim entry, including a
    /// qualifying same-key certificate later than the one ordinary evidence selection took.
    async fn loss_claim_cert(
        &self,
        op: &SignedDoc,
        presented: &SignedDoc,
        cache: &mut WriterCertCache,
    ) -> Result<Option<SignedDoc>, AppError> {
        let identity = self.state.meta.identity;
        if let Some(cert) = super::writer_certs::verify_writer_cert(
            &self.state.meta.identity,
            &self.state.checked,
            presented,
            cache,
        ) && claim_cert_qualifies(op, &cert, &identity)
        {
            return Ok(Some(cert.signed().clone()));
        }
        let Some(writer) = SignedOp::peek(op).ok().and_then(|op| op.body().app_id) else {
            return Ok(None);
        };
        for cert in super::writer_certs::current_writer_certs(
            &self.state.meta.app_id,
            &self.state.cert,
            self.kept_renewal(),
            &writer,
        ) {
            if claim_cert_qualifies(op, &cert, &identity) {
                return Ok(Some(cert.signed().clone()));
            }
        }
        for cert in super::writer_certs::writer_certs_held_cached(
            &self.reader(),
            &self.state.meta,
            &self.state.cert,
            self.kept_renewal(),
            &self.state.checked,
            &writer,
            cache,
        )
        .await?
        {
            if claim_cert_qualifies(op, &cert, &identity) {
                return Ok(Some(cert.signed().clone()));
            }
        }
        Ok(None)
    }

    /// All retained evidence for the upload, including the omissions counted in the same
    /// shared-state scan (Dispatch spec 12.5 step 3, 12.6 step 3).
    async fn retained_evidence(
        &self,
        details: Option<&mut inventory::LossInventoryDetails>,
        collect_records: bool,
        cache: &mut WriterCertCache,
    ) -> Result<SharedEvidence, AppError> {
        let reader = self.reader();
        let shared = super::records::shared_evidence_with_details(
            &self.records(),
            self.kept_renewal(),
            collect_records,
            true,
            details,
        )
        .await?;
        let mut ops: Vec<_> = reader
            .scan::<KeptOp>("ev/op/")
            .await?
            .into_iter()
            .map(|(_, op)| op)
            .collect();
        let mut proofs: Vec<_> = reader
            .scan::<SignedDoc>("ev/proof/")
            .await?
            .into_iter()
            .map(|(_, proof)| proof)
            .collect();
        for proof in ops
            .iter()
            .filter_map(|op| op.proof.as_ref())
            .chain(&shared.proofs)
            .chain(shared.ops.iter().filter_map(|op| op.proof.as_ref()))
        {
            if !proofs.contains(proof) {
                proofs.push(proof.clone());
            }
        }
        let identity = self.state.meta.identity;
        for item in shared.ops {
            if let Some(kept) = ops.iter_mut().find(|kept| kept.op == item.op) {
                let claim = SignedOp::peek(&item.op)
                    .is_ok_and(|op| matches!(op.body().kind, OpKind::Claim(_)));
                let qualifying_claim = claim
                    && super::writer_certs::verify_writer_cert(
                        &self.state.meta.identity,
                        &self.state.checked,
                        &kept.cert,
                        cache,
                    )
                    .is_none_or(|cert| !claim_cert_qualifies(&kept.op, &cert, &identity))
                    && self
                        .loss_claim_cert(&item.op, &item.cert, cache)
                        .await?
                        .is_some();
                if qualifying_claim {
                    *kept = item;
                } else if claim && kept.proof.is_none() && item.proof.is_some() {
                    // A claim entry needs its own proof (Dispatch wire 7.4.14); a record's
                    // goes in the upload's proofs alone, so the request isn't made larger.
                    kept.proof = item.proof;
                }
            } else {
                ops.push(item);
            }
        }
        Ok(SharedEvidence {
            ops,
            proofs,
            claim_entries_left_out: shared.claim_entries_left_out,
        })
    }

    /// The retained proofs that verify with the selected service key, or all of them.
    pub(crate) async fn kept_proofs(
        &self,
        service_key: Option<&[u8; 32]>,
    ) -> Result<Vec<SignedDoc>, AppError> {
        let mut proofs = self
            .retained_evidence(None, false, &mut WriterCertCache::default())
            .await?
            .proofs;
        if let Some(key) = service_key {
            let identity = self.state.meta.identity;
            proofs.retain(|proof| TransitionProof::verify(proof, key, &identity).is_ok());
        }
        Ok(proofs)
    }

    // ---------------------------------------------------------------------------------
    // Following a loss

    pub(crate) async fn loss_record(&self) -> Result<Option<LossRecord>, AppError> {
        LossRecord::load(&self.reader()).await
    }

    /// The provider loss the app follows or followed last, if any.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn recovery_info(&self) -> Result<Option<RecoveryInfo>, AppError> {
        Ok(self.loss_record().await?.map(|loss| loss.info()))
    }

    /// Start following the loss `doc` declares, in one commit before any call.
    pub(crate) async fn start_loss(&mut self, doc: &IdentityDoc) -> Result<(), AppError> {
        let guard = self.guard_step();
        let lists = self.old_list_writes().await?;
        self.complete_applied_effect(&lists).await?;
        let lost = self.state.meta.generation;
        let generation = doc.generation();
        let old_key = self.state.meta.service_key;
        let newest_head = self
            .state
            .chain
            .as_ref()
            .filter(|chain| chain.gap.is_none())
            .and_then(|chain| chain.newest)
            .map(|head| head.to_value());
        // Dispatch spec 3.6, 12.6 step 1: `n` higher than every `n` the app registered.
        let n = self.unused_key_n()?;
        let fresh = ReceiveKey::generate(n)?;
        let record = ReceiveKeyRecord::sign(
            &self.state.keys,
            &self.state.cert,
            ReceiveKeyBody::new(&self.state.cert, &fresh),
        )?;
        let mut tx = self.tx()?;
        // The last copy of the lost generation, for the upload, if the feed didn't keep it.
        let held_doc = super::provider::generation_doc(&self.reader(), lost).await?;
        if held_doc.is_none() {
            tx.put(
                &super::provider::keys::generation(lost),
                &super::provider::GenerationRecord {
                    origin: self.state.meta.origin.clone(),
                    service_key: old_key,
                    doc: None,
                },
            )?;
        }
        // Follow the new service: a new sequence and chain, read from their start.
        self.state.meta.origin = doc.inbox().url.clone();
        self.state.meta.service_key = doc.inbox().service_key;
        self.state.meta.generation = generation;
        self.rebuild_client()?;
        // The kept writes, judged against the old chain view before it goes (Dispatch spec
        // 12.6 step 1, 13.5).
        let events = self
            .carry_kept_writes(&mut tx, super::provider::Carry::AfterLoss, &lists)
            .await?;
        let list_input = lists::collect_loss_lists(&self.reader(), lost, generation, &tx).await?;
        // The kept peers the upload carries that nothing verified, a restored row's or a
        // restored loss list's, go with the app's copy: the host is told how many (Dispatch
        // spec 12.6 step 2). A row this commit wrote, as a kept write settled above, is
        // verified; a peer the input also denies isn't admitted by it.
        let contributed = if self.state.cert.has_permission(Permission::ListsManage) {
            let denied: BTreeSet<[u8; 32]> = list_input.deny_ids().collect();
            unverified_contributed(&self.reader(), list_input.kept_ids(), &denied, &tx).await?
        } else {
            0
        };
        let batch = self.sign_ops(
            vec![
                (
                    Vec::<Condition>::new(),
                    OpKind::AppPut {
                        record: self.state.record.clone(),
                    },
                ),
                (
                    Vec::new(),
                    OpKind::ReceiveKeyPut {
                        record: record.signed().clone(),
                    },
                ),
            ],
            None,
        )?;
        let time_ms = self.state.cursor.time_ms;
        // The lists come back at the next service by the uploads, not as list changes: the
        // deny list's history has a gap after the lost sequence's position (Dispatch spec 12.6).
        let lost_at = (self.state.cursor.generation, self.state.cursor.seq);
        self.state.cursor = Cursor {
            generation,
            seq: 0,
            at_service: 0,
            deferred_since_ms: None,
            time_ms,
            sent: 0,
        };
        let mut view = ChainView::sequence_start(generation, doc.body().recovery_from);
        view.write_all(&mut tx)?;
        self.state.chain = Some(view);
        // Registrations at the old service mean nothing at the new one; the retired keys go
        // once the cursor passes the new key's registration there. Until that one is
        // answered, any other key the new service shows is another copy's, so the app looks
        // at its entry there before its first write (Dispatch spec 3.6).
        self.uncheck_own_key();
        self.state
            .receive
            .stage_reset_for_loss(n, &fresh, record.signed(), &mut tx)?;
        // Every hold below the generation followed ends: those of the lost sequence as
        // lost, any of an earlier generation of the new one as left by a move or key change.
        // An in-place restore can have kept a later installation's hold of the new
        // generation, which stays.
        self.end_earlier_put_backs(&mut tx).await?;
        self.state.feed.clear_lost_sequence();
        for prefix in ["reg/", "held/", "seen/", "asked/", "retry/"] {
            tx.delete_prefix(prefix)?;
        }
        // The copy of the lists wasn't read from the new service: it reads as not refreshed,
        // and the first read after the loss refreshes it. The flagged senders stay until
        // then, the old service's being all the app knows.
        tx.delete(super::admission::LISTS_AT)?;
        tx.delete(super::admission::LIST_POSITION)?;
        tx.delete(super::admission::LISTS_TOO_LARGE)?;
        self.note_deny_gap(lost_at.0, lost_at.1, &mut tx).await?;
        // The lost service's divergent uploads aren't the new one's.
        tx.delete_prefix(super::uploaded::DIVERGENT_PREFIX)?;
        // Entries stored locally stay as they are: their local IDs, not the `seq`s they
        // were read at, key them, so nothing of them is written again here.
        self.keep_delivery_signed_again(&mut tx)?;
        // What the old service accepted counts for nothing at the new one: the record the
        // new service accepts at the re-registration is the one published from then on
        // (Dispatch spec 4.2).
        self.state.publication.forget(&mut tx)?;
        // Reconcile mode until the protocol's reconciliation ends it (Dispatch spec 12.6 step 5).
        let restore = self.state.restore.get_or_insert(RestoreState {
            n_floor: n,
            key_checked: true,
            key_open: false,
            key_current: false,
        });
        tx.put(key::RESTORE, restore)?;
        // Every protocol reconciles again, whichever ended an earlier reconcile mode.
        tx.delete(key::RECONCILED)?;
        tx.delete_prefix("loss/")?;
        lists::install_loss_lists(
            &self.reader(),
            |chunk| self.session.commit_inactive_chunk(chunk),
            &list_input,
            &mut tx,
        )
        .await?;
        if self.state.cert.has_permission(Permission::ListsManage)
            || (self.state.cert.has_permission(Permission::ListsRead) && list_input.has_denies())
        {
            lists::ListCursor::new(self.state.cert.has_permission(Permission::ListsManage))
                .save(&mut tx)?;
        }
        // The old service's positives are evidence for the upload, but the new
        // service may accept only a subset under its quota. A signed current read
        // or a proved individual change can establish admission again.
        tx.delete_prefix("lc/kept/")?;
        tx.delete_prefix(super::admission::observations::REPLIES)?;
        let loss = LossRecord {
            lost_generation: lost,
            generation,
            step: RecoveryStep::Register,
            newest_head,
            cursor_time_ms: time_ms,
            declared_at_ms: None,
            key_n: n,
            batch: batch.body().to_vec(),
            reply_peers: Vec::new(),
            reply_peers_left_out: 0,
            claim_entries_left_out: 0,
            unverified: 0,
            evidence_sent: None,
            callback_owners: Vec::new(),
            answered: 0,
        };
        tx.put(keys::LOSS, &loss)?;
        // The next service needn't hold a claim last seen up to here (Dispatch spec 12.6 step 5).
        if let Some(ended) = doc.body().recovery_from {
            tx.put(super::claims::LAST_LOSS, &ended)?;
        }
        Box::pin(self.note_roster_removals(doc, &mut tx)).await?;
        tx.put(key::META, &self.state.meta)?;
        tx.put(key::CURSOR, &self.state.cursor)?;
        // In the loss's own commit, so the host is told whatever happens after it.
        if contributed > 0 {
            self.keep_duty(
                &mut tx,
                super::events::Duty::ListsUnverified {
                    kept: contributed,
                    replies: 0,
                    contributed: true,
                    left_out: super::ListsLeftOut::Nothing,
                },
            )?;
        }
        self.commit_followed_generation(tx).await?;
        guard.done();
        self.events.extend(events);
        self.events.push(AppEvent::ProviderLost {
            lost_generation: lost,
            generation,
        });
        Ok(())
    }

    /// Run the steps of a loss from where they stand, each committed as done. Returns
    /// `false` when the loss isn't done: at the list step, where `lists` leaves it to the read,
    /// or when a newer own `identity.json` names a later generation than the app follows. The
    /// loss is then left where it stands, a stuck step included, and the newer document is
    /// followed instead (Dispatch spec 12.5 "Abort", 12.6). A loss superseded by another loss
    /// is replaced by it; one superseded by a move or a key change goes on at the generation
    /// followed once the app switched there.
    pub(crate) async fn run_loss(
        &mut self,
        mut loss: LossRecord,
        lists: ListUpload,
    ) -> Result<bool, AppError> {
        // The evidence is read once for all its pages.
        let mut evidence = None;
        while !loss.done() {
            if !loss.runs_now(lists) {
                return Ok(false);
            }
            if self.provider_superseded() {
                self.events.push(AppEvent::ProviderChangeSuperseded {
                    generation: self.state.meta.generation,
                    newer: self.state.own_doc.generation(),
                });
                return Ok(false);
            }
            // A newer own document that removes the app: the read stops at it.
            if self.not_current_here().is_some() {
                return Ok(false);
            }
            if let Err(error) = self.loss_step(&mut loss, &mut evidence).await {
                self.look_for_newer_doc(&error).await?;
                if !self.provider_superseded() {
                    return Err(error);
                }
            }
        }
        let service_key = self.state.meta.service_key;
        super::push::clear_push_after_provider_change(service_key, &mut self.commit_writer())
            .await?;
        Ok(true)
    }

    /// One step of a loss, or one page of an upload step, committed as done. `evidence` is
    /// what this run has left to upload, once read.
    async fn loss_step(
        &mut self,
        loss: &mut LossRecord,
        evidence: &mut Option<evidence::Pages>,
    ) -> Result<(), AppError> {
        let mut list_step = lists::ListStep::Nothing;
        let mut recovered = false;
        match loss.step {
            RecoveryStep::Register => {
                match Box::pin(self.read_before_registering(&mut loss.batch)).await? {
                    super::provider::Registering::AsKept => {}
                    super::provider::Registering::SignedAgain => {
                        let mut tx = self.tx()?;
                        tx.put(keys::LOSS, &*loss)?;
                        self.commit(tx).await?;
                    }
                    // The loss stops at the document that names it no more (`App::run_loss`).
                    super::provider::Registering::NotHere => return Ok(()),
                }
                self.loss_register(loss).await?;
                loss.step = RecoveryStep::Upload;
            }
            RecoveryStep::Upload => {
                let pages = match evidence {
                    Some(pages) => pages,
                    None => {
                        // A restore whose key another copy's took the place of registers its
                        // own above it first, so that copy pauses before this one uploads or
                        // sends again. A service that takes no key yet waits for the record of
                        // a renewal, which goes only after the upload: the read after the
                        // recovery registers the key. Asked once, not before each page: a
                        // refused registration counts against the app's control rate too
                        // (Dispatch wire 9.4).
                        match self.try_restore_key().await {
                            Err(error) if error.code() == Some(ErrorCode::BadRequest) => {}
                            answered => answered?,
                        }
                        let (pages, empty_frame) = self.loss_evidence(loss).await?;
                        if let (Some(frame), Some(details)) = (&empty_frame, &pages.details) {
                            Box::pin(self.keep_loss_inputs(loss, frame, details, false)).await?;
                        }
                        evidence.insert(pages)
                    }
                };
                self.loss_upload(loss, pages).await?;
                if pages.pages.is_empty() {
                    loss.evidence_sent = None;
                    loss.step = RecoveryStep::Lists;
                }
            }
            RecoveryStep::Lists => {
                list_step = self.loss_lists(loss).await?;
                if !matches!(list_step, lists::ListStep::More(_)) {
                    loss.callback_owners = self.protocols.names();
                    loss.step = RecoveryStep::Resend;
                }
            }
            RecoveryStep::Resend => {
                // A successful answer advances the original roster in the same commit
                // as its writes. On any failure the next call starts at that recipient.
                let store = self.session.owned_read_only();
                let me = self.state.meta.identity;
                let may_add = self.state.cert.has_permission(Permission::ReplyAdd);
                while loss.step == RecoveryStep::Resend {
                    let name = loss
                        .callback_owners
                        .get(loss.answered)
                        .ok_or_else(corrupt)?
                        .clone();
                    let protocol = self.protocols.get(&name).ok_or_else(corrupt)?;
                    let actions = {
                        let view = LocalView::new(
                            me,
                            self.state.meta.app_id,
                            store.as_read_only(),
                            self.session.ns(),
                            &name,
                        );
                        // The step stays `Resend` in the record: the next call asks again.
                        protocol
                            .provider_lost(&loss.view(), &view)
                            .map_err(AppError::Protocol)?
                    };
                    // A peer denied gets no reply grant, nor takes a place among those owed one.
                    let denied = read_loss_denied(&self.reader()).await?;
                    let mut tx = self.tx()?;
                    let next = loss.stage_resend_answer(
                        ResendAnswerInput {
                            protocol: &name,
                            identity: me,
                            may_add_reply: may_add,
                            denied: &denied,
                            actions,
                            next_duty: self.state.commit.next_duty,
                            duty_epoch: self.state.commit.duty_epoch,
                        },
                        &mut tx,
                    )?;
                    self.commit(tx).await?;
                    *loss = next;
                }
                return Ok(());
            }
            RecoveryStep::ReplyPeers => {
                self.loss_reply_peers(loss).await?;
                loss.step = RecoveryStep::Done;
                recovered = true;
                self.events.push(AppEvent::ProviderRecovered {
                    generation: loss.generation,
                });
            }
            RecoveryStep::Done => {}
        }
        // A resumed upload from a backup is done: the host is told of the kept peers it
        // sent, once (Dispatch spec 12.6 step 2).
        let restored_sent = if matches!(list_step, lists::ListStep::Submitted) {
            lists::restored_kept_sent(
                &self.reader(),
                self.state.cert.has_permission(Permission::ListsManage),
                loss,
            )
            .await?
        } else {
            0
        };
        let protocol_names = self.protocols.names();
        let mut tx = self.tx()?;
        let listing = loss
            .stage_step_commit(
                &self.reader(),
                LossStepCommit {
                    list_step,
                    restored_sent,
                    recovered,
                    next_duty: self.state.commit.next_duty,
                    duty_epoch: self.state.commit.duty_epoch,
                    protocol_names: &protocol_names,
                },
                &mut tx,
            )
            .await?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit(tx).await?;
        if let Some(due) = listing {
            self.order.set_listings(due);
        }
        Ok(())
    }

    /// Step 1: the kept batch delivers the record and registers the new key; then the
    /// recovery record, the new sequence's first item, gives the declaration's time.
    ///
    /// A `409 conflict` names the key registered there (Dispatch spec 3.6): this very key is
    /// a registration answered before. Another device's key is adopted: this device drops
    /// its own, and its record goes alone, signed once and kept, since the conflict applied
    /// nothing. A key another copy of the app registered first pauses this one (Dispatch
    /// spec 3.6). A conflict on the record itself accepted none: the service holds a later
    /// one, and a delivery still kept is settled by the read
    /// ([`App::deliver_pending_record`]).
    async fn loss_register(&mut self, loss: &mut LossRecord) -> Result<(), AppError> {
        // The record the new service accepted, if it did: the batch applied, now or at an
        // earlier try whose answer was lost (Dispatch spec 4.2).
        let (proofs, accepted, registered) = loop {
            let batch = Batch::from_body(loss.batch.clone())?;
            let carried = super::renewal::delivered_record(&batch)?;
            // Not the key held under its number: a device sync may have brought another device's
            // since, which the service registered under it.
            let ours = batch.ops().iter().find_map(|op| match &op.body().kind {
                OpKind::ReceiveKeyPut { record } => Some(record.clone()),
                _ => None,
            });
            let current = match self.submit(&batch).await {
                Ok(submitted) => break (submitted.proofs, Some(carried), ours.is_some()),
                // The record alone: the service holds it, or a later one of the app's
                // (Dispatch spec 4.2).
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Conflict,
                    ..
                })) if ours.is_none() => break (Vec::new(), None, false),
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Conflict,
                    current,
                    ..
                })) => current,
                Err(error) => return Err(error),
            };
            match self.conflict_receive_key(&current).await? {
                EntryPart::Verified(named) => {
                    if ours.as_ref() == Some(named.signed()) {
                        let refused = current.get("record").is_some();
                        break (Vec::new(), (!refused).then_some(carried), true);
                    }
                    self.registered_elsewhere(loss.key_n, &named).await?;
                    loss.key_n = named.n();
                }
                // As another device's key: the record goes alone.
                EntryPart::Unreadable => self.end_registration(loss.key_n).await?,
                EntryPart::Missing => return Err(super::rotation::no_key_named()),
            }
            let record = self.sign_ops(
                vec![(
                    Vec::<Condition>::new(),
                    OpKind::AppPut {
                        record: self.state.record.clone(),
                    },
                )],
                None,
            )?;
            loss.batch = record.body().to_vec();
            let mut tx = self.tx()?;
            tx.put(keys::LOSS, &*loss)?;
            self.commit(tx).await?;
        };
        let mut tx = self.tx()?;
        loss.declared_at_ms = Some(self.recovery_time(loss, &mut tx).await?);
        let guard = self.guard_step();
        let accepted = accepted
            .map(|record| self.note_accepted(record, &mut tx))
            .transpose()?;
        if registered {
            let at = proofs
                .get(1)
                .map(|proof| (proof.envelope().seq, proof.envelope().server_time));
            self.note_registered(loss.key_n, at, &mut tx)?;
            // The one any rotation was due for.
            let now = self.now();
            super::rotation::mark_rotation_done(&mut self.state.receive.rotation, now, &mut tx)?;
        }
        guard.done();
        loss.batch.clear();
        self.commit(tx).await?;
        if let Some(accepted) = accepted {
            accepted.apply(&mut self.state.pending_record, &mut self.state.publication);
        }
        Ok(())
    }

    /// The recovery record's time: the first item of the new sequence, checked against the
    /// chain view (Dispatch spec 12.6 step 1). Without one, the service time stamped on the
    /// registration's answer, which is never before the declaration. A time of 0 is none.
    ///
    /// # Errors
    ///
    /// With neither, the step isn't done and runs again: a loss is never dated by a guess.
    async fn recovery_time(
        &mut self,
        loss: &LossRecord,
        tx: &mut super::state::Tx,
    ) -> Result<u64, AppError> {
        let registered = self.client.last_server_time().filter(|at| *at > 0);
        let generation = self.state.meta.generation;
        let query = FeedQuery {
            after: Some(Position { generation, seq: 0 }),
            limit: Some(1),
            wait: None,
        };
        let result = self.client.feed(query).await;
        let page = self.take(result).await?;
        // A failed request can still be followed to a newer provider. Once
        // we take the page, a gap may change the chain before the save.
        let guard = self.guard_step();
        let result = self.date_recovery(loss, tx, &page, registered).await;
        guard.finish(result)
    }

    async fn date_recovery(
        &mut self,
        loss: &LossRecord,
        tx: &mut super::state::Tx,
        page: &FeedPage,
        registered: Option<u64>,
    ) -> Result<u64, AppError> {
        let generation = self.state.meta.generation;
        let fallback = || {
            registered.ok_or_else(|| {
                AppError::from(ClientError::InvalidResponse(
                    "Dispatch wire 7.1: no service time to date the loss by".into(),
                ))
            })
        };
        let dated = |at: u64| if at > 0 { Ok(at) } else { fallback() };
        let multi = self.state.device.multi_device;
        // The recovery record opens the sequence at the generation after the lost one, which
        // a key change in place may have left since, even before the app followed the loss.
        // The opening document beside it names that generation's key; a key the app pinned
        // there, or that its own `identity.json` lists, must agree (Dispatch spec 12.5; wire
        // 3.3, 6.6).
        let start = self
            .state
            .own_doc
            .body()
            .recovery_from
            .and_then(|lost| lost.checked_add(1));
        let pinned = match start {
            Some(start) => self.service_key_of(start).await?,
            None => None,
        };
        let Some(chain) = self.state.chain.as_mut() else {
            return fallback();
        };
        let checked = match chain.feed_page(page, 0, multi) {
            Ok(checked) => checked,
            Err(AppError::Alarm(alarm)) => return Err(self.raise(alarm).await),
            Err(error) => return Err(error),
        };
        // The service let go of the start of its sequence: the records written there never
        // come in the feed, and no later page shows the gap again (Dispatch spec 8.3).
        if let Some((verified_seq, checkpoint_seq)) = checked.gap {
            tx.report(AppEvent::ContinuityUnverified {
                verified_seq,
                checkpoint_seq,
            });
            self.note_chain_gap((verified_seq, checkpoint_seq), true, tx)
                .await?;
        }
        // The page moved the chain, also without a gap: saved with the date it gives.
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(tx)?;
        }
        let Some(first @ FeedItem::Chain(item)) = page.items.first() else {
            return fallback();
        };
        let Some(envelope) = checked.envelopes.get(&item.seq) else {
            return fallback();
        };
        let bytes = item.item.doc_bytes()?;
        if item.item_type != ItemType::Service
            || Verifier::check_item(envelope, item.item_type, &bytes).is_err()
            || Some(envelope.generation) != start
        {
            return fallback();
        }
        if item.seq == 1 && page.more {
            // The roster's historical read does not advance the ordinary feed position.
            let Some(mut history) = self.state.chain.clone() else {
                return fallback();
            };
            match self
                .recovery_prefix_page(&mut history, generation, 1, 1)
                .await
            {
                Ok(next) => {
                    if let Some(second) = next.items.first() {
                        match roster::opening(first, second, &self.state.own_doc, loss, pinned) {
                            Ok(Some((doc, at))) => {
                                if let Err(alarm) = roster::stage_recovery_opening(
                                    &self.reader(),
                                    &doc,
                                    &self.state.own_doc,
                                    tx,
                                )
                                .await?
                                {
                                    return Err(self.raise(alarm).await);
                                }
                                return dated(at);
                            }
                            Ok(None) => {}
                            Err(alarm) => return Err(self.raise(alarm).await),
                        }
                    }
                }
                // An unavailable prefix can be requested later by recovery_roster.
                Err(AppError::Dispatch(
                    ClientError::Dispatch { .. } | ClientError::UnknownCode { .. },
                )) => {}
                Err(error) if error.failed_on_the_way() => {}
                // Where the app ended the read, the step runs again.
                Err(error) => return Err(error),
            }
        }
        // The record alone, without the document beside it: only a key the app holds for
        // its generation verifies it.
        let identity = self.state.meta.identity;
        let Some(Ok(ServiceTransition::Recovery { at, .. })) = pinned
            .map(|service_key| ServiceTransition::verify(&item.item, &service_key, &identity))
        else {
            return fallback();
        };
        dated(at)
    }

    /// Read what the app holds for step 3, in the pages still to send. Counts the claim
    /// entries that lack a certificate.
    async fn loss_evidence(
        &self,
        loss: &mut LossRecord,
    ) -> Result<(evidence::Pages, Option<Vec<u8>>), AppError> {
        let retain = self.reader().get::<bool>("retain-loss-uploads").await? == Some(true);
        let mut checkpoints = if retain {
            inventory::read_loss_checkpoints(&self.reader(), &self.protocols).await?
        } else {
            Vec::new()
        };
        let mut details = inventory::LossInventoryDetails::default();
        let mut cache = WriterCertCache::default();
        let evidence = self
            .retained_evidence(Some(&mut details), retain, &mut cache)
            .await?;
        for item in &mut checkpoints {
            item.after = inventory::read_checkpoint_hash(
                &self.reader(),
                &self.protocols,
                &item.protocol,
                &item.key,
            )
            .await?;
        }
        details.checkpoints = checkpoints;
        let SharedEvidence {
            ops,
            proofs,
            claim_entries_left_out: _,
        } = evidence;
        // Omitted entries by operation, so one also kept with a qualifying certificate is
        // counted once and uploaded with its proof. An entry whose bytes don't even hash
        // was left out already: it is counted, and never stops the upload.
        let mut omitted = BTreeMap::new();
        let mut unhashed = Vec::new();
        for entry in details.omitted.drain(..) {
            match entry.op.doc_hash() {
                Ok(hash) => {
                    omitted.insert(hash, Some(entry));
                }
                Err(_) => unhashed.push(Some(entry)),
            }
        }
        let mut included = BTreeSet::new();
        let mut held = evidence::Evidence::default();
        for kept in ops {
            let hash = kept.op.doc_hash().ok();
            let op = SignedOp::peek(&kept.op).map_err(|_| corrupt())?;
            let object = op
                .body()
                .kind
                .proof_object(op.body().app_id.as_ref())
                .ok_or_else(corrupt)?;
            if matches!(op.body().kind, OpKind::Claim(_)) {
                // A provider-loss destination accepts claim entries only with claims.write.
                if let Some(cert) = self
                    .loss_claim_cert(&kept.op, &kept.cert, &mut cache)
                    .await?
                {
                    // A removed writer's entry counts only with a dated proof (Dispatch wire
                    // 7.4.14): one the shared scan left out with the entry goes with it.
                    let proof = kept.proof.or_else(|| {
                        let entry = omitted.get(hash.as_ref()?)?.as_ref()?;
                        Some(entry.proof.clone())
                    });
                    included.extend(hash);
                    let op = kept.op;
                    held.op(object, true, UploadedOp { op, cert, proof });
                } else {
                    let omitted_entry = kept
                        .proof
                        .map(|proof| inventory::OmittedClaimEntry { op: kept.op, proof });
                    match hash {
                        Some(hash) => {
                            omitted.entry(hash).or_insert(omitted_entry);
                        }
                        None => unhashed.push(omitted_entry),
                    }
                }
            } else {
                let KeptOp { op, cert, proof } = kept;
                held.op(object, false, UploadedOp { op, cert, proof });
            }
        }
        proofs.into_iter().for_each(|proof| held.proof(proof));
        for hash in included {
            omitted.remove(&hash);
        }
        loss.claim_entries_left_out =
            u64::try_from(omitted.len().saturating_add(unhashed.len())).unwrap_or(u64::MAX);
        details.omitted = omitted.into_values().chain(unhashed).flatten().collect();
        let details = retain
            .then(|| inventory::Details::of(&details))
            .transpose()?;
        let heads: Vec<SignedHead> = match &loss.newest_head {
            Some(value) => vec![SignedHead::from_value(value).map_err(|_| corrupt())?],
            None => Vec::new(),
        };
        let send = !(held.is_empty() && heads.is_empty());
        let first = RecoveryUpload {
            lost_identity: if send {
                super::provider::generation_doc(&self.reader(), loss.lost_generation).await?
            } else {
                None
            },
            heads,
            ..RecoveryUpload::default()
        };
        let frame = first.to_json();
        // All requests of one reading share the kept details, which a new reading may change.
        let start = [
            hash(&frame),
            details.as_ref().map_or([0; 32], inventory::Details::hash),
        ];
        let mut pages = held.pages(
            first,
            hash(&start.concat()),
            loss.evidence_sent,
            upload_cap()?,
        );
        pages.details = details;
        if !pages.resumed {
            loss.unverified = 0;
        }
        Ok((pages, (!send).then_some(frame)))
    }

    /// Step 3: upload the next page of what the app holds, before its first record write at
    /// the new service (Dispatch wire 7.4.14). A page refused for good is reported, and the
    /// others go; a failure leaves the page to send again.
    async fn loss_upload(
        &mut self,
        loss: &mut LossRecord,
        evidence: &mut evidence::Pages,
    ) -> Result<(), AppError> {
        let Some(page) = evidence.pages.front() else {
            return Ok(());
        };
        let (body, place) = (page.upload.to_json(), page.place);
        let entry = match &evidence.details {
            Some(details) => {
                Some(Box::pin(self.keep_loss_inputs(loss, &body, details, true)).await?)
            }
            None => None,
        };
        let sent = plan::recovery_generation(self.state.meta.generation, loss.generation)?;
        let answer = Box::pin(self.upload_here(body)).await?;
        if let inventory::UploadReply::Answered(reply) = &answer
            && inventory::checked_upload(reply, self.app_id(), sent).is_some()
            && let Some(result) = &reply.result
        {
            loss.unverified = loss.unverified.saturating_add(result.unverified);
        }
        if let Some(mut entry) = entry
            && entry.apply_reply(answer)
        {
            let mut tx = self.tx()?;
            tx.put(&entry.key(), &entry)?;
            self.commit(tx).await?;
        }
        evidence.pages.pop_front();
        loss.evidence_sent = Some(place);
        Ok(())
    }

    /// Step 2: the app's copy of the lists, as its permissions allow (Dispatch spec 12.6
    /// step 2).
    async fn loss_lists(&mut self, loss: &LossRecord) -> Result<lists::ListStep, AppError> {
        // A removal of a kept peer or a deny entry not yet answered is settled first: its
        // settlement leaves the entry out of the upload, which may not go before it (Dispatch
        // spec 12.6 step 3). A kept batch or a receive's effect alike; a read sends both before
        // its list step.
        let outstanding =
            outstanding_list_batches_in(&self.reader(), None, self.state.feed.pending_effect())
                .await?;
        if plan::has_blocking_list_removal(&outstanding) {
            return Err(Refusal::NotNow(
                "a removal of a kept peer or deny entry is answered first".into(),
            )
            .into());
        }
        let manage = self.state.cert.has_permission(Permission::ListsManage);
        let read = self.state.cert.has_permission(Permission::ListsRead);
        let pending = self
            .reader()
            .get::<lists::ListCursor>(lists::PENDING)
            .await?;
        let input = lists::original_list_input(&self.reader(), loss).await?;
        let cursor = match plan::select_list_cursor(manage, read, pending, input.has_denies()) {
            ListCursorSelection::Nothing => return Ok(lists::ListStep::Nothing),
            ListCursorSelection::NotNow(reason) => {
                return Err(Refusal::NotNow(reason.into()).into());
            }
            ListCursorSelection::Cursor(cursor) => cursor,
        };
        // An upload carrying more deny entries than any list holds can only be refused: the
        // user leaves some out first ([`App::undeny`]), with no call to the service
        // (Dispatch wire 7.4.14 "Lists").
        let left = lists::LeftOut::read(&self.reader()).await?;
        let (body, step, cap) = match plan::plan_list_page(&cursor, &input, &left, upload_cap)? {
            ListPagePlan::DenyListFull { over } => {
                self.events.push(AppEvent::RecoveryDenyListFull {
                    generation: loss.generation,
                    over,
                });
                self.list_upload_waits().await?;
                return Err(Refusal::DenyListFull { over }.into());
            }
            ListPagePlan::Page { body, step, cap } => (body, step, cap),
        };
        let sent = plan::recovery_generation(self.state.meta.generation, loss.generation)?;
        match self.upload_here(body).await? {
            inventory::UploadReply::Answered(answer)
                if inventory::checked_upload(&answer, self.state.meta.app_id, sent).is_some() =>
            {
                Ok(step)
            }
            inventory::UploadReply::Answered(_) => Err(AppError::InvalidData(
                "the loss list upload lacks its signed result".into(),
            )),
            inventory::UploadReply::Refused(code) => {
                // A refusal that stands until the app's permissions or the upload change.
                if matches!(code, ErrorCode::PermissionMissing | ErrorCode::TooLarge) {
                    self.list_upload_waits().await?;
                }
                Err(Refusal::NotNow(format!(
                    "the recovery list upload was refused: {}",
                    code.as_str()
                ))
                .into())
            }
            // The step stays: nothing merged, and the next call sends the same page again
            // once the host has freed room (Dispatch wire 7.4.14 "Lists").
            inventory::UploadReply::DenyListFull(over) => {
                self.events.push(AppEvent::RecoveryDenyListFull {
                    generation: loss.generation,
                    over,
                });
                self.list_upload_waits().await?;
                Err(Refusal::DenyListFull { over }.into())
            }
            inventory::UploadReply::TooLarge => {
                self.list_upload_waits().await?;
                Err(ClientError::BodyOverCap { cap }.into())
            }
        }
    }

    /// `POST /recovery/upload` at the service followed; its head goes to the chain view. A
    /// refusal the service may lift, `503` (unavailable or staged) or `429 rate_limited`, one
    /// given before the body was read included, fails the step, which is sent again at a later call, after the wait the
    /// answer's `retry_after` asks: the recovery doesn't move on past an upload that may still land,
    /// such as the one that ends staged admission (Dispatch wire 7.6, 7.4.14). So does a refusal
    /// whose code this client doesn't know, final for no bytes. Any other refusal is final: reported, and the recovery goes on.
    async fn upload_here(&mut self, body: Vec<u8>) -> Result<inventory::UploadReply, AppError> {
        self.recovery_upload_wait.check_due(self.now())?;
        self.check_own_key().await?;
        let result = self.client.recovery_upload_body(body, false).await;
        let answer = self.take(result).await;
        // A wait counts from the answer, however long that took.
        let now = self.now();
        if let Some(wait) = answer.as_ref().err().and_then(|e| e.asked_wait(now)) {
            self.recovery_upload_wait.note_until(wait.end);
        }
        match answer {
            Ok(answer) => {
                if let Some(head) = answer.head {
                    let proofs: Vec<TransitionProof> = answer.proof.iter().cloned().collect();
                    if let Err(alarm) = self.note_answer_head(head, &proofs) {
                        return Err(self.raise(alarm).await);
                    }
                }
                let heads = answer
                    .heads
                    .or_else(|| answer.result.as_ref().map(|changes| changes.heads));
                let proofs = answer.proofs.or(Some(u64::from(answer.proof.is_some())));
                self.uploaded(Ok((heads, proofs)))?;
                Ok(inventory::UploadReply::Answered(Box::new(answer)))
            }
            Err(AppError::Dispatch(error)) => match plan::classify_upload_dispatch_error(&error) {
                UploadErrorDisposition::Retryable { default_wait } => {
                    if default_wait {
                        self.recovery_upload_wait.note_default(now);
                    }
                    Err(AppError::Dispatch(error))
                }
                // A list page refused for room has its own event, not the evidence one: the
                // step waits for the user and goes on, nothing is given up.
                UploadErrorDisposition::DenyListFull(over) => {
                    Ok(inventory::UploadReply::DenyListFull(over))
                }
                UploadErrorDisposition::Refused(code) => {
                    self.uploaded(Err(error))?;
                    Ok(inventory::UploadReply::Refused(code))
                }
                UploadErrorDisposition::TooLarge => {
                    self.uploaded(Err(error))?;
                    Ok(inventory::UploadReply::TooLarge)
                }
                UploadErrorDisposition::Propagate => Err(error.into()),
            },
            Err(error) => Err(error),
        }
    }

    /// A provider loss's list step, run after a read's feed so a removal the read saw is
    /// left out of the upload first. A step that can't finish now doesn't fail the read: a
    /// deny list without room is told by its event and waits, without being sent again by
    /// later reads, until the upload's entries or the room change or the host calls
    /// [`App::follow_provider`]; a failure for now is tried again at the next read (Dispatch
    /// spec 12.6 step 2, wire 7.4.14). Returns whether this ended the loss, so that the listing
    /// it owes is the next read's.
    pub(crate) async fn list_step_after_read(&mut self) -> Result<bool, AppError> {
        let Some(loss) = self.loss_record().await? else {
            return Ok(false);
        };
        if loss.done() || loss.step != RecoveryStep::Lists || self.refuse_when_halted().is_err() {
            return Ok(false);
        }
        // A waiting upload is tried again after a while too: an app that can't read the lists
        // sees no room another device makes.
        let now = self.now();
        let since = self.reader().get::<u64>(lists::WAITS).await?;
        if plan::list_wait_active(since, now) {
            return Ok(false);
        }
        let error = match self.run_loss(loss, ListUpload::Now).await {
            Ok(ended) => return Ok(ended),
            Err(error) => error,
        };
        if plan::should_defer_list_step_error(&error) {
            Ok(false)
        } else {
            Err(error)
        }
    }

    /// Keep the owed list upload waiting: refused in a way that stands until its entries,
    /// the room or the app's permissions change, it isn't sent again by reads for a while
    /// (`lists::WAITS`).
    async fn list_upload_waits(&mut self) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        tx.put(lists::WAITS, &self.now())?;
        self.commit(tx).await
    }

    /// Step 2: the reply grants added back, in batches signed once and kept until answered.
    async fn loss_reply_peers(&mut self, loss: &mut LossRecord) -> Result<(), AppError> {
        loop {
            if loss.batch.is_empty() {
                // A peer denied since the loss named it gets no grant: the deny copy and the
                // loss's own deny entries are read again before each batch is signed, and the
                // record without that peer is committed with the batch. A batch already
                // signed is sent as it is, and the deny entry wins over its grant.
                let denied: BTreeSet<String> = read_loss_denied(&self.reader())
                    .await?
                    .iter()
                    .map(pubky_id)
                    .collect();
                let ops = plan::plan_reply_peer_chunk(&mut loss.reply_peers, &denied)?;
                if ops.is_empty() {
                    return Ok(());
                }
                let batch = self.sign_ops(ops, None)?;
                loss.batch = batch.body().to_vec();
                let mut tx = self.tx()?;
                tx.put(keys::LOSS, &*loss)?;
                self.commit(tx).await?;
            }
            let batch = Batch::from_body(loss.batch.clone())?;
            let sent = reply_batch_size(batch.ops().len(), loss.reply_peers.len())?;
            let submitted = self.submit(&batch).await?;
            let reader = self.reader();
            let epoch = FeedEpoch::from_doc(&self.state.own_doc);
            let manage = self.state.cert.has_permission(Permission::ListsManage);
            let mut tx = self.tx()?;
            for (op, proof) in batch.ops().iter().zip(&submitted.proofs) {
                settle_list_op(&reader, epoch, manage, op, Some(proof), &mut tx).await?;
            }
            if let Some(chain) = self.state.chain.as_mut() {
                chain.write(&mut tx)?;
            }
            loss.reply_peers.drain(..sent);
            loss.batch.clear();
            tx.put(keys::LOSS, &*loss)?;
            self.commit(tx).await?;
        }
    }
}

/// How many of the kept peers `kept` a loss contributes aren't verified: neither a
/// row `tx` writes, which is verified, nor a verified stored row. A peer `denied` isn't
/// counted, since the upload doesn't admit it.
pub(super) async fn unverified_contributed(
    reader: &Reader,
    kept: impl Iterator<Item = [u8; 32]>,
    denied: &BTreeSet<[u8; 32]>,
    tx: &Tx,
) -> Result<u64, AppError> {
    // A peer of the contribution with no row comes from an earlier loss's own copy,
    // unverified only if that copy came from a backup.
    let restored_input = reader.exists(lists::RESTORED_INPUT).await?;
    let mut count = 0u64;
    for who in kept {
        if denied.contains(&who) {
            continue;
        }
        let row = super::admission::allow_key(PeerReason::Kept, &who);
        let unverified = match tx.pending_state(&row) {
            Some(true) => false,
            Some(false) => restored_input,
            None => match reader.get_raw(row.as_bytes()).await? {
                Some(value) => super::admission::observations::kept_row_restored(&value),
                None => restored_input,
            },
        };
        if unverified {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

/// The peers a loss's reply grants leave out: the app's copy of the deny list, and the
/// loss's own deny entries, which the copy can lack when a full read replaced it before
/// the upload merged them.
async fn read_loss_denied(reader: &Reader) -> Result<BTreeSet<[u8; 32]>, AppError> {
    let mut denied = lists::read_contributed_denies(reader).await?;
    denied.extend(super::provider::read_lists_copy(reader).await?.deny);
    Ok(denied)
}

/// How many of the `owed` reply grants a stored batch of `ops` grants: at least one, and no
/// more than are owed. Any other count is a record the app never wrote.
fn reply_batch_size(ops: usize, owed: usize) -> Result<usize, AppError> {
    if ops == 0 || ops > owed {
        return Err(corrupt());
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loss() -> LossRecord {
        LossRecord {
            lost_generation: 1,
            generation: 2,
            step: RecoveryStep::Resend,
            newest_head: None,
            cursor_time_ms: 5,
            declared_at_ms: Some(6),
            key_n: 1,
            batch: Vec::new(),
            reply_peers: Vec::new(),
            reply_peers_left_out: 0,
            claim_entries_left_out: 0,
            unverified: 0,
            evidence_sent: None,
            callback_owners: Vec::new(),
            answered: 0,
        }
    }

    #[test]
    fn test_loss_window_covers_both_services_clocks_at_their_limits() {
        // The new service's time is two tolerances behind when it dates the declaration. An
        // app that read its `identity.json` just before attempts a minute later. The old
        // service's time base is two tolerances ahead, its stamped time a reserved minute
        // more, and the app's clock a tolerance past that, which `App::may_attempt` allows.
        // The service takes the request until its time base is a tolerance past the
        // timestamp, and stamps it with a reserved minute again (Dispatch spec 12.6,
        // "Residual risk").
        let declared = 1_700_000_000_000;
        let view = LossRecord {
            declared_at_ms: Some(declared - 2 * CLOCK_TOLERANCE_MS),
            ..loss()
        }
        .view();
        let stamped = declared + REVALIDATION_MS + 2 * CLOCK_TOLERANCE_MS + 60_000;
        let timestamp = stamped + CLOCK_TOLERANCE_MS;
        let dated = timestamp + CLOCK_TOLERANCE_MS + 60_000;
        assert!(dated <= view.uncertain_until_ms, "{view:?}");
        assert_eq!(
            view.uncertain_until_ms - view.declared_at_ms,
            LOSS_WINDOW_MS
        );
    }

    #[tokio::test]
    async fn test_loss_with_no_service_time_at_all_is_not_dated() {
        // The registration's answer was lost, so an app opened again has no stamped time yet,
        // and the feed shows no recovery record: the step fails rather than date the loss by
        // a guess, and the next read dates it by the record (Dispatch spec 12.6 step 1).
        use crate::app::tests::moves::{empty_first_page, load_loss, loss_registration_unanswered};
        let (lost, store, declared) = loss_registration_unanswered(60_000).await;
        let mut app = load_loss(&lost, store).await.unwrap();
        let loss = app.loss_record().await.unwrap().unwrap();
        empty_first_page(&lost);
        let mut tx = app.tx().unwrap();
        let error = app.recovery_time(&loss, &mut tx).await.unwrap_err();
        assert!(
            matches!(error, AppError::Dispatch(ClientError::InvalidResponse(_))),
            "{error:?}"
        );
        assert_eq!(app.loss_record().await.unwrap(), Some(loss));
        app.receive(None).await.unwrap();
        let info = app.recovery_info().await.unwrap().unwrap();
        assert_eq!(info.loss.declared_at_ms, declared);
    }

    #[tokio::test]
    async fn test_loss_service_time_of_zero_is_no_time() {
        // The last time the service stamped before this step is 0, and the feed shows no
        // recovery record: a loss dated by it would have closed its window long ago, so the
        // step fails as with no time at all (Dispatch spec 12.6 step 1).
        use crate::app::tests::moves::{empty_first_page, load_loss, loss_registration_unanswered};
        let (lost, store, _) = loss_registration_unanswered(60_000).await;
        let mut app = load_loss(&lost, store).await.unwrap();
        let loss = app.loss_record().await.unwrap().unwrap();
        let now = crate::clock::Clock::now_ms(lost.w.clock.as_ref());
        lost.w.clock.set_ms(0);
        let first = FeedQuery {
            after: Some(Position {
                generation: app.state.meta.generation,
                seq: 0,
            }),
            limit: Some(1),
            wait: None,
        };
        app.client.feed(first).await.unwrap();
        assert_eq!(app.client.last_server_time(), Some(0));
        lost.w.clock.set_ms(now);
        empty_first_page(&lost);
        let mut tx = app.tx().unwrap();
        let error = app.recovery_time(&loss, &mut tx).await.unwrap_err();
        assert!(
            matches!(error, AppError::Dispatch(ClientError::InvalidResponse(_))),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn test_loss_dated_without_a_gap_saves_the_chain_with_the_date() {
        // The page that dates the loss moves the chain. Both are in the registration's own
        // save, so an app opened again before the step's end holds the chain that dated it
        // (Dispatch spec 12.6 step 1).
        use crate::app::tests::moves::{load_loss, loss_registration_unanswered};
        let (lost, store, _) = loss_registration_unanswered(60_000).await;
        let mut app = load_loss(&lost, store.clone()).await.unwrap();
        let mut loss = app.loss_record().await.unwrap().unwrap();
        let read = |app: &App| {
            let chain = app.state.chain.as_ref().unwrap();
            (chain.verified_seq(), chain.newest, chain.read_through)
        };
        let before = read(&app);
        app.loss_register(&mut loss).await.unwrap();
        assert!(!app.chain_gap());
        let held = read(&app);
        assert_ne!(held, before, "the page moved the chain");
        drop(app);
        let app = load_loss(&lost, store).await.unwrap();
        assert_eq!(read(&app), held);
    }

    #[test]
    fn test_loss_reply_peers_cover_only_a_later_record_of_the_same_grants() {
        use super::answers::reply_peers_cover;
        let record = |peers: &[&str], batch: &[u8]| LossRecord {
            step: RecoveryStep::ReplyPeers,
            reply_peers: peers.iter().map(|p| (*p).to_owned()).collect(),
            batch: batch.to_vec(),
            ..loss()
        };
        let none = |_: &str| false;
        let only_b = |who: &str| who == "b";
        // The same record; one that answered live's batch, which holds all three; and one that
        // granted a prefix before signing a batch.
        assert!(reply_peers_cover(
            &record(&["a", "b", "c"], b""),
            &record(&["a", "b", "c"], b""),
            none
        ));
        assert!(reply_peers_cover(
            &record(&["a", "b", "c"], b"x"),
            &record(&[], b""),
            none
        ));
        assert!(reply_peers_cover(
            &record(&["a", "b", "c"], b""),
            &record(&["b", "c"], b""),
            none
        ));
        // One that left out a peer it denied.
        assert!(reply_peers_cover(
            &record(&["a", "b", "c"], b""),
            &record(&["a", "c"], b"y"),
            only_b
        ));
        // One that dropped a peer it didn't deny skipped a grant.
        assert!(!reply_peers_cover(
            &record(&["a", "b", "c"], b""),
            &record(&["a", "c"], b"y"),
            none
        ));
        // Two batches signed for the same step: live's, unanswered, is refused.
        assert!(!reply_peers_cover(
            &record(&["a", "b", "c"], b"x"),
            &record(&["a", "c"], b"y"),
            only_b
        ));
        // A peer live doesn't owe.
        assert!(!reply_peers_cover(
            &record(&["a"], b""),
            &record(&["a", "d"], b""),
            none
        ));
    }

    #[test]
    fn test_loss_reply_peers_past_the_cap_are_counted_left_out() {
        let named: Vec<String> = (0..MAX_LOSS_REPLY_PEERS + 3)
            .rev()
            .map(|n| format!("{n:08}"))
            .chain(std::iter::once(format!("{:08}", 0)))
            .collect();
        let mut record = loss();
        record.add_reply_peers(named);
        assert_eq!(record.reply_peers.len(), MAX_LOSS_REPLY_PEERS);
        assert_eq!(record.reply_peers_left_out, 3);
        // The first in key order, once each.
        assert_eq!(
            record.reply_peers.first().map(String::as_str),
            Some("00000000")
        );
        assert!(record.reply_peers.windows(2).all(|w| w[0] < w[1]));
        // Kept with the loss: the count reads back.
        let bytes = serde_json::to_vec(&record).unwrap();
        let read: LossRecord = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(read.reply_peers_left_out, 3);
        // Within the cap, none is left out; a second protocol's names are merged in.
        let mut record = loss();
        record.add_reply_peers(vec!["b".into(), "a".into(), "a".into()]);
        record.add_reply_peers(vec!["c".into(), "a".into()]);
        assert_eq!(record.reply_peers, ["a", "b", "c"]);
        assert_eq!(record.reply_peers_left_out, 0);
    }

    #[test]
    fn test_loss_reply_batch_size_refuses_a_count_never_written() {
        assert_eq!(reply_batch_size(3, 5).unwrap(), 3);
        assert_eq!(reply_batch_size(5, 5).unwrap(), 5);
        assert!(reply_batch_size(0, 5).is_err());
        assert!(reply_batch_size(6, 5).is_err());
    }

    #[tokio::test]
    async fn test_loss_record_load_runs_now_unverified_and_denied_without_app() {
        use std::sync::Arc;

        use crate::app::admission::observations::RESTORED_KEPT;
        use crate::store::{MemoryStore, StoreHandle};

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/recovery", store.clone());

        assert_eq!(LossRecord::load(&reader).await.unwrap(), None);
        assert!(
            !LossRecord::runs_now_in(&reader, ListUpload::Now)
                .await
                .unwrap()
        );

        let lists_loss = LossRecord {
            step: RecoveryStep::Lists,
            ..loss()
        };
        let mut tx = Tx::new("client/recovery");
        tx.put(keys::LOSS, &lists_loss).unwrap();
        tx.commit(&store).await.unwrap();
        assert_eq!(LossRecord::load(&reader).await.unwrap(), Some(lists_loss));
        assert!(
            LossRecord::runs_now_in(&reader, ListUpload::Now)
                .await
                .unwrap()
        );
        assert!(
            !LossRecord::runs_now_in(&reader, ListUpload::AfterFeed)
                .await
                .unwrap()
        );

        let done_loss = LossRecord {
            step: RecoveryStep::Done,
            ..loss()
        };
        let mut tx = Tx::new("client/recovery");
        tx.put(keys::LOSS, &done_loss).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !LossRecord::runs_now_in(&reader, ListUpload::Now)
                .await
                .unwrap()
        );

        // unverified_contributed: verified stored row, restored stored row, pending Put override,
        // pending Delete fallback, denied exclusion, and RESTORED_INPUT toggle.
        let erin = [1; 32];
        let frank = [2; 32];
        let gina = [3; 32];
        let hank = [4; 32];
        let ivan = [5; 32];
        let mut seed = Tx::new("client/recovery");
        for who in [erin, frank, gina, ivan] {
            seed.put_raw(
                &crate::app::admission::allow_key(PeerReason::Kept, &who),
                RESTORED_KEPT.to_vec(),
            )
            .unwrap();
        }
        seed.put_raw(&format!("lc/deny/{}", pubky_id(&gina)), Vec::new())
            .unwrap();
        seed.commit(&store).await.unwrap();

        let mut pending = Tx::new("client/recovery");
        // erin settled verified in tx; ivan deleted in tx.
        pending
            .put_raw(
                &crate::app::admission::allow_key(PeerReason::Kept, &erin),
                Vec::new(),
            )
            .unwrap();
        pending
            .delete(&crate::app::admission::allow_key(PeerReason::Kept, &ivan))
            .unwrap();
        let denied = BTreeSet::from([gina]);
        assert_eq!(
            unverified_contributed(
                &reader,
                [erin, frank, gina, hank, ivan].into_iter(),
                &denied,
                &pending,
            )
            .await
            .unwrap(),
            1
        );

        let mut mark_restored = Tx::new("client/recovery");
        mark_restored.put(lists::RESTORED_INPUT, &()).unwrap();
        mark_restored.commit(&store).await.unwrap();
        assert_eq!(
            unverified_contributed(
                &reader,
                [erin, frank, gina, hank, ivan].into_iter(),
                &denied,
                &pending,
            )
            .await
            .unwrap(),
            3
        );

        // read_loss_denied reads lc/deny/ and fails closed on corrupt keys.
        assert_eq!(
            read_loss_denied(&reader).await.unwrap(),
            BTreeSet::from([gina])
        );
        let mut bad = Tx::new("client/recovery");
        bad.put_raw("lc/deny/not-a-pubky", Vec::new()).unwrap();
        bad.commit(&store).await.unwrap();
        assert!(matches!(
            read_loss_denied(&reader).await,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }

    #[tokio::test]
    async fn test_loss_record_stage_resend_answer_and_step_commit_without_app() {
        use std::sync::Arc;

        use crate::app::events::KeptDuty;
        use crate::app::state::PROTOCOL_PREFIX;
        use crate::store::{MemoryStore, StoreHandle};

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/recovery-stage", store.clone());
        let epoch = DutyEpoch { epoch: [7; 16] };
        let me = [1; 32];
        let peer_ok = [2; 32];
        let peer_denied = [3; 32];
        let denied = BTreeSet::from([peer_denied]);
        let protocols = vec!["chat".to_owned(), "tasks".to_owned()];

        let mut record = LossRecord {
            step: RecoveryStep::Resend,
            callback_owners: protocols.clone(),
            answered: 0,
            ..loss()
        };

        // First protocol answer filters out self and denied peers, qualifies local writes,
        // and advances answered from 0 to 1 while staying in Resend.
        let mut tx = Tx::new("client/recovery-stage");
        let next = record
            .stage_resend_answer(
                ResendAnswerInput {
                    protocol: "chat",
                    identity: me,
                    may_add_reply: true,
                    denied: &denied,
                    actions: LossActions {
                        reply_peers: vec![me, peer_denied, peer_ok],
                        local: vec![LocalWrite::Put {
                            key: b"resend".to_vec(),
                            value: b"ok".to_vec(),
                        }],
                    },
                    next_duty: 1,
                    duty_epoch: epoch,
                },
                &mut tx,
            )
            .unwrap();
        tx.commit(&store).await.unwrap();
        record = next;
        assert_eq!(record.step, RecoveryStep::Resend);
        assert_eq!(record.answered, 1);
        assert_eq!(record.reply_peers, vec![pubky_id(&peer_ok)]);
        let local_key = [
            PROTOCOL_PREFIX,
            &crate::app::protocols::qualified_key("chat", b"resend"),
        ]
        .concat();
        assert_eq!(
            reader.get_raw(&local_key).await.unwrap().as_deref(),
            Some(b"ok".as_slice())
        );

        // Second protocol answer exceeding MAX_STEP_LOCAL_BYTES fails closed on overflow
        // without mutating `record`, then succeeds by staging LocalWritesRefused and advancing
        // to ReplyPeers with cleared callback_owners.
        let oversized = LossActions {
            reply_peers: Vec::new(),
            local: vec![LocalWrite::Put {
                key: b"big".to_vec(),
                value: vec![0u8; MAX_STEP_LOCAL_BYTES + 1],
            }],
        };
        let mut overflow_tx = Tx::new("client/recovery-stage");
        assert!(matches!(
            record.stage_resend_answer(
                ResendAnswerInput {
                    protocol: "tasks",
                    identity: me,
                    may_add_reply: true,
                    denied: &denied,
                    actions: oversized.clone(),
                    next_duty: u64::MAX,
                    duty_epoch: epoch,
                },
                &mut overflow_tx,
            ),
            Err(AppError::Store(StoreError::Corrupt))
        ));
        assert_eq!(record.step, RecoveryStep::Resend);
        assert_eq!(record.answered, 1);

        let mut tx = Tx::new("client/recovery-stage");
        let next = record
            .stage_resend_answer(
                ResendAnswerInput {
                    protocol: "tasks",
                    identity: me,
                    may_add_reply: true,
                    denied: &denied,
                    actions: oversized,
                    next_duty: 1,
                    duty_epoch: epoch,
                },
                &mut tx,
            )
            .unwrap();
        tx.commit(&store).await.unwrap();
        record = next;
        assert_eq!(record.step, RecoveryStep::ReplyPeers);
        assert!(record.callback_owners.is_empty());
        assert_eq!(record.answered, 0);
        assert!(matches!(
            reader.get::<KeptDuty>(&key::duty(1)).await.unwrap(),
            Some(KeptDuty {
                to,
                duty: Duty::LocalWritesRefused {
                    call: KeptRefusal::Loss { generation: 2, .. }
                }
            }) if to == vec!["tasks".to_owned()]
        ));

        // stage_step_commit for Submitted clears RESTORED_INPUT/WAITS/LISTS_AT, writes FINISHED,
        // and stages ListsUnverified; recovered=true owes listings for every protocol.
        let mut seed = Tx::new("client/recovery-stage");
        seed.put(lists::RESTORED_INPUT, &()).unwrap();
        seed.put(lists::WAITS, &99u64).unwrap();
        seed.put_raw(crate::app::admission::LISTS_AT, b"1".to_vec())
            .unwrap();
        seed.commit(&store).await.unwrap();

        let done_record = LossRecord {
            step: RecoveryStep::Done,
            ..record
        };
        let mut tx = Tx::new("client/recovery-stage");
        let due = done_record
            .stage_step_commit(
                &reader,
                LossStepCommit {
                    list_step: lists::ListStep::Submitted,
                    restored_sent: 2,
                    recovered: true,
                    next_duty: 2,
                    duty_epoch: epoch,
                    protocol_names: &protocols,
                },
                &mut tx,
            )
            .await
            .unwrap()
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(!reader.exists(lists::RESTORED_INPUT).await.unwrap());
        assert!(!reader.exists(lists::WAITS).await.unwrap());
        assert!(
            !reader
                .exists(crate::app::admission::LISTS_AT)
                .await
                .unwrap()
        );
        assert_eq!(reader.get::<u64>(lists::FINISHED).await.unwrap(), Some(2));
        assert_eq!(
            reader.get::<KeptDuty>(&key::duty(2)).await.unwrap(),
            Some(KeptDuty {
                to: protocols,
                duty: Duty::ListsUnverified {
                    kept: 2,
                    replies: 0,
                    contributed: true,
                    left_out: crate::app::ListsLeftOut::Nothing,
                },
            })
        );
        assert_eq!(due.at("chat"), Some(None));
        assert_eq!(due.at("tasks"), Some(None));
    }
}
