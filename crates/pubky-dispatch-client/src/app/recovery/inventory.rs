//! The local inputs and checked answer of the ordinary loss upload (Dispatch spec 12.6 step 3).

use pubky_dispatch_core::chain::{ItemType, ServiceTransition, SignedHead, TransitionProof};
use pubky_dispatch_core::enc::{b64, hash};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::IdentityDoc;
use pubky_dispatch_core::recovery::UploadBody;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{App, AppError, LossRecord, corrupt, keys};
use crate::app::protocols::{self, ProtocolSet};
use crate::app::state::{PROTOCOL_PREFIX, Reader, Tx};
use crate::client::answers::{UploadAnswer, UploadChanges};
use crate::client::read::Obj;

const UPLOADS_PREFIX: &str = "loss-upload/";
const DATA_PREFIX: &str = "loss-data/";

/// Remove every generation's retained upload and the chunks it names.
pub(in crate::app) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[UPLOADS_PREFIX, DATA_PREFIX])
}

/// A retained claim entry the evidence step could not include with a verifying certificate.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmittedClaimEntry {
    /// The retained signed entry.
    pub op: SignedDoc,
    /// The proof held with it.
    pub proof: SignedDoc,
}

impl std::fmt::Debug for OmittedClaimEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OmittedClaimEntry")
    }
}

/// A protocol-local continuity checkpoint read on either side of an inventory scan.
/// The protocol maintains its checkpoint atomically with the protective work it covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossCheckpoint {
    /// The registered protocol.
    pub protocol: String,
    /// The checkpoint key in that protocol's local store.
    pub key: Vec<u8>,
    /// Hash of the checkpoint before enumeration, if held.
    pub before: Option<[u8; 32]>,
    /// Hash of the checkpoint after enumeration, if held.
    pub after: Option<[u8; 32]>,
}

/// Record applications and omissions from the pass that collected the signed upload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossInventoryDetails {
    /// The checkpoints the host registered for this scan. A missing or changed checkpoint cannot establish a stable cutoff.
    pub checkpoints: Vec<LossCheckpoint>,
    /// The retained and followed applications, including deletes whose content was refused.
    pub records: Vec<crate::app::LossRecordApplication>,
    /// Entries that lacked a verifying writer certificate.
    pub omitted: Vec<OmittedClaimEntry>,
}

/// [`LossInventoryDetails`] as they are kept, encoded once for all requests of a pass.
pub(super) struct Details {
    blob: Blob,
    bytes: Vec<u8>,
}

impl Details {
    pub(super) fn of(details: &LossInventoryDetails) -> Result<Self, AppError> {
        let bytes = serde_json::to_vec(details).map_err(|_| corrupt())?;
        let blob = Blob::of(&bytes);
        Ok(Self { blob, bytes })
    }

    pub(super) fn hash(&self) -> [u8; 32] {
        self.blob.hash
    }
}

/// The observed result for one exact set of evidence (Dispatch wire 7.4.14).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum LossUploadOutcome {
    /// No qualifying authenticated answer has been kept, including after an interrupted send.
    Pending,
    /// No record, claim, proof or head was available to send. The omission list still applies.
    NoRequest,
    /// The submitted body, the evidence of one record or claim alone, exceeded the request
    /// size limit, before sending.
    TooLarge,
    /// The service returned this final authenticated refusal.
    Refused(ErrorCode),
    /// The pinned service's checked response to these bytes. The signed transition describes
    /// its changes. Each input's actual effect still requires verification.
    Answered {
        /// The head at the upload transition.
        head: SignedHead,
        /// Its proof, including the uploader and the service's changes.
        proof: Box<TransitionProof>,
    },
}

/// One locally recorded request of a loss evidence step. Evidence that takes several requests
/// has one of these for each, once its turn comes, all with the `details_hash` of the pass
/// that read it: together they hold its inputs once [`crate::app::RecoveryInfo::step`] is past
/// [`crate::app::RecoveryStep::Upload`]. The evidence of one record or claim is never divided.
/// The inputs include heads and evidence of every protocol. Inventory continuity, local
/// protective work and decisions about successor values belong to the calling protocol
/// (Dispatch spec 12.6).
#[derive(Clone, Debug, PartialEq)]
pub struct LossUpload {
    /// The account.
    pub identity: [u8; 32],
    /// The submitting installation's App ID.
    pub app_id: [u8; 16],
    /// The loss the current identity document declares.
    pub recovery_from: u64,
    /// The generation the loss began, under which the app keeps its observations, through
    /// any key change in place after it.
    pub generation: u64,
    /// The generation of the send whose outcome this holds: `generation`, or a later one of
    /// the same sequence after a key change in place (Dispatch spec 12.5; wire 7.4.14).
    pub sent_generation: u64,
    /// The service key the app pinned for `sent_generation`, which verifies the outcome.
    pub service_key: [u8; 32],
    /// Hash of the signed opening identity when available at capture.
    /// Compare the full loss context with the verified opening roster before using the result.
    pub opening_hash: Option<[u8; 32]>,
    /// Hash of the exact request body, or of the enumerated upload when no request was needed.
    pub body_hash: [u8; 32],
    /// Hash of the record applications and omitted entries from the same pass.
    pub details_hash: [u8; 32],
    /// The outcome observed for these inputs. It grants no disposition to individual items.
    pub outcome: LossUploadOutcome,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Blob {
    hash: [u8; 32],
    size: usize,
}

impl Blob {
    fn of(bytes: &[u8]) -> Self {
        Self {
            hash: hash(bytes),
            size: bytes.len(),
        }
    }

    fn chunks(self) -> usize {
        self.size.div_ceil(CHUNK)
    }

    fn key(self, generation: u64, part: usize) -> String {
        format!("{DATA_PREFIX}{generation}/{}/{part}", b64(&self.hash))
    }
}

// Small enough that each exact byte slice and the app's normal commit metadata fit in a
// store transaction. A refused oversized body is retained by the same path.
const CHUNK: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub(super) struct Attempt {
    identity: [u8; 32],
    app_id: [u8; 16],
    /// The loss's own generation, which keys the attempt.
    generation: u64,
    recovery_from: u64,
    /// The generation of the send whose outcome the attempt holds, and the key pinned for it.
    sent_generation: u64,
    service_key: [u8; 32],
    opening_hash: Option<[u8; 32]>,
    body: Blob,
    omitted: Blob,
    outcome: StoredOutcome,
}

#[derive(Serialize, Deserialize)]
enum StoredOutcome {
    Pending,
    NoRequest,
    TooLarge,
    Refused(String),
    Answered { head: Value, proof: SignedDoc },
}

fn matches_proof(
    app_id: [u8; 16],
    generation: u64,
    head: &SignedHead,
    proof: &TransitionProof,
) -> bool {
    let env = proof.envelope();
    matches!(ServiceTransition::from_value(&proof.body().state),
            Ok(ServiceTransition::Upload { by, at, .. }) if by == app_id && at == env.server_time)
        && head.generation == generation
        && env.generation == generation
        && env.item_type == ItemType::Service
        && proof.body().object == "upload"
        && env.seq == head.seq
        && proof.body().chain.chain_hash == head.chain_hash
}

/// The precise result of an upload at the current lost account. The signed
/// transition identifies the submitter, the service position and the changes.
pub(super) fn checked_upload(
    answer: &UploadAnswer,
    app_id: [u8; 16],
    generation: u64,
) -> Option<(&SignedHead, &TransitionProof)> {
    let (head, proof, result) = (
        answer.head.as_ref()?,
        answer.proof.as_ref()?,
        answer.result.as_ref()?,
    );
    let changes = proof.body().state.get("changes")?;
    (matches_proof(app_id, generation, head, proof)
        && Obj::of(changes, "Dispatch wire 7.4.14: upload changes")
            .and_then(UploadChanges::read)
            .ok()
            .as_ref()
            == Some(result))
    .then_some((head, proof))
}

impl Attempt {
    /// Whether the attempt's generations agree: a send is never at a generation before the
    /// loss's own (Dispatch wire 7.4.14).
    fn sent_in_order(&self) -> bool {
        self.sent_generation >= self.generation
    }

    pub(super) fn key(&self) -> String {
        format!(
            "{UPLOADS_PREFIX}{}/{}/{}",
            self.generation,
            b64(&self.body.hash),
            b64(&self.omitted.hash)
        )
    }

    fn outcome(&self) -> Result<LossUploadOutcome, AppError> {
        if !self.sent_in_order() {
            return Err(corrupt());
        }
        Ok(match &self.outcome {
            StoredOutcome::Pending => LossUploadOutcome::Pending,
            StoredOutcome::NoRequest => LossUploadOutcome::NoRequest,
            StoredOutcome::TooLarge => LossUploadOutcome::TooLarge,
            StoredOutcome::Refused(code) => {
                LossUploadOutcome::Refused(ErrorCode::parse(code).ok_or_else(corrupt)?)
            }
            StoredOutcome::Answered { head, proof } => {
                let head = SignedHead::from_value(head)?;
                head.verify(&self.service_key, &self.identity)?;
                let proof = TransitionProof::verify(proof, &self.service_key, &self.identity)?;
                if !matches_proof(self.app_id, self.sent_generation, &head, &proof) {
                    return Err(corrupt());
                }
                LossUploadOutcome::Answered {
                    head,
                    proof: Box::new(proof),
                }
            }
        })
    }

    /// Reconcile a freshly constructed attempt against a previously stored copy under `key`,
    /// returning the kept attempt and whether it changed and must be written back.
    fn reconcile_prior(
        self,
        mut prior: Self,
        key: &str,
        send: bool,
    ) -> Result<(Self, bool), AppError> {
        // The same inputs seen again: at the generation of their last send under the key
        // pinned for it, or at a later one, after a key change in place.
        if prior.identity != self.identity
            || prior.app_id != self.app_id
            || prior.recovery_from != self.recovery_from
            || !prior.sent_in_order()
            || prior.sent_generation > self.sent_generation
            || (prior.sent_generation == self.sent_generation
                && prior.service_key != self.service_key)
            || prior.key() != key
        {
            return Err(corrupt());
        }
        let answered = matches!(prior.outcome, StoredOutcome::Answered { .. });
        let mut changed = false;
        // An answer stays with the generation and key it came under. Any other outcome
        // moves to the generation followed, where the inputs go again (Dispatch spec 12.5).
        if !answered && prior.sent_generation < self.sent_generation {
            prior.sent_generation = self.sent_generation;
            prior.service_key = self.service_key;
            changed = true;
        }
        // A retry can land even when the service refused an earlier send of the same body.
        if send
            && matches!(
                prior.outcome,
                StoredOutcome::Refused(_) | StoredOutcome::TooLarge
            )
        {
            prior.outcome = StoredOutcome::Pending;
            changed = true;
        }
        Ok((prior, changed))
    }

    /// Apply `reply` to this attempt's outcome; returns `true` when the attempt changed and
    /// must be persisted.
    pub(super) fn apply_reply(&mut self, reply: UploadReply) -> bool {
        if matches!(self.outcome, StoredOutcome::Answered { .. }) {
            return false;
        }
        self.outcome = match reply {
            UploadReply::TooLarge => StoredOutcome::TooLarge,
            UploadReply::Refused(code) => StoredOutcome::Refused(code.as_str().to_owned()),
            UploadReply::DenyListFull(_) => {
                StoredOutcome::Refused(ErrorCode::QuotaExceeded.as_str().to_owned())
            }
            UploadReply::Answered(answer) => {
                let Some((head, proof)) =
                    checked_upload(&answer, self.app_id, self.sent_generation)
                else {
                    return false;
                };
                StoredOutcome::Answered {
                    head: head.to_value(),
                    proof: proof.signed().clone(),
                }
            }
        };
        true
    }
}

/// Read all registered protocol checkpoints and their pre-scan hashes from `reader`.
pub(super) async fn read_loss_checkpoints(
    reader: &Reader,
    protocols: &ProtocolSet,
) -> Result<Vec<LossCheckpoint>, AppError> {
    let mut checkpoints = Vec::new();
    for (protocol, key) in reader.scan::<Vec<u8>>("loss-checkpoint/").await? {
        let before = read_checkpoint_hash(reader, protocols, &protocol, &key).await?;
        checkpoints.push(LossCheckpoint {
            protocol,
            key,
            before,
            after: None,
        });
    }
    Ok(checkpoints)
}

/// Hash a registered protocol's checkpoint key directly from `reader`.
pub(super) async fn read_checkpoint_hash(
    reader: &Reader,
    protocols: &ProtocolSet,
    protocol: &str,
    key: &[u8],
) -> Result<Option<[u8; 32]>, AppError> {
    if !protocols.contains(protocol) {
        return Ok(None);
    }
    let full = [PROTOCOL_PREFIX, &protocols::qualified_key(protocol, key)].concat();
    Ok(reader.get_raw(&full).await?.as_deref().map(hash))
}

/// Reassemble and hash-verify a chunked loss-upload blob from `reader`.
async fn read_loss_bytes(
    reader: &Reader,
    generation: u64,
    blob: Blob,
) -> Result<Vec<u8>, AppError> {
    let mut bytes = Vec::new();
    for part in 0..blob.chunks() {
        let key = blob.key(generation, part);
        let chunk = reader.get_raw(key.as_bytes()).await?.ok_or_else(corrupt)?;
        if chunk.len() != CHUNK.min(blob.size - bytes.len()) {
            return Err(corrupt());
        }
        bytes.extend_from_slice(&chunk);
    }
    if hash(&bytes) != blob.hash {
        return Err(corrupt());
    }
    Ok(bytes)
}

/// Read and verify all retained loss-upload observations for `generation` from `reader`.
async fn read_loss_uploads(
    reader: &Reader,
    identity: [u8; 32],
    app_id: [u8; 16],
    generation: u64,
) -> Result<Vec<LossUpload>, AppError> {
    let prefix = format!("{UPLOADS_PREFIX}{generation}/");
    reader
        .scan::<Attempt>(&prefix)
        .await?
        .into_iter()
        .map(|(suffix, entry)| {
            if entry.identity != identity
                || entry.app_id != app_id
                || entry.generation != generation
                || entry.key() != format!("{prefix}{suffix}")
            {
                return Err(corrupt());
            }
            Ok(LossUpload {
                identity: entry.identity,
                app_id: entry.app_id,
                recovery_from: entry.recovery_from,
                generation,
                sent_generation: entry.sent_generation,
                service_key: entry.service_key,
                opening_hash: entry.opening_hash,
                body_hash: entry.body.hash,
                details_hash: entry.omitted.hash,
                outcome: entry.outcome()?,
            })
        })
        .collect()
}

/// Read and verify the exact body and inventory details for `upload` from `reader`.
async fn read_loss_upload_inputs(
    reader: &Reader,
    identity: [u8; 32],
    app_id: [u8; 16],
    upload: &LossUpload,
) -> Result<(UploadBody, LossInventoryDetails), AppError> {
    let key = format!(
        "{UPLOADS_PREFIX}{}/{}/{}",
        upload.generation,
        b64(&upload.body_hash),
        b64(&upload.details_hash)
    );
    let entry = reader.get::<Attempt>(&key).await?.ok_or_else(corrupt)?;
    if entry.key() != key
        || entry.identity != identity
        || entry.app_id != app_id
        || entry.identity != upload.identity
        || entry.app_id != upload.app_id
        || entry.service_key != upload.service_key
        || entry.recovery_from != upload.recovery_from
        || entry.opening_hash != upload.opening_hash
        || entry.sent_generation != upload.sent_generation
        || !entry.sent_in_order()
    {
        return Err(corrupt());
    }
    let body = UploadBody::parse(&read_loss_bytes(reader, entry.generation, entry.body).await?)
        .map_err(|_| corrupt())?;
    let omitted =
        serde_json::from_slice(&read_loss_bytes(reader, entry.generation, entry.omitted).await?)
            .map_err(|_| corrupt())?;
    Ok((body, omitted))
}

pub(super) enum UploadReply {
    Answered(Box<UploadAnswer>),
    Refused(ErrorCode),
    /// `429 quota_exceeded` for deny entries that don't fit, with how many (Dispatch wire
    /// 7.4.14 "Lists").
    DenyListFull(u64),
    TooLarge,
}

impl App {
    /// Start keeping the exact inputs and checked answer of future ordinary loss evidence
    /// steps for this installation (Dispatch spec 12.6). This preference survives reload.
    /// Call before following a loss. An earlier step cannot be reconstructed by enabling it
    /// later. The protocol supplies its own continuity checkpoint and outstanding duties.
    ///
    /// # Errors
    ///
    /// A failed store read or commit.
    pub async fn retain_loss_uploads(&mut self) -> Result<(), AppError> {
        self.ready_local().await?;
        if self.reader().get::<bool>("retain-loss-uploads").await? == Some(true) {
            return Ok(());
        }
        let mut tx = self.tx()?;
        tx.put("retain-loss-uploads", &true)?;
        self.commit(tx).await
    }

    /// Capture a protocol-local checkpoint with future loss uploads. The protocol commits
    /// a unique new checkpoint with each material change to its duties, including restore.
    /// The app hashes its value before and after enumeration. The protocol verifies the
    /// checkpoint's continuity, accounts for later work and supplies its own declaration.
    ///
    /// # Errors
    ///
    /// An unregistered protocol, or a store failure.
    pub async fn retain_loss_uploads_for(
        &mut self,
        protocol: &str,
        key: &[u8],
    ) -> Result<(), AppError> {
        self.ready_local().await?;
        self.check_registered(protocol)?;
        let mut tx = self.tx()?;
        tx.put(&keys::checkpoint(protocol), &key)?;
        tx.put("retain-loss-uploads", &true)?;
        self.commit(tx).await
    }

    /// Discard this installation's observations for one generation once its protocols
    /// have durably accounted for all their duties. This also discards the exact inputs.
    /// Other generations and future capture are independent (Dispatch spec 12.6).
    ///
    /// # Errors
    ///
    /// A failed store read or commit.
    pub async fn forget_loss_uploads(&mut self, generation: u64) -> Result<(), AppError> {
        self.ready_local().await?;
        let mut tx = self.tx()?;
        tx.delete_prefix(&format!("{UPLOADS_PREFIX}{generation}/"))?;
        tx.delete_prefix(&format!("{DATA_PREFIX}{generation}/"))?;
        self.commit(tx).await
    }

    pub(super) async fn keep_loss_inputs(
        &mut self,
        loss: &LossRecord,
        bytes: &[u8],
        details: &Details,
        send: bool,
    ) -> Result<Attempt, AppError> {
        let body = Blob::of(bytes);
        let omitted = details.blob;
        let opening = self.reader().get::<SignedDoc>(keys::OPENING).await?;
        let sent_generation = self.state.meta.generation;
        if sent_generation < loss.generation {
            return Err(corrupt());
        }
        let mut entry = Attempt {
            identity: self.identity(),
            app_id: self.app_id(),
            generation: loss.generation,
            sent_generation,
            recovery_from: self
                .state
                .own_doc
                .body()
                .recovery_from
                .ok_or_else(corrupt)?,
            service_key: self.state.meta.service_key,
            opening_hash: opening
                .as_ref()
                .map(|signed| IdentityDoc::verify(signed, &self.identity()).map(|doc| doc.hash()))
                .transpose()?,
            body,
            omitted,
            outcome: StoredOutcome::Pending,
        };
        let key = entry.key();
        if let Some(prior) = self.reader().get::<Attempt>(&key).await? {
            let (reconciled, changed) = entry.reconcile_prior(prior, &key, send)?;
            entry = reconciled;
            if changed {
                let mut tx = self.tx()?;
                tx.put(&key, &entry)?;
                self.commit(tx).await?;
            }
        } else {
            // An interrupted capture remains visible even if the next pass sees fewer items.
            let mut tx = self.tx()?;
            tx.put(&key, &entry)?;
            self.commit(tx).await?;
        }
        for (blob, data) in [(body, bytes), (omitted, &details.bytes)] {
            for (part, chunk) in data.chunks(CHUNK).enumerate() {
                let chunk_key = blob.key(loss.generation, part);
                if !self.reader().exists(&chunk_key).await? {
                    let mut tx = self.tx()?;
                    tx.put_raw(&chunk_key, chunk.to_vec())?;
                    self.commit(tx).await?;
                }
            }
        }
        if !send && matches!(entry.outcome, StoredOutcome::Pending) {
            entry.outcome = StoredOutcome::NoRequest;
            let mut tx = self.tx()?;
            tx.put(&key, &entry)?;
            self.commit(tx).await?;
        }
        Ok(entry)
    }

    /// The distinct inputs this app retained before each request of its ordinary evidence step
    /// in the given generation, including interrupted attempts (Dispatch spec 12.6 step 3).
    /// Older installations can have no observations. An empty result establishes no
    /// inventory or continuity. A later loss leaves earlier observations available.
    ///
    /// # Errors
    ///
    /// A failed read or invalid retained evidence.
    pub async fn loss_uploads(&self, generation: u64) -> Result<Vec<LossUpload>, AppError> {
        read_loss_uploads(&self.reader(), self.identity(), self.app_id(), generation).await
    }

    /// The exact records, claims, heads and proofs of this observation's request, and
    /// the signed entries whose verifying certificates were unavailable in that pass.
    /// Earlier inputs remain readable after local evidence is retired (Dispatch spec 12.6).
    ///
    /// # Errors
    ///
    /// The observation is unavailable in this store, or its retained bytes fail verification.
    pub async fn loss_upload_inputs(
        &self,
        upload: &LossUpload,
    ) -> Result<(UploadBody, LossInventoryDetails), AppError> {
        read_loss_upload_inputs(&self.reader(), self.identity(), self.app_id(), upload).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(generation: u64, sent_generation: u64, outcome: StoredOutcome) -> Attempt {
        Attempt {
            identity: [1; 32],
            app_id: [2; 16],
            generation,
            recovery_from: 1,
            sent_generation,
            service_key: [3; 32],
            opening_hash: None,
            body: Blob::of(b"body"),
            omitted: Blob::of(b"omitted"),
            outcome,
        }
    }

    #[test]
    fn test_loss_attempt_sent_before_its_generation_reads_as_corrupt() {
        // A send is never at a generation before the loss's own, whatever its outcome
        // (Dispatch wire 7.4.14).
        let outcome = |which: u8| match which {
            0 => StoredOutcome::Pending,
            1 => StoredOutcome::NoRequest,
            2 => StoredOutcome::TooLarge,
            _ => StoredOutcome::Refused("conflict".into()),
        };
        for which in 0..4 {
            assert!(attempt(2, 3, outcome(which)).outcome().is_ok());
            assert!(attempt(2, 2, outcome(which)).outcome().is_ok());
            assert!(attempt(3, 2, outcome(which)).outcome().is_err());
        }
    }

    #[test]
    fn test_attempt_reconcile_prior_and_apply_reply_without_app() {
        use crate::error::StoreError;

        let prior = attempt(2, 2, StoredOutcome::Refused("conflict".into()));
        let key = prior.key();

        // Retrying at a later generation after key change updates generation, key, and outcome.
        let mut next = attempt(2, 3, StoredOutcome::Pending);
        next.service_key = [8; 32];
        let (reconciled, changed) = next.reconcile_prior(prior, &key, true).unwrap();
        assert!(changed);
        assert_eq!(reconciled.sent_generation, 3);
        assert_eq!(reconciled.service_key, [8; 32]);
        assert!(matches!(reconciled.outcome, StoredOutcome::Pending));

        // Applying a terminal reply updates the outcome; DenyListFull maps to QuotaExceeded.
        let mut entry = reconciled;
        assert!(entry.apply_reply(UploadReply::DenyListFull(2)));
        assert_eq!(
            entry.outcome().unwrap(),
            LossUploadOutcome::Refused(ErrorCode::QuotaExceeded)
        );
        assert!(entry.apply_reply(UploadReply::TooLarge));
        assert_eq!(entry.outcome().unwrap(), LossUploadOutcome::TooLarge);

        // Mismatched service key at the same generation fails closed as StoreError::Corrupt.
        let same_gen_prior = attempt(2, 2, StoredOutcome::Pending);
        let mut wrong_key = attempt(2, 2, StoredOutcome::Pending);
        wrong_key.service_key = [9; 32];
        assert!(matches!(
            wrong_key.reconcile_prior(same_gen_prior, &key, true),
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }

    #[tokio::test]
    async fn test_loss_inventory_reads_verify_chunks_hashes_and_corrupt_rows_without_app() {
        use std::sync::Arc;

        use crate::error::StoreError;
        use crate::store::{MemoryStore, StoreHandle};

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/inventory", store.clone());
        let body_bytes = b"{}";
        let details = LossInventoryDetails::default();
        let details_bytes = serde_json::to_vec(&details).unwrap();
        let entry = Attempt {
            identity: [1; 32],
            app_id: [2; 16],
            generation: 2,
            recovery_from: 1,
            sent_generation: 2,
            service_key: [3; 32],
            opening_hash: None,
            body: Blob::of(body_bytes),
            omitted: Blob::of(&details_bytes),
            outcome: StoredOutcome::TooLarge,
        };
        let mut tx = Tx::new("client/inventory");
        tx.put(&entry.key(), &entry).unwrap();
        tx.put_raw(&entry.body.key(2, 0), body_bytes.to_vec())
            .unwrap();
        tx.put_raw(&entry.omitted.key(2, 0), details_bytes.clone())
            .unwrap();
        tx.commit(&store).await.unwrap();

        let uploads = read_loss_uploads(&reader, [1; 32], [2; 16], 2)
            .await
            .unwrap();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].outcome, LossUploadOutcome::TooLarge);
        let (_, read_details) = read_loss_upload_inputs(&reader, [1; 32], [2; 16], &uploads[0])
            .await
            .unwrap();
        assert_eq!(read_details, details);

        // Corrupt chunk bytes (hash mismatch) fails closed with StoreError::Corrupt.
        let mut bad_hash = Tx::new("client/inventory");
        bad_hash
            .put_raw(&entry.body.key(2, 0), b"[]".to_vec())
            .unwrap();
        bad_hash.commit(&store).await.unwrap();
        assert!(matches!(
            read_loss_upload_inputs(&reader, [1; 32], [2; 16], &uploads[0]).await,
            Err(AppError::Store(StoreError::Corrupt))
        ));

        // Corrupt chunk length fails closed with StoreError::Corrupt.
        let mut bad_len = Tx::new("client/inventory");
        bad_len
            .put_raw(&entry.body.key(2, 0), b"{ }".to_vec())
            .unwrap();
        bad_len.commit(&store).await.unwrap();
        assert!(matches!(
            read_loss_bytes(&reader, 2, entry.body).await,
            Err(AppError::Store(StoreError::Corrupt))
        ));

        // Checkpoint hashes resolve for registered protocols and return None for unknown ones.
        let protocols = ProtocolSet::from(Arc::new(crate::testing::TestProtocol::new(
            crate::testing::ProtocolSpec {
                name: "chat".into(),
                ..Default::default()
            },
        )));
        let chat_cp_key = [PROTOCOL_PREFIX, &protocols::qualified_key("chat", b"cp")].concat();
        let mut cp_tx = Tx::new("client/inventory");
        cp_tx
            .put_raw_bytes(chat_cp_key, b"checkpoint-v1".to_vec())
            .unwrap();
        cp_tx
            .put(&keys::checkpoint("chat"), &b"cp".to_vec())
            .unwrap();
        cp_tx
            .put(&keys::checkpoint("missing"), &b"k".to_vec())
            .unwrap();
        cp_tx.commit(&store).await.unwrap();
        assert_eq!(
            read_checkpoint_hash(&reader, &protocols, "chat", b"cp")
                .await
                .unwrap(),
            Some(hash(b"checkpoint-v1"))
        );
        assert_eq!(
            read_checkpoint_hash(&reader, &protocols, "missing", b"k")
                .await
                .unwrap(),
            None
        );
        let checkpoints = read_loss_checkpoints(&reader, &protocols).await.unwrap();
        assert_eq!(checkpoints.len(), 2);
        assert_eq!(checkpoints[0].protocol, "chat");
        assert_eq!(checkpoints[0].before, Some(hash(b"checkpoint-v1")));
        assert_eq!(checkpoints[1].protocol, "missing");
        assert_eq!(checkpoints[1].before, None);
    }
}
