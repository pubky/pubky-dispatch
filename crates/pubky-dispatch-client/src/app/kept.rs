//! What became of a batch the app kept (`opq/`), read from the store after any restart
//! (Dispatch spec 6.4, 12.5 "Kept batches"; Dispatch wire 6.4 step 5).
//!
//! A kept batch has one ID for its whole life: the batch ID it was first signed and kept
//! under. Signing it again, for a later generation or after a provider change, changes the
//! batch ID its signed bytes carry on the wire, never the ID it is kept under, so every
//! error, event and read names the same one ([`App::kept_batch`]).
//!
//! The commit that applies or drops a kept batch also writes its end (`kb/<batch_id>`): when,
//! by the app's clock, and whether it was applied or dropped and why. The end is answered
//! for [`SENT_RETENTION_MS`] from that time, as a failed outbox message is, and forgotten at
//! the flush after ([`App::flush_outbox`]). The commit that keeps a batch indexes the
//! messages it queues (`kbm/<msg_id>`) and the attempts it carries (`kba/`) by its ID, so
//! [`App::delivery`] and [`App::kept_attempt`] answer them without a mapping of the
//! caller's own.

use pubky_dispatch_core::enc::{b64, serde_b64};
use serde::{Deserialize, Serialize};

use super::batch::{PendingBatch, pending_key};
use super::events::ClaimAttempt;
use super::provider::attempts_in;
use super::send::{Delivery, SENT_RETENTION_MS};
use super::state::{Cursor, Reader, Tx, key};
use super::{App, AppError};
use crate::client::Batch;
use crate::clock::Clock;
use crate::store::ReadOnly;

/// The prefix of the ends of kept batches, by batch ID.
const END_PREFIX: &str = "kb/";
/// The prefix of the time index of those ends.
const END_TIME_PREFIX: &str = "kbt/";
/// The prefix of the messages kept batches queue, by `msg_id`.
const MESSAGE_PREFIX: &str = "kbm/";
/// The prefix of the attempts kept batches carry, by claim key and attempt ID.
const ATTEMPT_PREFIX: &str = "kba/";

/// A departed app no longer flushes kept batches or prunes their ends and indexes.
pub(super) fn clear_on_leave(tx: &mut Tx) -> Result<(), AppError> {
    tx.delete_prefixes(&[
        super::batch::PENDING_PREFIX,
        super::batch::MOVE_PREFIX,
        END_PREFIX,
        END_TIME_PREFIX,
        MESSAGE_PREFIX,
        ATTEMPT_PREFIX,
    ])
}

fn end_key(batch_id: &[u8; 16]) -> String {
    format!("{END_PREFIX}{}", b64(batch_id))
}

fn end_time_key(at_ms: u64, batch_id: &[u8; 16]) -> String {
    format!("{END_TIME_PREFIX}{}/{}", key::num(at_ms), b64(batch_id))
}

fn message_key(msg_id: &str) -> String {
    format!("{MESSAGE_PREFIX}{msg_id}")
}

fn attempt_key(attempt: &ClaimAttempt) -> String {
    format!(
        "{ATTEMPT_PREFIX}{}/{}",
        b64(&attempt.claim_key),
        b64(&attempt.attempt_id)
    )
}

/// What became of a kept batch ([`App::kept_batch`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeptBatchStatus {
    /// Still kept, to be sent again, the same bytes, by the next call that writes and the
    /// next read (Dispatch wire 6.4 step 5).
    Kept {
        /// The batch ID its signed bytes carry now: the one it is kept under, or another
        /// once it was signed again ([`super::AppEvent::KeptBatchSignedAgain`]).
        wire_batch_id: [u8; 16],
        /// When the first send of its current bytes left, at a verified service time;
        /// `None` while they were never sent. Bytes signed again at a provider change start
        /// unsent, though earlier bytes may have been sent: after a move that read the old
        /// chain to its end, they weren't applied; after a provider loss, a batch without
        /// an `attempt` is signed again even if it was sent at the lost service, so whether
        /// those earlier bytes applied there can't be told.
        sent_at_ms: Option<u64>,
    },
    /// Applied: what it settles is committed.
    Applied {
        /// When the app committed it, app clock.
        applied_at_ms: u64,
    },
    /// Dropped, never to be sent again, with the local writes and outbox messages it
    /// carried.
    Dropped {
        /// When the app dropped it, app clock.
        dropped_at_ms: u64,
        /// Why.
        reason: KeptBatchDrop,
    },
}

/// Why a kept batch was dropped ([`KeptBatchStatus::Dropped`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeptBatchDrop {
    /// Refused for good with this error code at or after the service's batch ID lookup
    /// (Dispatch wire 6.4), a full limit (`quota_exceeded`) included: never applied
    /// ([`super::AppEvent::BatchRefused`]).
    Refused {
        /// The error code.
        code: String,
    },
    /// Dropped before it was ever sent: never applied
    /// ([`super::AppEvent::KeptBatchDropped`]).
    Unsent,
    /// Dropped after a send whose answer can't tell whether it was applied, such as one
    /// past the window in which a resend tells (Dispatch spec 12.5 "Kept batches"): the
    /// protocol treats its attempts as uncertain ([`super::AppEvent::KeptBatchDropped`]).
    Uncertain,
}

impl KeptBatchDrop {
    /// Why a message the batch would have queued failed ([`Delivery::Failed`]).
    fn message_reason(&self) -> String {
        match self {
            Self::Refused { code } => format!("the batch carrying it was refused: {code}"),
            Self::Unsent | Self::Uncertain => "the batch carrying it was dropped".into(),
        }
    }
}

/// A kept batch named by one of its attempts ([`App::kept_attempt`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptBatch {
    /// The batch ID it is kept under.
    pub batch_id: [u8; 16],
    /// What became of it.
    pub status: KeptBatchStatus,
}

/// How a kept batch ended, as `kb/<batch_id>` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Ended {
    Applied,
    Dropped(KeptBatchDrop),
}

/// `kb/<batch_id>`: the end of a kept batch, and what it named, to forget with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KeptBatchEnd {
    at_ms: u64,
    ended: Ended,
    msg_ids: Vec<String>,
    attempts: Vec<ClaimAttempt>,
}

/// `kbm/<msg_id>` and `kba/<claim_key>/<attempt_id>`: the kept batch that names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KeptIndex {
    #[serde(with = "serde_b64")]
    batch_id: [u8; 16],
}

fn retention_cutoff(now_ms: u64) -> u64 {
    now_ms.saturating_sub(SENT_RETENTION_MS)
}

fn pending_status(bytes: &[u8]) -> Result<KeptBatchStatus, AppError> {
    let pending: PendingBatch = super::state::decode(bytes)?;
    let wire_batch_id = Batch::from_body(pending.body)?
        .id()
        .ok_or_else(|| AppError::InvalidData("a batch of operations has an ID".into()))?;
    Ok(KeptBatchStatus::Kept {
        wire_batch_id,
        sent_at_ms: pending.kept_ms,
    })
}

fn ended_status(bytes: &[u8], now_ms: u64) -> Result<Option<KeptBatchStatus>, AppError> {
    let end: KeptBatchEnd = super::state::decode(bytes)?;
    if end.at_ms <= retention_cutoff(now_ms) {
        return Ok(None);
    }
    Ok(Some(match end.ended {
        Ended::Applied => KeptBatchStatus::Applied {
            applied_at_ms: end.at_ms,
        },
        Ended::Dropped(reason) => KeptBatchStatus::Dropped {
            dropped_at_ms: end.at_ms,
            reason,
        },
    }))
}

/// The same known-ID status for a synchronous delivery decision, without writes or scans.
pub(crate) fn read_kept_batch(
    store: ReadOnly<'_>,
    ns: &str,
    clock: &dyn Clock,
    batch_id: [u8; 16],
) -> Result<Option<KeptBatchStatus>, AppError> {
    if let Some(bytes) = store.get(ns, pending_key(&batch_id).as_bytes())? {
        return pending_status(&bytes).map(Some);
    }
    match store.get(ns, end_key(&batch_id).as_bytes())? {
        Some(bytes) => ended_status(&bytes, clock.now_ms()),
        None => Ok(None),
    }
}

/// Index the messages `pending` queues and the attempts `batch` carries by `batch_id`, in
/// `tx`, the commit that keeps it. A later kept batch naming one takes it over.
pub(crate) fn index_kept(
    tx: &mut Tx,
    batch_id: &[u8; 16],
    pending: &PendingBatch,
    batch: &Batch,
) -> Result<(), AppError> {
    let index = KeptIndex {
        batch_id: *batch_id,
    };
    for item in &pending.queued {
        tx.put(&message_key(item.msg_id()), &index)?;
    }
    for attempt in attempts_in(batch) {
        tx.put(&attempt_key(&attempt), &index)?;
    }
    Ok(())
}

/// Remove the status index of a delivery removed from every retained batch.
pub(crate) fn forget_delivery(tx: &mut Tx, msg_id: &str) -> Result<(), AppError> {
    tx.delete(&message_key(msg_id))
}

/// Stage ending the batch kept under `batch_id` into `tx`, advancing `cursor.sent` when an
/// applied or uncertain batch carried a cursor move in the current sequence (Dispatch spec 8.3).
pub(crate) fn stage_end_kept_batch(
    cursor: &mut Cursor,
    recovery_from: Option<u64>,
    now: u64,
    batch_id: &[u8; 16],
    pending: &PendingBatch,
    ended: Ended,
    tx: &mut Tx,
) -> Result<(), AppError> {
    // A cursor move the batch may have made stays known once the batch goes: applied,
    // or of unknown outcome, the service may hold the cursor there; refused or never
    // sent, it didn't move it (Dispatch spec 8.3).
    let batch = Batch::from_body(pending.body.clone())?;
    if let Some(seq) = pending.cursor_seq
        && matches!(
            ended,
            Ended::Applied | Ended::Dropped(KeptBatchDrop::Uncertain)
        )
        && batch
            .ops()
            .first()
            .is_some_and(|op| recovery_from.is_none_or(|lost| op.body().generation > lost))
    {
        cursor.sent = cursor.sent.max(seq);
        tx.put(key::CURSOR, cursor)?;
        tx.arm_reload();
    }
    let end = KeptBatchEnd {
        at_ms: now,
        ended,
        msg_ids: pending
            .queued
            .iter()
            .map(|item| item.msg_id().to_owned())
            .collect(),
        attempts: attempts_in(&batch),
    };
    tx.delete(&pending_key(batch_id))?;
    tx.delete(&super::batch::move_key(batch_id))?;
    tx.put(&end_key(batch_id), &end)?;
    tx.put(&end_time_key(now, batch_id), &())
}

/// Stage carrying a known end when a restore also finds an older unanswered replacement,
/// advancing `cursor.sent` if its first send may have moved the service cursor.
pub(super) async fn stage_restore_replacement_end(
    previous: Option<&Reader>,
    cursor: &mut Cursor,
    is_current_sequence: bool,
    id: &[u8; 16],
    seq: Option<u64>,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    let end_slot = end_key(id);
    let end = match tx.pending_get::<KeptBatchEnd>(&end_slot)? {
        Some(Some(end)) => Some(end),
        Some(None) | None => match previous {
            Some(reader) => reader.get(&end_slot).await?,
            None => None,
        },
    };
    let Some(end) = end else { return Ok(false) };
    if let Some(seq) = seq
        && is_current_sequence
        && matches!(
            end.ended,
            Ended::Applied | Ended::Dropped(KeptBatchDrop::Uncertain)
        )
    {
        cursor.sent = cursor.sent.max(seq);
        tx.put(key::CURSOR, cursor)?;
    }
    tx.put(&end_slot, &end)?;
    tx.put(&end_time_key(end.at_ms, id), &())?;
    Ok(true)
}

/// Stage forgetting ends of kept batches past their retention, oldest first, along with
/// message/attempt index entries that still point to those ended batches.
pub(crate) async fn stage_prune_kept_ends(
    reader: &Reader,
    now: u64,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let cutoff = retention_cutoff(now);
    for (at_ms, id) in reader.scan_until(END_TIME_PREFIX, cutoff).await? {
        let Ok(batch_id) = pubky_dispatch_core::enc::unb64_array::<16>(&id) else {
            continue;
        };
        if let Some(end) = reader.get::<KeptBatchEnd>(&end_key(&batch_id)).await? {
            let names =
                |index: Option<KeptIndex>| index.is_some_and(|index| index.batch_id == batch_id);
            for msg_id in &end.msg_ids {
                let slot = message_key(msg_id);
                if names(reader.get(&slot).await?) {
                    tx.delete(&slot)?;
                }
            }
            for attempt in &end.attempts {
                let slot = attempt_key(attempt);
                if names(reader.get(&slot).await?) {
                    tx.delete(&slot)?;
                }
            }
            tx.delete(&end_key(&batch_id))?;
        }
        tx.delete(&end_time_key(at_ms, &batch_id))?;
    }
    Ok(())
}

impl App {
    /// What became of the batch kept under `batch_id`, the ID [`super::AppError::Kept`],
    /// [`super::AppEvent::BatchRefused`], [`super::AppEvent::KeptBatchDropped`],
    /// [`super::AppEvent::KeptBatchApplied`] and [`super::AppEvent::KeptBatchSignedAgain`]
    /// name: still kept, or applied or dropped, with when and why, for
    /// [`SENT_RETENTION_MS`] after. `None` for a batch this store keeps nothing of: never
    /// kept here, ended longer ago, or kept before a restore or a leave.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept batch that doesn't read.
    pub async fn kept_batch(
        &self,
        batch_id: [u8; 16],
    ) -> Result<Option<KeptBatchStatus>, AppError> {
        let reader = self.reader();
        if let Some(bytes) = reader.get_raw(pending_key(&batch_id).as_bytes()).await? {
            return pending_status(&bytes).map(Some);
        }
        match reader.get_raw(end_key(&batch_id).as_bytes()).await? {
            Some(bytes) => ended_status(&bytes, self.now()),
            None => Ok(None),
        }
    }

    /// The kept batch that carries `attempt`, and what became of it, as
    /// [`App::kept_batch`] answers: whether the attempt may still be applied by a resend,
    /// was applied, or was dropped. The latest batch kept with it answers. `None` for an
    /// attempt no batch this store keeps, or ended within [`SENT_RETENTION_MS`], carries.
    /// `None` never says the attempt was never sent: a batch ended longer ago, or kept
    /// before a restore, isn't known here, and an attempt written another way never was.
    /// The protocol reads the claim then ([`App::read_claim`]).
    ///
    /// # Errors
    ///
    /// A store failure, or a kept batch that doesn't read.
    pub async fn kept_attempt(&self, attempt: ClaimAttempt) -> Result<Option<KeptBatch>, AppError> {
        let Some(index) = self
            .reader()
            .get::<KeptIndex>(&attempt_key(&attempt))
            .await?
        else {
            return Ok(None);
        };
        Ok(self
            .kept_batch(index.batch_id)
            .await?
            .map(|status| KeptBatch {
                batch_id: index.batch_id,
                status,
            }))
    }

    /// The latest indexed batch that queues this message, while its status is retained.
    pub(crate) async fn batch_for_message(
        &self,
        msg_id: &str,
    ) -> Result<Option<KeptBatch>, AppError> {
        let Some(index) = self.reader().get::<KeptIndex>(&message_key(msg_id)).await? else {
            return Ok(None);
        };
        Ok(self
            .kept_batch(index.batch_id)
            .await?
            .map(|status| KeptBatch {
                batch_id: index.batch_id,
                status,
            }))
    }

    /// Where a message a kept batch queues is, when the outbox and the sent messages hold
    /// nothing of it: [`Delivery::Kept`] while the batch is kept, [`Delivery::Failed`] with
    /// the drop's time once it is dropped; `None` otherwise.
    pub(crate) async fn kept_delivery(&self, msg_id: &str) -> Result<Option<Delivery>, AppError> {
        let Some(batch) = self.batch_for_message(msg_id).await? else {
            return Ok(None);
        };
        Ok(match batch.status {
            KeptBatchStatus::Kept { .. } => Some(Delivery::Kept {
                batch_id: batch.batch_id,
            }),
            KeptBatchStatus::Dropped {
                dropped_at_ms,
                reason,
            } => Some(Delivery::Failed {
                reason: reason.message_reason(),
                failed_at_ms: dropped_at_ms,
            }),
            KeptBatchStatus::Applied { .. } => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{MemoryStore, StoreHandle};
    use pubky_dispatch_core::admission::PeerReason;
    use pubky_dispatch_core::keys::AppKeys;
    use pubky_dispatch_core::ops::{BatchRef, OpBody, OpKind, SignedOp};
    use std::sync::Arc;

    fn sample_signed_batch(id: [u8; 16], generation: u64) -> Batch {
        let app = AppKeys::from_secrets([51; 32], [52; 32]);
        let op = SignedOp::sign(
            &app,
            OpBody {
                identity: [53; 32],
                app_id: Some(app.app_id_bytes()),
                generation,
                batch: BatchRef { id, count: 1 },
                conditions: Vec::new(),
                kind: OpKind::AllowPut {
                    pubky: [54; 32],
                    reason: PeerReason::Kept,
                },
            },
        )
        .unwrap();
        Batch::new(vec![op], None).unwrap()
    }

    #[tokio::test]
    async fn test_stage_end_kept_batch_advances_cursor_only_for_applied_or_uncertain_current() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/kept-test", store.clone());
        let id1 = [1; 16];
        let id2 = [2; 16];
        let id3 = [3; 16];
        let batch_curr = sample_signed_batch(id1, 2);
        let batch_old = sample_signed_batch(id2, 1);

        let pending_curr = PendingBatch {
            body: batch_curr.body().to_vec(),
            cursor_seq: Some(42),
            ..PendingBatch::default()
        };
        let pending_old = PendingBatch {
            body: batch_old.body().to_vec(),
            cursor_seq: Some(99),
            ..PendingBatch::default()
        };

        // Refused batch never advances cursor.sent.
        let mut cursor = Cursor::default();
        let mut tx = Tx::new("client/kept-test");
        stage_end_kept_batch(
            &mut cursor,
            Some(1),
            1_000,
            &id3,
            &pending_curr,
            Ended::Dropped(KeptBatchDrop::Refused {
                code: "conflict".into(),
            }),
            &mut tx,
        )
        .unwrap();
        assert_eq!(cursor.sent, 0);

        // Applied batch from an older sequence does not advance cursor.sent.
        stage_end_kept_batch(
            &mut cursor,
            Some(1),
            1_000,
            &id2,
            &pending_old,
            Ended::Applied,
            &mut tx,
        )
        .unwrap();
        assert_eq!(cursor.sent, 0);

        // Applied batch in current sequence advances cursor.sent and writes kb/ + kbt/.
        stage_end_kept_batch(
            &mut cursor,
            Some(1),
            2_000,
            &id1,
            &pending_curr,
            Ended::Applied,
            &mut tx,
        )
        .unwrap();
        assert_eq!(cursor.sent, 42);
        tx.commit(&store).await.unwrap();

        assert_eq!(
            reader
                .get::<Cursor>(key::CURSOR)
                .await
                .unwrap()
                .unwrap()
                .sent,
            42
        );
        assert!(reader.exists(&end_key(&id1)).await.unwrap());
        assert!(reader.exists(&end_time_key(2_000, &id1)).await.unwrap());
    }

    #[tokio::test]
    async fn test_stage_prune_kept_ends_and_restore_replacement_end_preserve_reindexed_entries() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/kept-test2", store.clone());
        let old_id = [10; 16];
        let newer_id = [11; 16];
        let attempt_a = ClaimAttempt {
            claim_key: [1; 32],
            attempt_id: [2; 16],
        };
        let end = KeptBatchEnd {
            at_ms: 1_000,
            ended: Ended::Dropped(KeptBatchDrop::Uncertain),
            msg_ids: vec!["kept-old".into(), "taken-over".into()],
            attempts: vec![attempt_a],
        };
        let mut tx = Tx::new("client/kept-test2");
        tx.put(&end_key(&old_id), &end).unwrap();
        tx.put(&end_time_key(1_000, &old_id), &()).unwrap();
        tx.put(&message_key("kept-old"), &KeptIndex { batch_id: old_id })
            .unwrap();
        tx.put(
            &message_key("taken-over"),
            &KeptIndex { batch_id: newer_id },
        )
        .unwrap();
        tx.put(&attempt_key(&attempt_a), &KeptIndex { batch_id: old_id })
            .unwrap();
        tx.commit(&store).await.unwrap();

        // restore_replacement_end copies an uncertain end and advances cursor.sent in current sequence.
        let mut cursor = Cursor::default();
        let mut tx = Tx::new("client/kept-test2");
        assert!(
            stage_restore_replacement_end(
                Some(&reader),
                &mut cursor,
                true,
                &old_id,
                Some(77),
                &mut tx
            )
            .await
            .unwrap()
        );
        assert_eq!(cursor.sent, 77);

        // Pruning past SENT_RETENTION_MS deletes old end & matching indexes, but keeps re-indexed msg.
        let mut tx = Tx::new("client/kept-test2");
        stage_prune_kept_ends(&reader, 1_000 + SENT_RETENTION_MS, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();

        assert!(!reader.exists(&end_key(&old_id)).await.unwrap());
        assert!(!reader.exists(&end_time_key(1_000, &old_id)).await.unwrap());
        assert!(!reader.exists(&message_key("kept-old")).await.unwrap());
        assert!(!reader.exists(&attempt_key(&attempt_a)).await.unwrap());
        assert_eq!(
            reader
                .get::<KeptIndex>(&message_key("taken-over"))
                .await
                .unwrap(),
            Some(KeptIndex { batch_id: newer_id })
        );
    }
}
