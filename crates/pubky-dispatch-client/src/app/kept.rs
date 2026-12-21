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
use super::state::{Tx, key};
use super::{App, AppError};
use crate::client::Batch;
use crate::clock::Clock;
use crate::store::StateStore;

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
        /// `None` while they are to go as a first send. Bytes signed again at a provider
        /// change start so, though earlier bytes may have been sent: after a move that read
        /// the old chain to its end, they weren't applied; after a provider loss, a batch
        /// without an `attempt` is signed again even if it was sent at the lost service, so
        /// whether those earlier bytes applied there can't be told. An `attempt` batch
        /// carried while the app may not attempt (reconcile mode, an open restore question,
        /// a leave, an alarm or a rollback) by a move read to its end is not signed again:
        /// it keeps its earlier bytes and `wire_batch_id`, and `None` here, since the chain
        /// shows those bytes not applied. A chain that went on from a checkpoint can't show
        /// a batch applied behind it, so there the earlier bytes may have applied after
        /// all.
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
    /// (Dispatch wire 6.4): never applied ([`super::AppEvent::BatchRefused`]).
    Refused {
        /// The error code.
        code: String,
    },
    /// Dropped never applied: before it was ever sent; after a resend's `409
    /// stale_generation` showed the service never applied it, when the app may not sign an
    /// `attempt` in it again; or, holding an `attempt` while the app may not attempt
    /// (reconcile mode, an open restore question, a leave, an alarm or a rollback), after a
    /// move whose old chain, read to its end, showed it not applied (Dispatch spec 12.4,
    /// 12.5 "Kept batches") ([`super::AppEvent::KeptBatchDropped`]). In that last case a
    /// chain that went on from a checkpoint after its send can't show a batch applied
    /// behind it: there an operation from it may have run.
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
    store: &dyn StateStore,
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

impl App {
    /// End the batch kept under `batch_id` in `tx`: it is no longer kept, and its end is
    /// written in the same commit, at the app's clock.
    pub(crate) fn end_kept_batch(
        &mut self,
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
                .is_some_and(|op| self.current_sequence(op.body().generation))
        {
            let cursor = tx
                .renewal
                .as_mut()
                .map_or(&mut self.state.cursor, |r| &mut r.cursor);
            cursor.sent = cursor.sent.max(seq);
            let cursor = *cursor;
            tx.put(super::state::key::CURSOR, &cursor)?;
        }
        let at_ms = self.now();
        let end = KeptBatchEnd {
            at_ms,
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
        tx.put(&end_time_key(at_ms, batch_id), &())
    }

    /// Carry a known end when a restore also finds an older unanswered replacement
    /// (Dispatch spec 8.3, 12.5). Its first send may have moved the service cursor.
    pub(super) async fn restore_replacement_end(
        &mut self,
        previous: Option<&super::state::Reader>,
        id: &[u8; 16],
        cursor: Option<(u64, u64)>,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        let key = end_key(id);
        let end = match tx.pending_get::<KeptBatchEnd>(&key)? {
            Some(Some(end)) => Some(end),
            _ => match previous {
                Some(reader) => reader.get(&key).await?,
                None => None,
            },
        };
        let Some(end) = end else { return Ok(false) };
        if let Some((generation, seq)) = cursor
            && self.current_sequence(generation)
            && matches!(
                end.ended,
                Ended::Applied | Ended::Dropped(KeptBatchDrop::Uncertain)
            )
        {
            self.state.cursor.sent = self.state.cursor.sent.max(seq);
            tx.put(super::state::key::CURSOR, &self.state.cursor)?;
        }
        tx.put(&key, &end)?;
        tx.put(&end_time_key(end.at_ms, id), &())?;
        Ok(true)
    }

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

    /// Forget the ends of kept batches past their retention, oldest first, with the index
    /// entries that still name them, in one commit.
    pub(crate) async fn prune_kept_ends(&mut self) -> Result<(), AppError> {
        let cutoff = retention_cutoff(self.now());
        let reader = self.reader();
        let mut tx = self.tx()?;
        for (rest, ()) in reader.scan::<()>(END_TIME_PREFIX).await? {
            let Some((at, id)) = rest.split_once('/') else {
                continue;
            };
            let Ok(at_ms) = super::state::parse_num(at) else {
                continue;
            };
            if at_ms > cutoff {
                break;
            }
            let Ok(batch_id) = pubky_dispatch_core::enc::unb64_array::<16>(id) else {
                continue;
            };
            if let Some(end) = reader.get::<KeptBatchEnd>(&end_key(&batch_id)).await? {
                let names = |index: Option<KeptIndex>| {
                    index.is_some_and(|index| index.batch_id == batch_id)
                };
                for msg_id in &end.msg_ids {
                    let key = message_key(msg_id);
                    if names(reader.get(&key).await?) {
                        tx.delete(&key)?;
                    }
                }
                for attempt in &end.attempts {
                    let key = attempt_key(attempt);
                    if names(reader.get(&key).await?) {
                        tx.delete(&key)?;
                    }
                }
                tx.delete(&end_key(&batch_id))?;
            }
            tx.delete(&end_time_key(at_ms, &batch_id))?;
        }
        if !tx.is_empty() {
            self.commit(tx).await?;
        }
        Ok(())
    }
}
