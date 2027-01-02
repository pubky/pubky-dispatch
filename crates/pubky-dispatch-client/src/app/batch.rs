//! Batches of operations with conditions (Dispatch spec 10.1, 13.5; Dispatch wire 6.3, 6.4), as
//! the app writes them for its own calls and for the protocol's effects.
//!
//! [`OpBatch`] is a small builder over the core's operations: each operation with the
//! conditions checked atomically with it. [`App::submit_batch`] signs a batch once, carries
//! the app's deferred cursor move in it when there is room (Dispatch spec 8.2), keeps the exact
//! body under `opq/<batch_id>` before it is first sent, sends those bytes until the Dispatch
//! answers, and commits what the answer settles with the cursor:
//!
//! - a shared record write is cached at the version its transition proof gives (Dispatch wire
//!   6.2), with its sealed value opened by the app's own keys;
//! - a claim entry's proof and view are kept as evidence (Dispatch spec 6.3, 10.2);
//! - allowlist, deny list and invite code changes update what the app keeps of them.
//!
//! A batch the Dispatch refuses for good is dropped: it was not applied, and the caller decides
//! what to write instead, except after `409 stale_epoch`, when the app seals its record
//! writes again at the new data epoch and sends it once more ([`App::submit_batch`]); one
//! sent again from an earlier call is reported as
//! [`AppEvent::BatchRefused`]. A full limit (`429 quota_exceeded`) refuses a batch for good too:
//! it is checked after the batch ID, so the batch was never applied, and a kept one would hold
//! back the very write that frees the limit (Dispatch spec 6.4 "Full limits"; Dispatch wire 6.4
//! steps 5 and 9). A batch whose answer didn't come back, or may pass unchanged later (`429
//! rate_limited`, `503`, `401 stale_timestamp`, an answer that doesn't verify), stays kept, and
//! the next call that writes, and the next read before its feed, sends it again, the same
//! bytes, so the service answers it as a retry (Dispatch spec 6.4; Dispatch wire 2.1, 6.4 step
//! 5).

use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::claims::{ClaimEntry, ClaimType, ClaimView, EntryKind};
use pubky_dispatch_core::enc::{b64, serde_b64_vec};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::ops::{Condition, MAX_BATCH_ENTRIES, OpKind, SignedOp};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sealed::{RecordValue, SealedValue};
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};

use super::claims::ObligationDeadline;
use super::error::{KeptAhead, Refusal, RefusalPlace, never_left, refused_at, refused_for_good};
use super::events::{AppEvent, Duty};
use super::kept::{Ended, KeptBatchDrop, index_kept, stage_end_kept_batch};
use super::list_settlement::{ListKey, ListPlacement, OldWrite, apply_list_change};
use super::order::FeedEpoch;
use super::protocol::{
    LOCAL_WRITE_OVERHEAD_BYTES, LocalWrite, MAX_STEP_LOCAL_BYTES, local_writes_bytes,
};
use super::protocols::ProtocolSet;
use super::recovery::{LossRecord, RecoveryStep};
use super::send::{OutboxItem, SignedMessage};
use super::session::CommitWriter;
use super::state::{Cursor, DutyEpoch, Meta, PROTOCOL_PREFIX, Reader, Tx, key};
use super::{App, AppError};
use crate::client::{Batch, Submitted};
use crate::clock::Clock;
use crate::error::ClientError;

/// The prefix of the kept batches.
pub(super) const PENDING_PREFIX: &str = "opq/";

/// The most bytes the batches kept unanswered (`opq/`) take together, as stored when each is kept:
/// [`App::submit_batch`] and [`App::submit_at_once`] keep no batch past it. The time of its first
/// send then adds 24 bytes to each, under a twentieth of the smallest batch, which the room left
/// below covers. A provider change carries those batches
/// in its lifecycle commit, signed again or settled (Dispatch spec 12.5 "Kept batches").
/// This bounds retained batch data, not the entire lifecycle transaction, which also
/// writes provider records and retained receive keys. A known-applied received effect is
/// completed separately before that transaction, reusing its ordinary outcome budget.
/// One batch at its largest, under 10.9 MiB kept (`MAX_STEP_LOCAL_BYTES`), fits on its own.
pub const MAX_KEPT_BATCHES_BYTES: usize = 12 * 1024 * 1024;

// Giving up one delivery rewrites at most every retained batch, removes its message
// index, and may keep one outbox record, refused for good, together with its duty.
const _: () = assert!(
    MAX_KEPT_BATCHES_BYTES as u64 * 6 / 5 + crate::store::MAX_VALUE_BYTES + (1 << 20)
        <= crate::store::MAX_BATCH_BYTES
);

// A batch's answer is settled in one commit: its local writes and queued messages (under
// its stored size, itself under `MAX_KEPT_BATCHES_BYTES`), a cached record write with its
// mark for each of its 8 operations at most, and the cursor, the chain view and the kept
// batch removed (under 1 MiB).
const _: () = assert!(
    MAX_KEPT_BATCHES_BYTES as u64
        + MAX_BATCH_ENTRIES as u64
            * (super::feed::CACHED_RECORD_BYTES + super::feed::KEPT_MARK_BYTES)
        + (1 << 20)
        <= crate::store::MAX_BATCH_BYTES
);

/// Refuse the app's own lifecycle operations, and the signer's, in a batch a host or a
/// protocol builds: `app.put`, `receive_key.put`, `key_bundle.put` and `cert.put`. The app
/// layer builds and sends these itself, in batches of their own (joining, the record's
/// delivery, a registration, a move's or a loss's re-registration), and a kept effect or
/// batch carrying one could be refused at step 9 in a way that reads as about the caller
/// ([`RefusalPlace::Caller`]).
///
/// # Errors
///
/// [`Refusal::Usage`] for such an operation.
pub(crate) fn refuse_lifecycle_ops<'a>(
    mut kinds: impl Iterator<Item = &'a OpKind>,
) -> Result<(), AppError> {
    if kinds.any(|kind| {
        matches!(
            kind,
            OpKind::AppPut { .. }
                | OpKind::ReceiveKeyPut { .. }
                | OpKind::KeyBundlePut(_)
                | OpKind::CertPut { .. }
        )
    }) {
        return Err(Refusal::Usage(
            "app.put, receive_key.put, key_bundle.put and cert.put are the app layer's own".into(),
        )
        .into());
    }
    Ok(())
}

/// Whether `error` refuses a batch for good before the service's batch ID lookup, about the
/// caller or about these bytes ([`RefusalPlace`]).
fn refused_before_lookup(error: &AppError) -> bool {
    matches!(
        refused_at(error),
        Some(RefusalPlace::Caller | RefusalPlace::Bytes)
    )
}

/// The most kept batches one read of the feed sends again before the feed
/// ([`App::receive`]), oldest first: the rest go at the next read, in the same order, and
/// the read says so ([`super::ReceiveReport::more`]).
pub const KEPT_RESENDS_PER_READ: usize = 4;

/// The most batches kept from earlier calls that a write sends again before its own
/// ([`App::submit_batch`]): with more kept, its own batch is kept behind the rest. Where the oldest
/// only change the admission lists, as those of [`App::submit_at_once`] do, up to
/// [`KEPT_RESENDS_PER_READ`] of these go, one after the other until one gets no answer: a few left
/// by a call that was interrupted don't hold up the next write.
pub const KEPT_RESENDS_PER_WRITE: usize = 1;

/// The next creation number of a kept batch ([`PendingBatch::queued_n`]).
pub(super) const KEPT_NEXT: &str = "keptn";

/// The order kept batches go in, so no write overtakes an earlier one: the order the calls
/// kept them in, by their creation number ([`PendingBatch::queued_n`]), whether or not they
/// were sent before. A batch's creation number never changes, so its place holds through a
/// first send, a signing again and a provider change. Only those of one [`App::submit_at_once`]
/// may be applied in another order, and no two of them write the same entry.
fn kept_order((id, pending): &([u8; 16], PendingBatch)) -> (u64, [u8; 16]) {
    (pending.queued_n, *id)
}

/// `opq/<batch_id>`: a kept batch, under the batch ID it was first kept under, whatever ID
/// its bytes carry once signed again (`kept.rs`).
pub(crate) fn pending_key(batch_id: &[u8; 16]) -> String {
    format!("{PENDING_PREFIX}{}", b64(batch_id))
}

/// The prefix of a kept batch's cursor move ([`move_key`]).
pub(crate) const MOVE_PREFIX: &str = "opqm/";

/// `opqm/<batch_id>`: the cursor move a kept batch carries
/// ([`PendingBatch::cursor_seq`]), kept beside it and gone with it, so the held cursor reads
/// the moves without reading the batches.
pub(crate) fn move_key(batch_id: &[u8; 16]) -> String {
    format!("{MOVE_PREFIX}{}", b64(batch_id))
}

/// Keep `pending` under `opq/<id>` and its cursor move under `opqm/<id>`, in `tx`. Every
/// writer of a kept batch goes through here, so the index never disagrees with the batch.
pub(crate) fn put_kept(tx: &mut Tx, id: &[u8; 16], pending: &PendingBatch) -> Result<(), AppError> {
    tx.put(&pending_key(id), pending)?;
    match pending.cursor_seq {
        Some(seq) => tx.put(&move_key(id), &seq),
        None => tx.delete(&move_key(id)),
    }
}

/// A batch of operations, each with its conditions (Dispatch wire 6.3, 6.4): at most 8 entries,
/// a carried cursor move counting toward them.
#[derive(Clone, Debug, Default)]
pub struct OpBatch {
    first_send_before_ms: Option<u64>,
    ops: Vec<(Vec<Condition>, OpKind)>,
    invites: Vec<InviteNote>,
    deadlines: Vec<([u8; 32], ObligationDeadline)>,
    local: Vec<LocalWrite>,
    queued: Vec<SignedMessage>,
    protocol: Option<String>,
    kept_id_keys: Vec<KeptIdKey>,
    /// See [`OpBatch::may_wait`].
    may_wait: bool,
    /// See [`OpBatch::gives_way_to`].
    gives_way_to: Option<super::WaitingCalls>,
    /// See [`OpBatch::moving_records`].
    moves_records: bool,
}

/// The batches still kept after an [`App::send_kept_batches`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptBatchesLeft {
    /// None: each was answered, or dropped as its event says.
    Nothing,
    /// Some that the call didn't get to. Calling again sends more.
    More,
    /// One that couldn't be sent now, and those behind it. A later read or write tries it again.
    Unsent,
}

/// A record or a claim, by its key: what a write builds on by the version or the step that
/// the service gave it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Built {
    Record([u8; 32]),
    Claim([u8; 32]),
}

impl Built {
    /// The record or claim `kind` writes; `None` for an operation on a list, a code or an
    /// app's own keys, which no write names a version of.
    fn written(kind: &OpKind) -> Option<Self> {
        match kind {
            OpKind::RecordPut(put) => Some(Self::Record(put.key)),
            // A key of another length names no claim, and the service refuses the entry.
            OpKind::Claim(claim) => claim.claim_key.as_slice().try_into().ok().map(Self::Claim),
            OpKind::AllowPut { .. }
            | OpKind::AllowDelete { .. }
            | OpKind::DenyPut { .. }
            | OpKind::DenyDelete { .. }
            | OpKind::InviteCodePut(_)
            | OpKind::InviteCodeDelete { .. }
            | OpKind::AppPut { .. }
            | OpKind::ReceiveKeyPut { .. }
            | OpKind::KeyBundlePut(_)
            | OpKind::CertPut { .. } => None,
        }
    }

    /// The record or claim `condition` is on; `None` for one on the service's time.
    fn of_condition(condition: &Condition) -> Option<Self> {
        match condition {
            Condition::RecordCurrent { key, .. } | Condition::RecordVersion { key, .. } => {
                Some(Self::Record(*key))
            }
            Condition::ClaimStep { claim_key, .. } => Some(Self::Claim(*claim_key)),
            Condition::ServerTimeIn { .. } => None,
        }
    }
}

#[derive(Clone)]
struct KeptIdKey(Vec<u8>);

impl std::fmt::Debug for KeptIdKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeptIdKey({} bytes)", self.0.len())
    }
}

/// An invite code registered in a batch, kept by the app once the Dispatch takes it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InviteNote {
    pub(crate) code_hash: String,
    pub(crate) code: String,
}

impl std::fmt::Debug for InviteNote {
    // The code is a bearer secret (Dispatch spec 7).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "InviteNote({})", self.code_hash)
    }
}

impl OpBatch {
    /// An empty batch.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty batch of the protocol `name`: its local writes ([`OpBatch::local`]) are
    /// that protocol's, and its duty events are for it. A batch with local writes needs a
    /// protocol: [`App::submit_batch`] refuses one without.
    pub fn for_protocol(name: &str) -> Self {
        Self {
            protocol: Some(name.to_owned()),
            ..Self::default()
        }
    }

    /// Add an operation without conditions.
    pub fn op(self, kind: OpKind) -> Self {
        self.op_if(kind, Vec::new())
    }

    /// Add an operation with its conditions, checked against the state before the batch
    /// (Dispatch wire 6.3).
    pub fn op_if(mut self, kind: OpKind, conditions: Vec<Condition>) -> Self {
        self.ops.push((conditions, kind));
        self
    }

    /// The batch deletes records whose values are in a history file, which nothing else may
    /// (Dispatch spec 10.3, 10.4).
    pub(super) fn moving_records(mut self) -> Self {
        self.moves_records = true;
        self
    }

    /// Add an operation as built elsewhere, such as by [`App::record_op`].
    pub fn entry(mut self, entry: (Vec<Condition>, OpKind)) -> Self {
        self.ops.push(entry);
        self
    }

    /// Add a condition to the last operation; nothing without one.
    pub fn when(mut self, condition: Condition) -> Self {
        if let Some((conditions, _)) = self.ops.last_mut() {
            conditions.push(condition);
        }
        self
    }

    /// Set an exclusive service-time deadline for the first transport handoff of
    /// each signed body. Queued or newly signed bytes keep the deadline. To restrict
    /// application as well, add a [`server_time_in`] condition (Dispatch wire 6.3).
    pub fn first_send_before(mut self, deadline_ms: u64) -> Self {
        self.first_send_before_ms = Some(deadline_ms);
        self
    }

    /// The deadline the app computes itself for the obligation of `claim_key`, kept with
    /// the claim's evidence once the Dispatch takes the batch (Dispatch wire 6.8).
    pub fn obligation_deadline(
        mut self,
        claim_key: [u8; 32],
        deadline: ObligationDeadline,
    ) -> Self {
        self.deadlines.push((claim_key, deadline));
        self
    }

    /// A write of the local state of the batch's protocol ([`OpBatch::for_protocol`]),
    /// committed once the Dispatch applies the batch, with what its answer settles; never if
    /// the batch is refused (`STATE.md`).
    pub fn local(mut self, write: LocalWrite) -> Self {
        self.local.push(write);
        self
    }

    /// Writes of the protocol's own local state, as [`OpBatch::local`].
    pub fn locals(mut self, writes: impl IntoIterator<Item = LocalWrite>) -> Self {
        self.local.extend(writes);
        self
    }

    /// Save the original 16-byte [`App::kept_batch`] ID at this protocol-local key in
    /// the same commit that first keeps the batch, before sending it. The key must be
    /// vacant and the batch must belong to a registered protocol. An automatic reseal
    /// after a definitive stale-epoch refusal replaces only that original ID.
    ///
    /// Call it once for each key when a batch does several things that the protocol tracks
    /// apart: the ID is saved at all of them or at none. With one key in use, the batch is
    /// refused and nothing is saved. A vacant key named twice is a usage error.
    ///
    /// The protocol owns the markers. It can remove them with applied-only
    /// [`Self::local`] writes and inspect them after an interrupted submission.
    pub fn keep_id_at(mut self, key: Vec<u8>) -> Self {
        self.kept_id_keys.push(KeptIdKey(key));
        self
    }

    /// The batch may wait behind batches kept from earlier calls. While one is kept,
    /// [`App::submit_batch`] keeps this one behind it at once, sends nothing and returns
    /// [`AppError::Kept`] around [`Refusal::KeptBatchesAhead`]. So a write the user made is
    /// saved also while the Dispatch doesn't answer. It goes in its turn, with a read or
    /// [`App::send_kept_batches`]. With nothing kept this changes nothing.
    ///
    /// Use it for a write that is still wanted whenever it goes, not for one the app makes
    /// again by itself: each try would keep one more batch. It has no effect in two cases,
    /// where the call sends the oldest kept batch first, as without it:
    ///
    /// - **The batch holds an own `attempt`.** The caller waits for the attempt's proof to
    ///   act on, so the call tries to make way for it.
    /// - **A kept batch writes a record or a claim that this one writes or has a condition
    ///   on.** Only the service gives the next version of a record (Dispatch spec 10.3), so
    ///   this batch can't build on that write yet: sent after it, it would be refused with
    ///   `409 conflict`. If any batch is still kept once the oldest was sent, the call fails
    ///   with [`AppError::Ahead`] and keeps nothing of this one, whichever batch that is.
    ///   Build it again then: on that write, if it was applied.
    ///
    /// So build the batch right before the call. One built before another call applied a kept
    /// batch it builds on is kept like any other, and refused in its turn
    /// ([`super::AppEvent::BatchRefused`]).
    pub fn may_wait(mut self) -> Self {
        self.may_wait = true;
        self
    }

    /// The batch's first try gives way to a call that waits in `calls`: the app ends the request
    /// it waits for then, as one that got no answer, and the call returns [`AppError::Kept`]
    /// around [`crate::error::TransportError::GaveWay`]. So a call behind this one gets the app
    /// at once also while the Dispatch doesn't answer. The batch goes again in its turn, the
    /// same bytes, and the Dispatch applies it once, whether or not the first try arrived.
    ///
    /// Count in `calls` only those that save their own batch at once ([`OpBatch::may_wait`]):
    /// for another, this one's answer would be given up for nothing. It has an effect only on a
    /// batch that may wait too, and none on one with an own `attempt` or a deadline for its
    /// first send ([`OpBatch::first_send_before`]).
    pub fn gives_way_to(mut self, calls: &super::WaitingCalls) -> Self {
        self.gives_way_to = Some(calls.clone());
        self
    }

    /// Whether [`OpBatch::may_wait`] counts: never for a batch with an own `attempt`.
    pub(super) fn waits(&self) -> bool {
        self.may_wait
            && !self
                .ops
                .iter()
                .any(|(_, kind)| matches!(kind, OpKind::Claim(c) if c.kind == ClaimType::Attempt))
    }

    /// What the batch builds on: the records and claims it writes or has a condition on.
    fn built_on(&self) -> BTreeSet<Built> {
        self.ops
            .iter()
            .flat_map(|(conditions, kind)| {
                conditions
                    .iter()
                    .filter_map(Built::of_condition)
                    .chain(Built::written(kind))
            })
            .collect()
    }

    /// A message signed by [`App::sign_message`], put in the outbox once the Dispatch applies
    /// the batch, with what its answer settles (Dispatch spec 8.2, 11). The batch is kept with
    /// it before it is first sent, so a crash never loses the message once the batch may
    /// have been applied; a batch refused for good queues nothing, and the caller may put
    /// the same signed message in the batch it builds again. The outbox then delivers it
    /// ([`App::flush_outbox`], [`App::flush_message`]).
    pub fn queue(mut self, message: SignedMessage) -> Self {
        self.queued.push(message);
        self
    }

    pub(crate) fn invite(mut self, code_hash: &[u8; 32], code: &str) -> Self {
        self.invites.push(InviteNote {
            code_hash: b64(code_hash),
            code: code.to_owned(),
        });
        self
    }

    /// The number of signed operations.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the batch holds no operation.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Whether it writes entries of the admission lists ([`OpKind::AllowPut`],
    /// [`OpKind::AllowDelete`]) and holds nothing else, as [`App::submit_at_once`] takes it.
    fn only_admits(&self) -> bool {
        let Self {
            first_send_before_ms: None,
            ops,
            invites,
            deadlines,
            local,
            queued,
            protocol: None,
            kept_id_keys,
            may_wait: _,
            gives_way_to: None,
            moves_records: false,
        } = self
        else {
            return false;
        };
        invites.is_empty()
            && deadlines.is_empty()
            && local.is_empty()
            && queued.is_empty()
            && kept_id_keys.is_empty()
            && ops
                .iter()
                .all(|(conditions, kind)| admits(conditions, kind))
    }

    fn check_entries(&self) -> Result<(), Refusal> {
        if self.ops.is_empty() || self.ops.len() > MAX_BATCH_ENTRIES {
            return Err(Refusal::Usage(
                "Dispatch wire 6.4: a batch has 1 to 8 entries".into(),
            ));
        }
        Ok(())
    }

    /// The operations, as a protocol's [`super::Effect`] carries them.
    pub fn into_ops(self) -> Vec<(Vec<Condition>, OpKind)> {
        self.ops
    }

    /// The operations, in order.
    pub fn ops(&self) -> &[(Vec<Condition>, OpKind)] {
        &self.ops
    }
}

/// Whether an operation writes an entry of the admission lists, on no condition.
fn admits(conditions: &[Condition], kind: &OpKind) -> bool {
    conditions.is_empty() && matches!(kind, OpKind::AllowPut { .. } | OpKind::AllowDelete { .. })
}

/// A new batch as it was kept, not sent yet.
pub(super) struct New {
    pub(super) id: [u8; 16],
    pub(super) pending: PendingBatch,
    pub(super) signed: Batch,
}

/// A batch signed and kept before it is first sent: its exact body and what its answer
/// settles. Its `Debug` shows no content.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct PendingBatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) first_send: Option<BatchFirstSend>,
    #[serde(with = "serde_b64_vec")]
    pub(crate) body: Vec<u8>,
    /// The original deletion whose publication is complete or superseded, while this
    /// signed operation still awaits its own result. Its conditions carry its exact target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) record_deletion: Option<super::records::DeleteBase>,
    pub(crate) invites: Vec<InviteNote>,
    pub(crate) deadlines: Vec<(String, ObligationDeadline)>,
    /// The protocol's local writes, qualified under its prefix
    /// ([`super::protocols::qualify`]), committed with the answer, kept in base64
    /// ([`super::state::kept_local`]).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "super::state::kept_local"
    )]
    pub(crate) local: Vec<LocalWrite>,
    /// The protocol the batch is of ([`OpBatch::for_protocol`]), whose duty events it
    /// gives; `None` for a batch of the host's own.
    pub(crate) protocol: Option<String>,
    /// The messages put in the outbox with the answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) queued: Vec<OutboxItem>,
    /// When its first send left, at a service time verified in that call
    /// ([`App::kept_stamp`]), committed before the request; `None` while it was never sent,
    /// which can't be ambiguous and so has no window yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kept_ms: Option<u64>,
    /// Its creation number among the app's kept batches, in the commit that keeps it: the
    /// order kept batches go in (`kept_order`).
    pub(crate) queued_n: u64,
    /// The `seq` of the current sequence a record replacement's first send carried the
    /// cursor to, its answer unknown: the service may hold the cursor there, so the held
    /// cursor counts it while the batch is kept, and keeps it with the cursor
    /// ([`super::state::Cursor::sent`]) if the batch ends applied or of unknown outcome,
    /// never if it is refused (Dispatch spec 8.3). `None` for a batch that carried no such
    /// move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cursor_seq: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BatchFirstSend {
    before_ms: u64,
    /// Only a request-body-bound service answer proves a timely handoff after reload.
    confirmed_body: Option<[u8; 32]>,
}

impl PendingBatch {
    /// [`OpBatch::only_admits`] for a kept batch.
    fn only_admits(&self) -> bool {
        let Self {
            first_send: None,
            body,
            record_deletion: None,
            invites,
            deadlines,
            local,
            protocol: None,
            queued,
            kept_ms: _,
            queued_n: _,
            cursor_seq: None,
        } = self
        else {
            return false;
        };
        invites.is_empty()
            && deadlines.is_empty()
            && local.is_empty()
            && queued.is_empty()
            && Batch::from_body(body.clone()).is_ok_and(|batch| {
                let mut ops = batch.ops().iter().map(|op| op.body());
                ops.all(|op| admits(&op.conditions, &op.kind))
            })
    }

    /// A new wire ID and a new first send, retaining the original order, conditions
    /// of the first send and everything its answer will settle (Dispatch spec 12.5).
    pub(super) fn signed_again(mut self, signed: &Batch) -> Result<(Self, [u8; 16]), AppError> {
        let wire_batch_id = signed
            .id()
            .ok_or_else(|| AppError::InvalidData("a batch of operations has an ID".into()))?;
        self.body = signed.body().to_vec();
        self.kept_ms = None;
        Ok((self, wire_batch_id))
    }
}

/// Device-clock wait window for resending kept batches after a `retry_after` answer
/// (`App::resume_batches_before_feed`). Held on the heap only while active so `App` stays
/// compact on the stack.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct KeptBatchWait(Option<Box<KeptWait>>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeptWait {
    from_ms: u64,
    until_ms: u64,
    code: String,
}

impl KeptBatchWait {
    /// The answer code whose wait for kept batches still lasts at `now`.
    pub(super) fn code(&self, now: u64) -> Option<&str> {
        let wait = self.0.as_deref()?;
        (wait.from_ms <= now && now < wait.until_ms).then_some(wait.code.as_str())
    }

    /// Device-clock deadline of any recorded kept-batch wait.
    pub(super) fn until(&self) -> Option<u64> {
        self.0.as_deref().map(|wait| wait.until_ms)
    }

    /// Record a kept-batch `retry_after` wait at `now`, keeping any longer wait that already
    /// lasts.
    pub(super) fn note(&mut self, error: &AppError, now: u64) {
        let Some(wait) = error.asked_wait(now) else {
            return;
        };
        if let Some(held) = self.0.as_deref()
            && held.from_ms <= now
            && wait.end < held.until_ms
        {
            return;
        }
        let code = error.waited_code().unwrap_or_default().to_owned();
        self.0 = Some(Box::new(KeptWait {
            from_ms: wait.start,
            until_ms: wait.end,
            code,
        }));
    }

    /// Clear any recorded kept-batch wait window on leave.
    pub(super) fn clear(&mut self) {
        self.0 = None;
    }

    #[cfg(test)]
    pub(super) fn shift_ms(&mut self, delta_ms: u64) {
        if let Some(wait) = self.0.as_deref_mut() {
            wait.from_ms = wait.from_ms.saturating_add(delta_ms);
            wait.until_ms = wait.until_ms.saturating_add(delta_ms);
        }
    }
}

impl std::fmt::Debug for PendingBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PendingBatch({} body bytes)", self.body.len())
    }
}

/// Narrow read-only context needed to drop or refuse a kept batch without borrowing [`App`].
#[derive(Clone, Copy)]
pub(super) struct KeptDropContext<'a> {
    pub(super) meta: &'a Meta,
    pub(super) cert: &'a AppCert,
    pub(super) protocols: &'a ProtocolSet,
    pub(super) recovery_from: Option<u64>,
    pub(super) clock: &'a dyn Clock,
}

/// The protocols a kept batch's duty events are for: its protocol, or every protocol for a
/// batch of the host's own.
pub(super) fn batch_owners(protocols: &ProtocolSet, pending: &PendingBatch) -> Vec<String> {
    match &pending.protocol {
        Some(name) => vec![name.clone()],
        None => protocols.names(),
    }
}

/// Stage dropping a kept batch (unsent or uncertain), clearing its holds, recording its end,
/// and staging its `KeptBatchDropped` and `AttemptDropped` duties into `tx` (Dispatch spec
/// 12.5 "Kept batches", 12.6 step 5).
#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_kept_batch_dropped(
    reader: &Reader,
    ctx: KeptDropContext<'_>,
    duty: (u64, DutyEpoch),
    cursor: &mut Cursor,
    id: &[u8; 16],
    pending: &PendingBatch,
    batch: &Batch,
    tx: &mut Tx,
) -> Result<(), AppError> {
    stage_end_dropped_holds(reader, ctx.meta, ctx.cert, id, pending, tx).await?;
    let reason = if pending.kept_ms.is_some() {
        KeptBatchDrop::Uncertain
    } else {
        KeptBatchDrop::Unsent
    };
    stage_end_kept_batch(
        cursor,
        ctx.recovery_from,
        ctx.clock.now_ms(),
        id,
        pending,
        Ended::Dropped(reason),
        tx,
    )?;
    let to = batch_owners(ctx.protocols, pending);
    tx.stage_duty(
        duty.0,
        duty.1,
        to.clone(),
        Duty::KeptBatchDropped { batch_id: *id },
    )?;
    super::provider::stage_attempts_dropped(batch, duty.0, duty.1, &to, tx)
}

/// Stage and commit dropping a kept batch through `writer`.
pub(super) async fn commit_kept_drop(
    ctx: KeptDropContext<'_>,
    cursor: &mut Cursor,
    id: &[u8; 16],
    pending: &PendingBatch,
    batch: &Batch,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let reader = writer.reader();
    let mut tx = writer.tx();
    stage_kept_batch_dropped(
        &reader,
        ctx,
        (writer.next_duty(), writer.duty_epoch()),
        cursor,
        id,
        pending,
        batch,
        &mut tx,
    )
    .await?;
    writer.commit(tx).await
}

/// Drop a kept batch refused for good at or after its batch ID lookup, clearing its holds,
/// recording its end, and optionally staging [`Duty::BatchRefused`] in the same commit.
pub(super) async fn commit_kept_batch_refused(
    ctx: KeptDropContext<'_>,
    cursor: &mut Cursor,
    id: &[u8; 16],
    pending: &PendingBatch,
    code: ErrorCode,
    notify: bool,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let reader = writer.reader();
    let mut tx = writer.tx();
    let code = code.as_str().to_owned();
    stage_end_dropped_holds(&reader, ctx.meta, ctx.cert, id, pending, &mut tx).await?;
    stage_end_kept_batch(
        cursor,
        ctx.recovery_from,
        ctx.clock.now_ms(),
        id,
        pending,
        Ended::Dropped(KeptBatchDrop::Refused { code: code.clone() }),
        &mut tx,
    )?;
    if notify {
        let to = batch_owners(ctx.protocols, pending);
        tx.stage_duty(
            writer.next_duty(),
            writer.duty_epoch(),
            to,
            Duty::BatchRefused {
                batch_id: *id,
                code,
            },
        )?;
    }
    writer.commit(tx).await
}

impl App {
    /// Split-borrow into `(KeptDropContext, &mut Cursor, CommitWriter)` for kept-batch drop
    /// and refusal commits.
    fn kept_drop_parts(&mut self) -> (KeptDropContext<'_>, &mut Cursor, CommitWriter<'_>) {
        let state = &mut *self.state;
        let epoch = state.feed_epoch();
        let ctx = KeptDropContext {
            meta: &state.meta,
            cert: &state.cert,
            protocols: &self.protocols,
            recovery_from: state.own_doc.body().recovery_from,
            clock: self.env.clock.as_ref(),
        };
        let writer = self
            .session
            .writer(state.commit.meta(epoch), &mut self.events, None);
        (ctx, &mut state.cursor, writer)
    }

    /// Sign, save and submit `batch` after earlier saved batches.
    ///
    /// - [`AppError::Kept`] means this call's batch is saved, possibly still unsent. Keep
    ///   its local ID, call [`App::receive`] and follow the outcome with [`App::kept_batch`].
    ///   A replacement could apply the work twice.
    /// - [`AppError::Ahead`] means an earlier batch blocked this call before the new batch
    ///   was signed, saved or sent. Call [`App::receive`] to settle the earlier batch,
    ///   then decide whether the new write is still needed. A write the user made can wait
    ///   behind the earlier batch instead ([`OpBatch::may_wait`]).
    /// - A bare store error can leave the outcome of a commit unknown. Reopen or inspect
    ///   the store before issuing the work again.
    ///
    /// On success the Dispatch applied the batch and the app committed its outcome. A
    /// deferred cursor move travels with the batch if there is room (Dispatch spec 8.2).
    /// Carry out an own `attempt` only after its proof passes the checks in
    /// [`App::check_attempt`] (Dispatch wire 6.5, 6.8). If a bound proof shows another state,
    /// the batch is already applied and committed. The app returns [`AppError::InvalidData`]
    /// and makes a best-effort, step-conditional `failed` write. A proof stamped at or
    /// after the deadline raises a rollback alarm.
    ///
    /// # Errors
    ///
    /// The batch needs 1 to 8 entries and its local writes must fit
    /// [`super::MAX_STEP_LOCAL_BYTES`]. Violations return [`Refusal::Usage`] before this
    /// batch is signed or saved. [`Refusal::Stopped`], [`Refusal::Left`], a restriction on
    /// attempts ([`App::may_attempt`]), or [`Refusal::NotNow`] while provider-loss evidence
    /// awaits upload can also prevent submission. If saving the batch would exceed
    /// [`MAX_KEPT_BATCHES_BYTES`], [`Refusal::NotNow`] leaves it unsaved and unsent.
    /// Retry after earlier batches settle.
    ///
    /// A lasting Dispatch refusal such as `409 conflict` drops the batch and returns the
    /// refusal, including `current` on conflict. So does a full limit, `429 quota_exceeded`,
    /// whose `current` names it as `limit`: free room and build the batch again, or give it
    /// up. After saving, a network failure, `429 rate_limited`, `503`, an unverifiable
    /// answer, a caller refusal before first send, an alarm or a failed commit can leave the
    /// batch pending. [`AppError::Kept`] includes its cause.
    ///
    /// # Queue order and retries
    ///
    /// The client retries one earlier batch per write, or a few that only change the admission
    /// lists ([`KEPT_RESENDS_PER_WRITE`]).
    /// If more remain, it saves this one unsent and returns [`AppError::Kept`] around
    /// [`Refusal::KeptBatchesAhead`], with the oldest batch's ID and any first-send stamp.
    /// If the earlier resend returns `410 moved`, it likewise
    /// queues this one and wraps that refusal. Other network or Dispatch failures that leave
    /// the earlier batch pending return [`AppError::Ahead`].
    ///
    /// A batch that may wait ([`OpBatch::may_wait`]) is saved behind the earlier ones at
    /// once, without a retry of any, and the call returns [`AppError::Kept`] around
    /// [`Refusal::KeptBatchesAhead`]. If it builds on a record or claim that an earlier
    /// batch writes, it is never saved behind that one: the call retries the oldest as any
    /// write does, and returns [`AppError::Ahead`] while such a batch is left.
    ///
    /// Reads retry saved bytes in order before the feed. A sent batch past its answer window
    /// (30 days less an hour from its first-send stamp, [`super::KEPT_BATCH_ANSWER_MS`])
    /// cannot be retried. The client drops and reports it unless shared evidence settles it.
    /// Claim, record and admission writes follow this order.
    /// The step-conditional `failed` write for a refused attempt can go first.
    ///
    /// # Request deadlines
    ///
    /// Most writes submit one batch. A write may first read the service time with an empty
    /// feed page, then resubmit an earlier batch. A first send can use a service time
    /// from the current key up to a day old. Its stamp is the earlier of the device
    /// clock and the highest verified time for that service key. If the clocks already
    /// put a saved batch past its answer window, the client skips the retry. Otherwise,
    /// it checks fresh service time before retrying the batch. Each HTTP send has its own
    /// deadline ([`crate::transport::HttpConfig`]). The time read and
    /// unconditional list updates use the ordinary timeout, which scales with request size.
    /// Batches that can return claim proofs, signed records, shared record views or claim
    /// views use the bulk timeout, including on retry.
    ///
    /// A verified `401 stale_timestamp` permits one retry with the corrected time.
    ///
    /// # Resealing record writes
    ///
    /// A kept batch can be signed again after a move and `409 stale_generation`. If the Dispatch
    /// refuses this call's record writes with `409 stale_epoch`, the app fetches its newer
    /// `identity.json` and key bundle, reseals the same values under the new data epoch,
    /// and submits once under a new batch ID. Conditions and expected versions carry over.
    /// If the newer document or original sealing key is unavailable, the caller gets
    /// `409 stale_epoch` and can rebuild with [`App::record_op`]. A missing read-scope key
    /// at the new epoch returns [`Refusal::NotNow`].
    pub async fn submit_batch(&mut self, batch: OpBatch) -> Result<Submitted, AppError> {
        Box::pin(async move { Ok(self.submit_checked(batch, false).await?.0) }).await
    }

    /// [`App::submit_batch`], with the claim view each own `attempt`'s proof shows, in the
    /// batch's order.
    ///
    /// `again` for a further try within one call ([`App::update_record`]): the service time
    /// the first try took still counts, and no kept batch is sent again, so the call reads
    /// the service time at most once and sends kept batches again for one write only
    /// ([`KEPT_RESENDS_PER_WRITE`]). With batches kept, this one is kept behind them.
    pub(crate) async fn submit_checked(
        &mut self,
        batch: OpBatch,
        again: bool,
    ) -> Result<(Submitted, Vec<ClaimView>), AppError> {
        self.ready_local_for_write(again).await?;
        self.refuse_when_stopped()?;
        self.may_write_own()?;
        refuse_lifecycle_ops(batch.ops.iter().map(|(_, kind)| kind))?;
        let reader = self.reader();
        super::send::build_outbox_items(
            &reader,
            &self.state.meta,
            &self.state.cert,
            self.env.clock.as_ref(),
            &batch.queued,
        )
        .await?;
        refuse_before_upload(&reader, None).await?;
        // One that may wait is kept behind the batches from earlier calls at once, but not
        // behind one it would have to build on ([`OpBatch::may_wait`]).
        let may_wait = batch.waits();
        let outdated =
            may_wait && builds_on_kept(&reader, &self.state.meta, &self.state.cert, &batch).await?;
        let waits = may_wait && !outdated;
        let behind = self.kept_go_first(again || waits).await?;
        // It was built before the write it would have to build on, also when that one has just
        // been applied: kept behind the others, it would be refused in its turn.
        if outdated
            && let Some(error) = &behind
            && let Some(ahead) =
                read_kept_ahead(&reader, &self.state.meta, &self.state.cert).await?
        {
            return Err(AppError::Ahead {
                ahead,
                error: Box::new(error.clone()),
            });
        }
        let attempts: Vec<(usize, ClaimEntry)> = batch
            .ops
            .iter()
            .enumerate()
            .filter_map(|(index, (_, kind))| match kind {
                OpKind::Claim(c) if c.kind == ClaimType::Attempt => {
                    c.check().ok().map(|entry| (index, entry))
                }
                _ => None,
            })
            .collect();
        if !attempts.is_empty() {
            self.may_attempt(false)?;
        }
        // A batch with sealed record writes is kept unsigned too, to be sealed again after
        // `409 stale_epoch` (below).
        let unsigned = batch
            .ops
            .iter()
            .any(|(_, kind)| matches!(kind, OpKind::RecordPut(_)))
            .then(|| batch.clone());
        let submitted = match (self.submit_new_behind(batch, behind, None).await, unsigned) {
            (Ok(submitted), _) => submitted,
            (Err(stale), Some(unsigned)) if stale.code() == Some(ErrorCode::StaleEpoch) => {
                self.submit_resealed(unsigned, stale).await?
            }
            (Err(error), _) => return Err(error),
        };
        let mut views = Vec::new();
        let mut refused = Vec::new();
        for (index, entry) in &attempts {
            let proof = submitted.proofs.get(*index).ok_or_else(|| {
                AppError::InvalidData(
                    "Dispatch wire 6.5: an attempt answered without its proof".into(),
                )
            })?;
            match self.check_own_attempt(entry, proof).await? {
                Ok(view) => views.push(view),
                Err(reason) => refused.push(reason),
            }
        }
        if let Some(reason) = refused.first() {
            return Err(AppError::InvalidData(format!(
                "the attempt's proof shows another state; written failed: {reason}"
            )));
        }
        Ok((submitted, views))
    }

    /// Before the first send of new batches, the batches kept from earlier calls go: as many as go
    /// before a write ([`KEPT_RESENDS_PER_WRITE`]), or none for new batches that wait behind them
    /// (`waits`). Returns why the new ones are kept unsent behind those left, `None` where none is
    /// left and they go now.
    ///
    /// # Errors
    ///
    /// Why nothing of the new batches is to be kept, such as [`AppError::Ahead`].
    pub(super) async fn kept_go_first(
        &mut self,
        waits: bool,
    ) -> Result<Option<AppError>, AppError> {
        let reader = self.reader();
        if waits {
            return Ok(read_kept_ahead(&reader, &self.state.meta, &self.state.cert)
                .await?
                .map(|ahead| AppError::Refused(Refusal::KeptBatchesAhead(ahead))));
        }
        let resent = self.resume_kept(KEPT_RESENDS_PER_WRITE, None).await;
        let (meta, cert) = (&self.state.meta, &self.state.cert);
        Ok(match resent {
            Ok(false) => None,
            Ok(true) => read_kept_ahead(&reader, meta, cert)
                .await?
                .map(|a| AppError::Refused(Refusal::KeptBatchesAhead(a))),
            // A frozen account takes no write, but the app queues its writes for the next
            // service (Dispatch spec 12.5 step 2): the new batch is kept too, unsent behind
            // the kept batch the freeze refused, and the call reports that `410 moved`. Sent
            // now, it would overtake that batch should the freeze be called off meanwhile.
            Err(
                error @ AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Moved,
                    ..
                }),
            ) => read_kept_ahead(&reader, meta, cert).await?.map(|_| error),
            Err(error @ (AppError::Transport(_) | AppError::Dispatch(_))) => {
                return Err(match read_kept_ahead(&reader, meta, cert).await? {
                    Some(ahead) => AppError::Ahead {
                        ahead,
                        error: Box::new(error),
                    },
                    None => error,
                });
            }
            Err(AppError::ExpiredUnsent) => {
                return Err(crate::error::TransportError::FirstSendExpired.into());
            }
            Err(error) => return Err(error),
        })
    }

    /// Sign each of `batches` for [`App::submit_at_once`] and write them all to one transaction,
    /// kept in their order. None of them moves the feed cursor.
    pub(super) async fn stage_new(
        &mut self,
        batches: Vec<OpBatch>,
    ) -> Result<(Vec<New>, Tx), AppError> {
        let mut tx = self.tx()?;
        let (mut kept, next) = read_kept_room(&self.reader(), &tx).await?;
        let mut new = Vec::with_capacity(batches.len());
        for (n, batch) in (0..).zip(batches) {
            let signed = self.sign_ops(batch.ops, None)?;
            let id = signed
                .id()
                .ok_or_else(|| AppError::InvalidData("a batch of operations has an ID".into()))?;
            let pending = PendingBatch {
                body: signed.body().to_vec(),
                queued_n: next.saturating_add(n),
                ..PendingBatch::default()
            };
            stage_signed_batch(&id, &pending, &signed, &mut kept, &mut tx)?;
            new.push(New {
                id,
                pending,
                signed,
            });
        }
        Ok((new, tx))
    }

    /// Whether a batch from an earlier call is still kept. Its answer isn't known, so what the
    /// lists or a record show now may not be what it leaves.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn keeps_batches(&self) -> Result<bool, AppError> {
        let kept = read_kept_batches(&self.reader(), &self.state.meta, &self.state.cert).await?;
        Ok(!kept.is_empty())
    }

    /// The checks of an own `attempt` the protocol sent another way (Dispatch wire 6.5
    /// "Binding", 6.8 "Deadline"), from the exact bytes of the signed operation and of its
    /// transition proof ([`SignedOp::signed`], [`TransitionProof::signed`]). The operation
    /// verifies with the app's own key; the proof verifies with the service key of the
    /// operation's generation and binds the operation; and it is of the generation the own
    /// `identity.json` names, stamped before the attempt's deadline, showing the app's own
    /// open attempt. Only then may the protocol carry the attempt out.
    /// [`App::submit_batch`] and [`App::write_claim`] give these checks to their own
    /// attempts.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`] for a stopped or departed app, with nothing
    /// checked or written; [`Refusal::Usage`] for an operation that isn't an own `attempt`
    /// signed by the app's key; [`AppError::InvalidData`] for a proof that doesn't verify with the service key or
    /// doesn't bind the operation, with nothing changed; once it binds, a rollback for a
    /// proof stamped at or after the deadline, and [`AppError::InvalidData`] for one that
    /// shows another state, after which the attempt is written `failed`.
    pub async fn check_attempt(
        &mut self,
        op: &SignedDoc,
        proof: &SignedDoc,
    ) -> Result<ClaimView, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let identity = self.state.meta.identity;
            let app_id = self.state.meta.app_id;
            let op = SignedOp::verify(
                op,
                &self.state.keys.signing_public(),
                &identity,
                Some(&app_id),
            )
            .map_err(|_| {
                Refusal::Usage("Dispatch wire 6.1: the operation isn't the app's own".into())
            })?;
            let entry = match &op.body().kind {
                OpKind::Claim(fields) => fields.check().ok(),
                _ => None,
            }
            .filter(|entry| matches!(entry.kind, EntryKind::Attempt { .. }))
            .ok_or_else(|| Refusal::Usage("only an attempt's proof is checked so".into()))?;
            let unbound = || {
                AppError::InvalidData(
                    "Dispatch wire 6.5: the proof isn't the service's proof of the operation"
                        .into(),
                )
            };
            let service_key = self
                .service_key_of(op.body().generation)
                .await?
                .ok_or_else(unbound)?;
            let proof =
                TransitionProof::verify(proof, &service_key, &identity).map_err(|_| unbound())?;
            proof.check_binds(&op).map_err(|_| unbound())?;
            match self.check_own_attempt(&entry, &proof).await? {
                Ok(view) => Ok(view),
                Err(reason) => Err(AppError::InvalidData(format!(
                    "the attempt's proof shows another state; written failed: {reason}"
                ))),
            }
        })
        .await
    }

    /// Sign `batch` once, keep it, send it and commit its outcome, without sending the
    /// batches kept from earlier calls first.
    pub(crate) async fn submit_new(&mut self, batch: OpBatch) -> Result<Submitted, AppError> {
        self.submit_new_behind(batch, None, None).await
    }

    /// [`App::submit_new`], keeping the batch unsent when batches kept from earlier calls
    /// are ahead of it: `behind` is then the error the call returns around the kept batch
    /// ([`Refusal::KeptBatchesAhead`], or the `410 moved` the oldest kept batch got).
    async fn submit_new_behind(
        &mut self,
        batch: OpBatch,
        behind: Option<AppError>,
        replace: Option<[u8; 16]>,
    ) -> Result<Submitted, AppError> {
        self.may_write_own()?;
        batch.check_entries()?;
        // Dropped with this call: nothing that comes after it gives way.
        let gives_way = batch
            .gives_way_to
            .clone()
            .filter(|_| batch.waits() && batch.first_send_before_ms.is_none())
            .map(std::sync::Arc::new);
        // Local writes over the bound are refused at hand-over, before anything is signed
        // or kept (`Protocol`, "Limits a receive step plans for").
        let reader = self.reader();
        let markers = kept_id_markers(&reader, &self.protocols, &batch, replace).await?;
        let marker_bytes = markers.iter().fold(0usize, |bytes, key| {
            bytes
                .saturating_add(key.len())
                .saturating_add(16 + LOCAL_WRITE_OVERHEAD_BYTES)
        });
        if local_writes_bytes(&batch.local).saturating_add(marker_bytes) > MAX_STEP_LOCAL_BYTES {
            return Err(Refusal::Usage(format!(
                "a batch's local writes are at most {MAX_STEP_LOCAL_BYTES} bytes"
            ))
            .into());
        }
        // The certificate can have changed since the value was sealed. Check the record
        // rules and the current grant before signing (Dispatch wire 6.2).
        for (_, kind) in &batch.ops {
            if let OpKind::RecordPut(put) = kind {
                pubky_dispatch_core::ops::check_permanent(put, self.state.meta.generation)
                    .map_err(|refused| Refusal::Usage(refused.reason))?;
                if put.value_sealed.looks_like_delete()
                    && !batch.moves_records
                    && let Some(collection) = self.records().collection_of(put)
                {
                    self.protocols.check_delete(&collection)?;
                }
                if !put.allows_writer(&self.state.cert) {
                    return Err(Refusal::Usage(
                        "Dispatch wire 6.2: the certificate lacks authority for this record write"
                            .into(),
                    )
                    .into());
                }
            }
        }
        // Local writes are a protocol's, under its prefix: a batch carrying some names its
        // registered protocol.
        let local = match &batch.protocol {
            Some(name) if self.protocols.contains(name) => {
                // A protocol's batch writes only that protocol's own records (Dispatch spec
                // 3.3): one of another registered protocol is refused before anything is
                // signed or kept.
                for (_, kind) in &batch.ops {
                    if let OpKind::RecordPut(put) = kind
                        && let Some(owner) = self.records().foreign_put(name, put)
                    {
                        return Err(Refusal::Usage(format!(
                            "Dispatch spec 3.3: a batch of `{name}` writes a record of protocol `{owner}`"
                        ))
                        .into());
                    }
                }
                super::protocols::qualify(name, batch.local)
            }
            Some(name) => {
                return Err(Refusal::Usage(format!("no protocol `{name}` is registered")).into());
            }
            None if batch.local.is_empty() => Vec::new(),
            None => {
                return Err(Refusal::Usage(
                    "a batch with local writes names its protocol (`OpBatch::for_protocol`)".into(),
                )
                .into());
            }
        };
        let carry = (batch.ops.len() < MAX_BATCH_ENTRIES)
            .then_some(self.state.cursor.seq)
            .filter(|_| self.state.cursor.deferred_since_ms.is_some());
        let queued = super::send::build_outbox_items(
            &reader,
            &self.state.meta,
            &self.state.cert,
            self.env.clock.as_ref(),
            &batch.queued,
        )
        .await?;
        let signed = self.sign_ops(batch.ops, carry)?;
        let id = signed
            .id()
            .ok_or_else(|| AppError::InvalidData("a batch of operations has an ID".into()))?;
        let mut pending = PendingBatch {
            first_send: batch.first_send_before_ms.map(|before_ms| BatchFirstSend {
                before_ms,
                confirmed_body: None,
            }),
            body: signed.body().to_vec(),
            record_deletion: None,
            cursor_seq: None,
            invites: batch.invites,
            deadlines: batch
                .deadlines
                .iter()
                .map(|(claim_key, deadline)| (b64(claim_key), *deadline))
                .collect(),
            local,
            protocol: batch.protocol,
            queued,
            // Stamped at its first send ([`App::run_pending`]): kept now, it goes out with
            // the next call that writes when this one can't reach the service.
            kept_ms: None,
            queued_n: 0,
        };
        let mut tx = self.tx()?;
        stage_kept_batch(&reader, &id, &mut pending, &signed, &mut tx).await?;
        for key in markers {
            tx.local(&[LocalWrite::Put {
                key,
                value: id.to_vec(),
            }])?;
        }
        if let Some(error) = behind {
            // Kept behind the batches from earlier calls: it goes after them, by the reads
            // and writes that send them again.
            self.commit(tx).await?;
            return Err(AppError::Kept {
                batch_id: id,
                error: Box::new(error),
            });
        }
        // From the commit that keeps it, a failure that leaves the batch kept says so, so
        // the caller can tell its own batch kept from an earlier one that couldn't be sent:
        // a commit answered `StoreError::Unknown` may have kept it too.
        let result = match self.commit(tx).await {
            // The batch is saved, which is all that a call that waits already needs of it.
            Ok(()) if gives_way.as_ref().is_some_and(|calls| calls.any()) => {
                Err(crate::error::TransportError::GaveWay.into())
            }
            Ok(()) => {
                // A new write runs to its end, with the requests that go before its own, unless
                // its caller lets its first try give way.
                let client = &self.client;
                let _to_its_end = gives_way.is_none().then(|| client.to_its_end());
                let _gives_way = gives_way
                    .as_ref()
                    .map(|calls| client.give_way_to(std::sync::Arc::downgrade(calls)));
                self.run_pending(&id, &pending, &signed, false).await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(submitted) => Ok(submitted),
            Err(error) => Err(kept_or_dropped(&reader, id, error).await),
        }
    }

    /// After `409 stale_epoch` on `batch` (Dispatch spec 3.5, 6.4): the Dispatch refused it for
    /// good, and nothing of it is kept. The app takes the newer own `identity.json` and its
    /// key bundle, seals each record write again at the new data epoch, and signs and sends
    /// the batch once more, under a new batch ID. Sealing again changes only the ciphertext:
    /// each value is the one the caller built, opened with the app's key of the epoch it was
    /// sealed at, and the record key, policy, expected version and conditions stay as they
    /// were, so the Dispatch still applies the batch only on the state it was built on.
    ///
    /// Returns `stale`, the Dispatch's refusal, when nothing can be sealed again: the newer
    /// document isn't on the Homeserver yet (the data epoch didn't change), a record write
    /// was sealed under a key the app doesn't hold, or reading the newer document or key
    /// bundle failed. The caller then builds the batch again, as for any refusal for good.
    pub(super) async fn submit_resealed(
        &mut self,
        batch: OpBatch,
        stale: AppError,
    ) -> Result<Submitted, AppError> {
        // Every marker names the refused try, or none is replaced and nothing is sent.
        let mut replace = None;
        if let Some(name) = &batch.protocol {
            for key in &batch.kept_id_keys {
                let Some(id) = self
                    .protocol_get(name, &key.0)
                    .await?
                    .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                else {
                    return Err(stale);
                };
                if replace.is_some_and(|other| other != id) {
                    return Err(stale);
                }
                replace = Some(id);
            }
        }
        if let Some(id) = replace
            && !matches!(self.kept_batch(id).await?, Some(super::KeptBatchStatus::Dropped {
                reason: KeptBatchDrop::Refused { code }, ..
            }) if code == ErrorCode::StaleEpoch.as_str())
        {
            return Err(stale);
        }
        // The refused try has begun the write, so these reads belong to it.
        let to_its_end = self.client.to_its_end();
        let refreshed = match self.refresh_identity().await {
            Ok(_) => self.fetch_key_bundle().await,
            Err(error) => Err(error),
        };
        drop(to_its_end);
        match refreshed {
            Ok(()) => {}
            Err(error @ AppError::Alarm(_)) => return Err(error),
            Err(_) => return Err(stale),
        }
        match reseal_batch(
            batch,
            self.state.meta.identity,
            self.state.own_doc.data_epoch(),
            &self.state.scope_keys,
        )? {
            Some(resealed) => match self.submit_new_behind(resealed, None, replace).await {
                Err(AppError::ExpiredUnsent) => Err(stale),
                result => result,
            },
            None => Err(stale),
        }
    }

    /// Send the batches kept from earlier calls again, oldest first, and commit their answers,
    /// without a try of any message: nothing goes to another identity's Homeserver or
    /// Dispatch, so the call waits for no counterparty. For an app that acts next on what
    /// those batches settle, such as a claim it is about to read. A message a batch queues
    /// once applied waits in the outbox for [`App::flush_outbox`].
    ///
    /// At most [`KEPT_RESENDS_PER_READ`] batches go in one call, as in a read of the feed,
    /// and none starts past the call's time budget. A batch that can't be sent now stays
    /// kept, with those behind it, and doesn't fail the call, as in a flush. None goes while
    /// the Dispatch's `retry_after` for an earlier one lasts (Dispatch wire 7.6).
    ///
    /// Returns what is left ([`KeptBatchesLeft`]).
    ///
    /// # Errors
    ///
    /// A store failure, an alarm, or [`crate::error::TransportError::GaveWay`] for a call that
    /// ended it ([`App::reads_give_way_to`]).
    pub async fn send_kept_batches(&mut self) -> Result<KeptBatchesLeft, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let reader = self.reader();
            if self.kept_wait.code(self.now()).is_some()
                && !read_kept_batches(&reader, &self.state.meta, &self.state.cert)
                    .await?
                    .is_empty()
            {
                return Ok(KeptBatchesLeft::Unsent);
            }
            let budget = self.begin_budget();
            match self.resume_kept(KEPT_RESENDS_PER_READ, Some(&budget)).await {
                Err(error) if super::send::is_local(&error) => Err(error),
                Ok(true) => Ok(KeptBatchesLeft::More),
                Ok(false)
                    if read_kept_batches(&reader, &self.state.meta, &self.state.cert)
                        .await?
                        .is_empty() =>
                {
                    Ok(KeptBatchesLeft::Nothing)
                }
                Ok(false) | Err(_) => Ok(KeptBatchesLeft::Unsent),
            }
        })
        .await
    }

    /// Send the batches kept from earlier calls, oldest first, and commit their answers: in
    /// the order the calls kept them, whether sent before or not (`kept_order`). One
    /// refused for good is dropped and reported ([`AppEvent::BatchRefused`]); any other
    /// failure stops here, the batch still kept, and is the caller's error, so later writes
    /// don't overtake it. Nothing is sent while the evidence of a provider loss
    /// isn't uploaded yet. A batch never sent that holds an `attempt` is a new attempt, so
    /// it goes only while the app may attempt ([`App::may_attempt`]), as the call that kept
    /// it checked; otherwise, in reconcile mode begun since (Dispatch spec 8.3, 12.4), it is
    /// dropped unsent, never applied, and reported with its attempts
    /// ([`AppEvent::KeptBatchDropped`]).
    pub(crate) async fn resume_batches(&mut self) -> Result<(), AppError> {
        self.resume_kept(usize::MAX, None).await.map(|_| ())
    }

    /// [`App::resume_batches`], for at most `limit` kept batches, or for the oldest that only change
    /// the admission lists ([`KEPT_RESENDS_PER_WRITE`]): returns whether more are kept that this
    /// call didn't reach, left for the next one in the same order.
    pub(crate) async fn resume_kept(
        &mut self,
        limit: usize,
        budget: Option<&super::CallBudget>,
    ) -> Result<bool, AppError> {
        Box::pin(async move {
            let reader = self.reader();
            match refuse_before_upload(&reader, None).await {
                Err(AppError::Refused(_)) => return Ok(false),
                checked => checked?,
            }
            let kept = read_kept_in_order(&reader, &self.state.meta, &self.state.cert).await?;
            let oldest = kept.iter().take(KEPT_RESENDS_PER_READ);
            let only_admit = oldest.take_while(|(_, pending)| pending.only_admits());
            let limit = limit.max(only_admit.count());
            let mut left = kept.len() > limit;
            for (index, (id, pending)) in kept.into_iter().take(limit).enumerate() {
                // Past the call's time budget no further batch is sent: those left go at the
                // next call, in the same order.
                if index > 0 && budget.is_some_and(|budget| self.spent(budget)) {
                    left = true;
                    break;
                }
                let batch = strip_stale_cursor(
                    Batch::from_body(pending.body.clone())?,
                    self.state.meta.generation,
                    self.state.cursor.at_service,
                )?;
                // It is kept whatever becomes of this try, so a call that still reads needn't wait
                // for its answer ([`App::reads_give_way_to`]), nor begin it.
                let _gives_way = self.client.give_way_as_reads();
                if self.client.call_waits() {
                    return Err(crate::error::TransportError::GaveWay.into());
                }
                // Never sent, as its record shows: no answer of it can be ambiguous, so it has
                // no window, and goes out as a first send would, an attempt in it only while the
                // app may attempt (Dispatch spec 12.4).
                if pending.kept_ms.is_none() {
                    if !super::provider::attempts_in(&batch).is_empty()
                        && self.may_attempt(false).is_err()
                    {
                        let (ctx, cursor, mut writer) = self.kept_drop_parts();
                        commit_kept_drop(ctx, cursor, &id, &pending, &batch, &mut writer).await?;
                        continue;
                    }
                    match self.send_unsent(&id, &pending, &batch).await {
                        Ok(()) | Err(AppError::ExpiredUnsent) => {}
                        Err(error) => return Err(error),
                    }
                    continue;
                }
                // Past the window no answer tells whether it was applied, at any generation: it
                // isn't sent again, and goes, reported with its attempts (Dispatch wire 6.4 step
                // 5, Dispatch spec 12.5 "Kept batches"). Past it by the clocks at hand is past it;
                // only a "still inside" needs a fresh service time, taken again before each
                // batch, should the sends before it have taken long.
                let mut past = !self.answer_decides(pending.kept_ms);
                if !past {
                    self.fresh_service_time().await?;
                    past = !self.answer_decides(pending.kept_ms);
                }
                if past {
                    if pending.first_send.is_some()
                        && Box::pin(self.settle_from_shared_evidence(&id, &pending, &batch)).await?
                    {
                        continue;
                    }
                    let (ctx, cursor, mut writer) = self.kept_drop_parts();
                    commit_kept_drop(ctx, cursor, &id, &pending, &batch, &mut writer).await?;
                    continue;
                }
                let result = if super::batch_generation(&batch)
                    .is_some_and(|g| g < self.state.meta.generation)
                {
                    self.resend_earlier(&id, &pending, &batch).await
                } else {
                    match self.run_pending(&id, &pending, &batch, true).await {
                        Ok(submitted) => self.check_attempts_of(&batch, &submitted).await,
                        Err(error) if refused_before_lookup(&error) => {
                            self.kept_refused_before_lookup(&id, &pending, &batch, error)
                                .await
                        }
                        Err(error) => match refused_for_good(&error) {
                            Some(code) => {
                                let (ctx, cursor, mut writer) = self.kept_drop_parts();
                                commit_kept_batch_refused(
                                    ctx,
                                    cursor,
                                    &id,
                                    &pending,
                                    code,
                                    true,
                                    &mut writer,
                                )
                                .await
                            }
                            None => Err(error),
                        },
                    }
                };
                if let Err(error) = result {
                    if pending.first_send.is_some()
                        && matches!(
                            &error,
                            AppError::Transport(
                                crate::error::TransportError::FirstSendExpired
                                    | crate::error::TransportError::FirstSendUnavailable
                            )
                        )
                        && Box::pin(self.settle_from_shared_evidence(&id, &pending, &batch)).await?
                    {
                        continue;
                    }
                    return Err(error);
                }
            }
            Ok(left)
        })
        .await
    }

    /// The own attempts of a batch sent again, or of a received message's effect: their
    /// proofs get the checks [`App::submit_batch`] gives its own (Dispatch wire 6.5
    /// "Binding", 6.8 "Deadline"); one that fails them is written `failed` and reported.
    pub(crate) async fn check_attempts_of(
        &mut self,
        batch: &Batch,
        submitted: &Submitted,
    ) -> Result<(), AppError> {
        for (index, op) in batch.ops().iter().enumerate() {
            let OpKind::Claim(fields) = &op.body().kind else {
                continue;
            };
            let Ok(entry) = fields.check() else {
                continue;
            };
            let (EntryKind::Attempt { .. }, Some(proof)) =
                (&entry.kind, submitted.proofs.get(index))
            else {
                continue;
            };
            if self.check_own_attempt(&entry, proof).await?.is_err() {
                self.events.push(AppEvent::AttemptNotHeld {
                    claim_key: entry.claim_key,
                    attempt_id: entry.attempt_id,
                });
            }
        }
        Ok(())
    }

    /// At the start of a read, before the feed: the batches kept from earlier calls are
    /// sent again ([`App::resume_batches`]), so an answer that was lost is settled by the
    /// next read, not only by the next write. The Dispatch answers a batch it applied with
    /// its original proofs (Dispatch wire 6.4 step 5), so a batch whose operations the feed
    /// already shows applied is settled and cleared by that answer, its proofs kept as an
    /// answer of its first send would have been. A resend that fails on the network or the
    /// Dispatch doesn't fail the read: the batch stays kept, and the read reports it
    /// ([`AppEvent::KeptBatchesWaiting`], returned for the read's own report) and goes on to
    /// the feed. After a kept batch was answered `429 rate_limited`, or an unknown code that
    /// asks to try again later, no read sends the kept batches again until the `retry_after`
    /// it asked has passed by the device clock: each read until then reports them waiting with
    /// that code, and sends nothing (Dispatch wire 7.6). An alarm, a store failure or a refusal of
    /// the app's own rules fails the read, as any of its steps does; so does a kept batch whose
    /// record under `opq/` doesn't read, at every read until the store is repaired or restored,
    /// since corruption must not pass silently, and a write would meet it as well.
    ///
    /// At most [`KEPT_RESENDS_PER_READ`] kept batches go in one read, oldest first; the
    /// second value says more are kept, for the next read.
    pub(crate) fn resume_batches_before_feed<'a>(
        &'a mut self,
        budget: Option<&'a super::CallBudget>,
    ) -> crate::transport::BoxFuture<'a, Result<(Option<AppEvent>, bool), AppError>> {
        // Boxed, as `App::receive_inner` says.
        Box::pin(async move {
            let waiting = |kept: usize, code: Option<&str>| AppEvent::KeptBatchesWaiting {
                kept: u64::try_from(kept).unwrap_or(u64::MAX),
                code: code.map(str::to_owned),
            };
            if let Some(code) = self.kept_wait.code(self.now()).map(str::to_owned) {
                let kept = self.reader().scan_raw(PENDING_PREFIX).await?.len();
                if kept > 0 {
                    return Ok((Some(waiting(kept, Some(&code))), false));
                }
            }
            match self.resume_kept(KEPT_RESENDS_PER_READ, budget).await {
                Ok(left) => Ok((None, left)),
                Err(error) if error.refused_or_failed() => {
                    let kept = self.reader().scan_raw(PENDING_PREFIX).await?.len();
                    Ok((Some(waiting(kept, error.waited_code())), false))
                }
                Err(error) => Err(error),
            }
        })
    }

    /// Keep the new bytes under the original ID before sending them. A provider
    /// change instead includes this write and event in its own commit.
    async fn sign_kept_again(
        &mut self,
        id: &[u8; 16],
        pending: &PendingBatch,
        batch: &Batch,
    ) -> Result<(PendingBatch, Batch), AppError> {
        let signed = self.sign_ops(super::provider::ops_of(batch), None)?;
        let (renewed, wire_batch_id) = pending.clone().signed_again(&signed)?;
        let mut tx = self.tx()?;
        put_kept(&mut tx, id, &renewed)?;
        tx.report(AppEvent::KeptBatchSignedAgain {
            batch_id: *id,
            wire_batch_id,
        });
        self.commit(tx).await?;
        Ok((renewed, signed))
    }

    /// A kept batch never sent ([`PendingBatch::kept_ms`]), sent now: signed again first for
    /// the generation followed if it was signed for an earlier one, since no old bytes need
    /// an answer, still kept under `id`. A refusal for good, other than one about the caller, which keeps it, drops
    /// it with what it carried and tells the protocol in that commit ([`AppEvent::BatchRefused`]);
    /// it was never applied.
    fn send_unsent<'a>(
        &'a mut self,
        id: &'a [u8; 16],
        pending: &'a PendingBatch,
        batch: &'a Batch,
    ) -> crate::transport::BoxFuture<'a, Result<(), AppError>> {
        // Boxed, as `App::receive_inner` says.
        Box::pin(async move {
            let resigned =
                if super::batch_generation(batch).is_some_and(|g| g < self.state.meta.generation) {
                    Some(self.sign_kept_again(id, pending, batch).await?)
                } else {
                    None
                };
            let (pending, batch) = resigned
                .as_ref()
                .map_or((pending, batch), |(pending, batch)| (pending, batch));
            match self.run_pending(id, pending, batch, true).await {
                Ok(submitted) => self.check_attempts_of(batch, &submitted).await,
                Err(error) if refused_at(&error) == Some(RefusalPlace::Caller) => Err(error),
                Err(error) => match refused_for_good(&error) {
                    Some(code) => {
                        let (ctx, cursor, mut writer) = self.kept_drop_parts();
                        commit_kept_batch_refused(ctx, cursor, id, pending, code, true, &mut writer)
                            .await
                    }
                    None => Err(error),
                },
            }
        })
    }

    /// A kept batch sent again and refused before the service looked at its batch ID, which
    /// tells nothing of whether it was applied ([`RefusalPlace`]). Refused about the caller,
    /// it stays kept, to go again unchanged once the cause is gone, and the error is the
    /// caller's; past the window in which a resend tells, it is dropped and reported with
    /// its attempts instead (Dispatch spec 12.5 "Kept batches"). Refused about these bytes,
    /// which will be refused again, it is dropped and reported so at once, and the next
    /// kept batch goes on.
    pub(crate) async fn kept_refused_before_lookup(
        &mut self,
        id: &[u8; 16],
        pending: &PendingBatch,
        batch: &Batch,
        error: AppError,
    ) -> Result<(), AppError> {
        if refused_at(&error) == Some(RefusalPlace::Caller) && self.answer_decides(pending.kept_ms)
        {
            return Err(error);
        }
        let (ctx, cursor, mut writer) = self.kept_drop_parts();
        commit_kept_drop(ctx, cursor, id, pending, batch, &mut writer).await
    }

    fn submit_pending<'a>(
        &'a mut self,
        id: &'a [u8; 16],
        pending: &'a PendingBatch,
        batch: &'a Batch,
    ) -> crate::transport::BoxFuture<'a, Result<Submitted, AppError>> {
        // A provider change can resume this write from inside a read. Keep the
        // guarded submission and its service-time read off that caller's stack.
        Box::pin(async move {
            // One with a deadline for its first send or an own `attempt` runs to its end once it
            // is begun, whoever sends it: ended in between, it would stand as one that may have
            // arrived, which only its answer window settles.
            let runs_on =
                pending.first_send.is_some() || !super::provider::attempts_in(batch).is_empty();
            let _to_its_end = runs_on.then(|| self.client.to_its_end());
            match &pending.first_send {
                None => self.submit(batch).await,
                Some(first) => self.submit_guarded(id, pending, batch, first).await,
            }
        })
    }

    async fn submit_guarded(
        &mut self,
        id: &[u8; 16],
        pending: &PendingBatch,
        batch: &Batch,
        first: &BatchFirstSend,
    ) -> Result<Submitted, AppError> {
        let bounded = super::put_back::bound_service_cursor(
            &self.state.holds,
            self.state.cursor,
            batch,
            None,
        )?;
        let batch = bounded.as_ref().unwrap_or(batch);
        let hash = pubky_dispatch_core::enc::hash(batch.body());
        if first.confirmed_body == Some(hash) {
            return self.submit_body(batch, None).await;
        }
        // Only a verified earlier handoff permits submitting old-generation bytes to
        // another provider. Newly signed bytes need their own current time check.
        if super::batch_generation(batch) != Some(self.state.meta.generation) {
            return Err(crate::error::TransportError::FirstSendUnavailable.into());
        }
        self.fresh_service_time().await?;
        let (highest, offset) = self
            .state
            .commit
            .service_time
            .filter(|time| time.key == self.state.meta.service_key)
            .and_then(|time| Some((time.highest_ms, time.offset_ms?)))
            .ok_or(crate::error::TransportError::FirstSendUnavailable)?;
        let gate = crate::transport::FirstSend::new(
            self.env.clock.clone(),
            highest,
            offset,
            first.before_ms,
        );
        let result = self.submit_body(batch, Some(&gate)).await;
        if gate.confirmed() && result.is_err() {
            let mut held = pending.clone();
            if let Some(first) = &mut held.first_send {
                first.confirmed_body = Some(hash);
            }
            let mut tx = self.tx()?;
            put_kept(&mut tx, id, &held)?;
            self.commit(tx).await?;
        }
        // A failed timestamp retry can itself have sent nothing, after these bytes
        // already reached the service. Never roll that first handoff back to unsent.
        if gate.confirmed() && result.as_ref().is_err_and(never_left) {
            return Err(crate::error::TransportError::Other(
                "the Dispatch received the body but its timestamp retry was unanswered".into(),
            )
            .into());
        }
        result
    }

    /// Send a kept batch and commit its outcome. A refusal for good drops it; any other
    /// failure keeps it, to be sent again with the same bytes (Dispatch wire 2.1, 6.4).
    /// `resent` for a batch that may have been sent before: one refused before the batch ID
    /// lookup stays kept ([`RefusalPlace`]). A batch's first send is stamped first
    /// ([`App::kept_stamp`]), committed before the request leaves; a call that needs to
    /// read a service time for the stamp and can't leaves it kept and unsent.
    fn run_pending<'a>(
        &'a mut self,
        id: &'a [u8; 16],
        pending: &'a PendingBatch,
        batch: &'a Batch,
        resent: bool,
    ) -> crate::transport::BoxFuture<'a, Result<Submitted, AppError>> {
        // Boxed, as `App::receive_inner` says.
        Box::pin(async move {
            // Before the stamp, which says the batch may have been sent.
            self.check_own_key().await?;
            let stamped = match pending.kept_ms {
                Some(_) => None,
                None => self.stamp_first_sends(&[(id, pending)]).await?.pop(),
            };
            let unsent = stamped.is_some().then_some(pending);
            let pending = stamped.as_ref().unwrap_or(pending);
            let answer = self.submit_pending(id, pending, batch).await;
            self.settle_answer(id, unsent, pending, batch, resent, answer)
                .await
        })
    }

    /// Stamp the first send of each of `unsent`, all in one commit, before the first request
    /// leaves. Returns them as kept then, in the same order.
    pub(super) async fn stamp_first_sends(
        &mut self,
        unsent: &[(&[u8; 16], &PendingBatch)],
    ) -> Result<Vec<PendingBatch>, AppError> {
        self.stamp_service_time().await?;
        // One that gives way here was never sent, so it isn't stamped. The service time
        // just read is kept, as the stamp's commit keeps it.
        if self.client.call_waits() {
            self.keep_observations().await?;
            return Err(crate::error::TransportError::GaveWay.into());
        }
        let kept_ms = self.kept_stamp();
        let mut writer = self.commit_writer();
        commit_first_send_stamps(unsent, kept_ms, &mut writer).await
    }

    /// Commit what `answer` settles of the kept batch `id`, sent as `pending` ([`App::run_pending`]);
    /// `unsent` is the batch as it was before the stamp, for a first send.
    pub(super) async fn settle_answer(
        &mut self,
        id: &[u8; 16],
        unsent: Option<&PendingBatch>,
        pending: &PendingBatch,
        batch: &Batch,
        resent: bool,
        answer: Result<Submitted, AppError>,
    ) -> Result<Submitted, AppError> {
        let submitted = match answer {
            Ok(submitted) => submitted,
            Err(error) => {
                let now = self.now();
                self.kept_wait.note(&error, now);
                match classify_batch_send_error(unsent.is_some(), resent, &error) {
                    BatchSendErrorAction::ExpiredUnsent => {
                        if let Some(unsent) = unsent {
                            let (ctx, cursor, mut writer) = self.kept_drop_parts();
                            commit_kept_drop(ctx, cursor, id, unsent, batch, &mut writer).await?;
                        }
                        return Err(AppError::ExpiredUnsent);
                    }
                    BatchSendErrorAction::RollbackStamp => {
                        // A first send the transport never carried leaves a batch never sent: its
                        // stamp is taken back, so it has no window and is never ambiguous. A crash
                        // before this commit leaves it stamped, as one that may have been sent.
                        if let Some(unsent) = unsent {
                            let mut tx = self.tx()?;
                            put_kept(&mut tx, id, unsent)?;
                            self.commit(tx).await?;
                        }
                    }
                    BatchSendErrorAction::DropRefused(code) => {
                        // A first send's refusal is its caller's; one sent again is dropped and
                        // reported by its caller, in one commit.
                        let (ctx, cursor, mut writer) = self.kept_drop_parts();
                        commit_kept_batch_refused(
                            ctx,
                            cursor,
                            id,
                            pending,
                            code,
                            false,
                            &mut writer,
                        )
                        .await?;
                    }
                    BatchSendErrorAction::Keep => {}
                }
                return Err(error);
            }
        };
        self.commit_applied_batch(id, pending, batch, &submitted.proofs, false)
            .await?;
        Ok(submitted)
    }

    /// What one answered operation settles, written to `tx`.
    pub(crate) async fn settle_op(
        &mut self,
        op: &SignedOp,
        proof: Option<&TransitionProof>,
        pending: &PendingBatch,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if settle_list_op(
            &self.reader(),
            FeedEpoch::from_doc(&self.state.own_doc),
            self.state.cert.has_permission(Permission::ListsManage),
            op,
            proof,
            tx,
        )
        .await?
        {
            return Ok(());
        }
        match &op.body().kind {
            OpKind::RecordPut(_) => {
                if let Some(proof) = proof {
                    self.cache_own_write(op, proof, tx).await?;
                }
            }
            OpKind::Claim(fields) => {
                let Some(proof) = proof else {
                    return Ok(());
                };
                let claim_key = b64(&fields.claim_key);
                let deadline = pending
                    .deadlines
                    .iter()
                    .find(|(key, _)| *key == claim_key)
                    .map(|(_, deadline)| *deadline);
                if let Some(claim_key) = super::claims::keep_claim_proof(
                    &self.records(),
                    self.kept_renewal(),
                    op,
                    proof,
                    deadline,
                    tx,
                )
                .await?
                {
                    self.events.push(AppEvent::ClaimChanged { claim_key });
                }
            }
            OpKind::InviteCodePut(put) => {
                let hash = b64(&put.code_hash);
                if let Some(note) = pending.invites.iter().find(|n| n.code_hash == hash) {
                    super::admission::keep_invite(tx, put, &note.code)?;
                }
            }
            OpKind::InviteCodeDelete { code_hash } => {
                tx.delete(&super::admission::invite_key(code_hash))?;
                tx.delete(&super::admission::code_key(code_hash))?;
            }
            _ => {}
        }
        Ok(())
    }

    /// The condition on record `key` a write depending on it carries (Dispatch wire 6.3,
    /// Dispatch spec 10.3): a `record_version` on the version of the Dispatch's current write as
    /// the app holds it, held or refused, a delete's included; `{0, 0}` only for a record the
    /// app holds nothing of, or whose delete a read found forgotten. Over a write taken from
    /// a recovery upload, or not read at the new service since a provider loss, a
    /// `record_current` naming that write instead, since two uploads can share a version
    /// (Dispatch spec 12.6 step 3). A condition naming a delete the service forgets meanwhile
    /// fails with `409 conflict`, and the app then builds on the absent record.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn record_condition(&self, key: &[u8; 32]) -> Result<Condition, AppError> {
        let held = self.records().held_for(key, None).await?;
        Ok(super::records::record_condition(
            key,
            held.as_ref(),
            self.state.own_doc.body().recovery_from,
        ))
    }

    /// A `claim_step` condition on the step of the claim view the app keeps for
    /// `claim_key`, 0 when it keeps none (Dispatch wire 6.3).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn claim_condition(&self, claim_key: &[u8; 32]) -> Result<Condition, AppError> {
        let step = super::claims::read_kept_claim(&self.reader(), claim_key)
            .await?
            .and_then(|kept| kept.view().ok())
            .map_or(0, |view: ClaimView| view.step);
        Ok(Condition::ClaimStep {
            claim_key: *claim_key,
            step,
        })
    }
}

// -------------------------------------------------------------------------------------
// Kept batches at a provider change (`provider.rs`, `recovery.rs`)

/// The messages the batches `reader` keeps under `opq/` put in the outbox once they settle.
pub(crate) async fn kept_queued(reader: &Reader) -> Result<Vec<OutboxItem>, AppError> {
    Ok(reader
        .scan::<PendingBatch>(PENDING_PREFIX)
        .await?
        .into_iter()
        .flat_map(|(_, pending)| pending.queued)
        .collect())
}

/// The qualified keys of [`OpBatch::keep_id_at`] at which `batch`'s ID is saved. Each is
/// vacant, or holds the ID `replace` of the refused try that a reseal follows: with one
/// that isn't, the batch isn't signed or kept, so its ID is at all of them or at none.
async fn kept_id_markers(
    reader: &Reader,
    protocols: &ProtocolSet,
    batch: &OpBatch,
    replace: Option<[u8; 16]>,
) -> Result<BTreeSet<Vec<u8>>, AppError> {
    let mut markers = BTreeSet::new();
    for key in &batch.kept_id_keys {
        let owner = batch.protocol.as_deref().ok_or_else(|| {
            Refusal::Usage("a kept batch ID key needs a registered protocol".into())
        })?;
        if !protocols.contains(owner) {
            return Err(Refusal::Usage(format!("no protocol `{owner}` is registered")).into());
        }
        let qualified = super::protocols::qualified_key(owner, &key.0);
        let full = [PROTOCOL_PREFIX, qualified.as_slice()].concat();
        let previous = reader.get_raw(&full).await?;
        if previous.as_deref() != replace.as_ref().map(<[_; 16]>::as_slice) {
            return Err(
                Refusal::NotNow("the protocol's kept batch ID key is in use".into()).into(),
            );
        }
        if !markers.insert(qualified) {
            return Err(Refusal::Usage("a batch names each kept batch ID key once".into()).into());
        }
    }
    Ok(markers)
}

/// `batch` with every record write sealed at `epoch` (Dispatch spec 13.4), or `None` when no
/// write changes, or one can't be opened with `scope_keys`.
///
/// # Errors
///
/// [`Refusal::NotNow`] while the app lacks the read scope's key at `epoch`, as
/// [`App::record_op`]; a value that doesn't seal.
fn reseal_batch(
    mut batch: OpBatch,
    identity: [u8; 32],
    epoch: u64,
    scope_keys: &ScopeKeys,
) -> Result<Option<OpBatch>, AppError> {
    let mut changed = false;
    for (_, kind) in &mut batch.ops {
        let OpKind::RecordPut(put) = kind else {
            continue;
        };
        let sealed = &put.value_sealed;
        if sealed.data_epoch == epoch {
            continue;
        }
        let Some(old_key) = scope_keys.get(sealed.data_epoch, &sealed.scope) else {
            return Ok(None);
        };
        let Ok(value) = sealed.open(&old_key, &identity, &put.key) else {
            return Ok(None);
        };
        let read_scope = &put.policy.read_scope;
        let new_key = scope_keys.get(epoch, read_scope).ok_or_else(|| {
            AppError::Refused(Refusal::NotNow(
                "Dispatch spec 3.5: no key of the read scope at the current data epoch yet".into(),
            ))
        })?;
        let json: &[u8] = match &value {
            RecordValue::Delete => b"",
            RecordValue::Json(json) => json,
        };
        put.value_sealed =
            SealedValue::seal(&new_key, &identity, epoch, read_scope, &put.key, json)?;
        changed = true;
    }
    Ok(changed.then_some(batch))
}

/// Whether `batch` is the re-registration a key change in place signed for the next
/// generation (Dispatch spec 12.5): the same record and newest receive key at the same
/// service, in the sequence a loss's recovery goes on through (Dispatch wire 7.4.14). It
/// registers what the loss's own registration did, so it may go before the upload too.
async fn reregisters_after_key_change(
    reader: &Reader,
    origin: &str,
    batch: &Batch,
) -> Result<bool, AppError> {
    let Some(mv) = reader
        .get::<super::provider::MoveRecord>(super::provider::keys::MOVE)
        .await?
    else {
        return Ok(false);
    };
    if mv.step != super::provider::MoveStep::Switched
        || mv.freeze.is_some()
        || mv.batch.as_slice() != batch.body()
    {
        return Ok(false);
    }
    let left = reader
        .get::<super::provider::GenerationRecord>(&super::provider::keys::generation(
            mv.from_generation,
        ))
        .await?;
    Ok(left.is_some_and(|left| left.origin == origin))
}

/// While a provider loss is followed and the app's evidence isn't uploaded yet, the app
/// writes nothing at the new service (Dispatch spec 12.6 step 3, Dispatch wire 7.4.14).
///
/// When `allowed_batch` is `Some((origin, registers_restore_key, batch))`, the loss's own
/// registration batch (Dispatch spec 12.6 step 1), a restore's own key registered above
/// another copy's, and the re-registration of a key change in place that the recovery goes
/// on through are permitted before the upload.
pub(crate) async fn refuse_before_upload(
    reader: &Reader,
    allowed_batch: Option<(&str, bool, &Batch)>,
) -> Result<(), AppError> {
    let Some(loss) = LossRecord::load(reader).await? else {
        return Ok(());
    };
    if loss.step > RecoveryStep::Upload {
        return Ok(());
    }
    if let Some((origin, registers_restore_key, batch)) = allowed_batch
        && (batch.body() == loss.batch.as_slice()
            || (loss.step == RecoveryStep::Upload && registers_restore_key)
            || reregisters_after_key_change(reader, origin, batch).await?)
    {
        return Ok(());
    }
    Err(Refusal::NotNow(
        "Dispatch spec 12.6 step 3: the app uploads its evidence before it writes at the \
         new service"
            .into(),
    )
    .into())
}

/// What [`App::submit_at_once`] refuses before anything is signed. The Dispatch may apply the
/// batches in any order, so no two operations of the call may be on the same entry.
pub(super) fn check_at_once(batches: &[OpBatch]) -> Result<(), Refusal> {
    let mut entries = std::collections::HashSet::new();
    for batch in batches {
        batch.check_entries()?;
        if !batch.only_admits() {
            return Err(Refusal::Usage(
                "batches sent at the same time only put and delete allow list entries".into(),
            ));
        }
        for (_, kind) in &batch.ops {
            if let OpKind::AllowPut { pubky, reason } | OpKind::AllowDelete { pubky, reason } = kind
                && !entries.insert((*pubky, *reason))
            {
                return Err(Refusal::Usage(
                    "batches sent at the same time write each allow list entry once".into(),
                ));
            }
        }
    }
    Ok(())
}

/// `error` of a call whose own batch `id` was kept, as the store shows it now: wrapped
/// as [`AppError::Kept`] when the batch is still under `opq/`, bare when it is gone
/// (settled, or dropped after a refusal for good).
pub(super) async fn kept_or_dropped(reader: &Reader, id: [u8; 16], error: AppError) -> AppError {
    match reader.exists(&pending_key(&id)).await {
        Ok(still_kept) => AppError::kept_or(id, error, still_kept),
        Err(_) if matches!(error, AppError::Store(_)) => error,
        Err(unread) => unread,
    }
}

/// The batch kept from an earlier call that goes first, and how many are kept; `None`
/// with none kept.
async fn read_kept_ahead(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
) -> Result<Option<KeptAhead>, AppError> {
    let kept = read_kept_in_order(reader, meta, cert).await?;
    let count = u64::try_from(kept.len()).unwrap_or(u64::MAX);
    Ok(kept.first().map(|(id, pending)| KeptAhead {
        batch_id: *id,
        kept_since_ms: pending.kept_ms,
        answer_until_ms: pending
            .kept_ms
            .map(|at| at.saturating_add(super::KEPT_BATCH_ANSWER_MS)),
        kept: count,
    }))
}

/// Persist `kept_ms` on each batch in `unsent` in one transaction before the first send
/// leaves, returning the stamped batches in the same order.
pub(super) async fn commit_first_send_stamps(
    unsent: &[(&[u8; 16], &PendingBatch)],
    kept_ms: u64,
    writer: &mut CommitWriter<'_>,
) -> Result<Vec<PendingBatch>, AppError> {
    let mut stamped = Vec::with_capacity(unsent.len());
    let mut tx = writer.tx();
    for (id, pending) in unsent {
        let one = PendingBatch {
            kept_ms: Some(kept_ms),
            ..(*pending).clone()
        };
        put_kept(&mut tx, id, &one)?;
        stamped.push(one);
    }
    writer.commit(tx).await?;
    Ok(stamped)
}

/// Apply an old service's list operation according to its projected settlement decision.
pub(super) async fn settle_old_op(
    reader: &Reader,
    epoch: FeedEpoch,
    lists_manage: bool,
    op: &SignedOp,
    write: OldWrite,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let change = ListKey::change(&op.body().kind);
    // The old service's reply operation, applied there at a position the replacement
    // doesn't order: the app forgets the row it touched rather than keep a grant it may
    // have removed, and its next send writes the grant again if one is owed (Dispatch spec 7).
    if let Some((key @ ListKey::Reply(..), _)) = change {
        tx.delete(&key.local_key())?;
        return Ok(());
    }
    if let OldWrite::Apply(pos) = write
        && let Some((key, present)) = change
    {
        apply_list_change(
            reader,
            epoch,
            lists_manage,
            key,
            present,
            ListPlacement::Ordered(pos),
            tx,
        )
        .await?;
    }
    Ok(())
}

/// Apply the authenticated list outcome shared by app writes and loss recovery.
pub(super) async fn settle_list_op(
    reader: &Reader,
    epoch: FeedEpoch,
    lists_manage: bool,
    op: &SignedOp,
    proof: Option<&TransitionProof>,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    let Some((key, present)) = ListKey::change(&op.body().kind) else {
        return Ok(false);
    };
    let placement = proof.map_or(ListPlacement::Generation(op.body().generation), |proof| {
        ListPlacement::At(super::FeedPosition {
            generation: proof.envelope().generation,
            seq: proof.envelope().seq,
        })
    });
    apply_list_change(reader, epoch, lists_manage, key, present, placement, tx).await?;
    Ok(true)
}

/// A kept batch to send again: its signed operations are its exact bytes (Dispatch wire
/// 2.1), but its unsigned `cursor.set` may name a position the service's cursor has
/// passed since, which would take that cursor back. Such a cursor move is left out; the
/// batch ID and the signed operations don't change.
fn strip_stale_cursor(
    batch: Batch,
    generation: u64,
    cursor_at_service: u64,
) -> Result<Batch, AppError> {
    if batch.cursor().is_some_and(|position| {
        position.generation != generation || position.seq < cursor_at_service
    }) {
        Ok(Batch::new(batch.ops().to_vec(), None)?)
    } else {
        Ok(batch)
    }
}

/// The writes a kept batch carries for its outcome: the protocol's local writes, and
/// the messages it puts in the outbox, each once: one the outbox holds already, or that
/// was sent, is left as it is (`STATE.md`).
async fn settle_kept_writes(
    reader: &Reader,
    now: u64,
    pending: &PendingBatch,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tx.local(&pending.local)?;
    // A message whose delivery the app gave up meanwhile, a copy `queue_stored` queued,
    // isn't queued again: the protocol was told it wasn't delivered.
    for item in &pending.queued {
        if super::send::kept_message_owed(reader, item.msg_id(), now).await? {
            super::send::put_outbox_item(tx, item)?;
        }
    }
    Ok(())
}

/// The batches kept under `opq/`, by ID, every retained copy of the messages they queue checked.
pub(crate) async fn read_kept_batches(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
) -> Result<Vec<([u8; 16], PendingBatch)>, AppError> {
    let batches = reader.scan::<PendingBatch>(PENDING_PREFIX).await?;
    let queued: Vec<_> = batches
        .iter()
        .flat_map(|(_, pending)| pending.queued.iter().cloned())
        .collect();
    super::send::check_kept(reader, meta, cert, &queued).await?;
    batches
        .into_iter()
        .map(|(id, pending)| {
            pubky_dispatch_core::enc::unb64_array::<16>(&id)
                .map(|id| (id, pending))
                .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))
        })
        .collect()
}

/// [`read_kept_batches`] in the order they go in ([`kept_order`]).
pub(crate) async fn read_kept_in_order(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
) -> Result<Vec<([u8; 16], PendingBatch)>, AppError> {
    let mut kept = read_kept_batches(reader, meta, cert).await?;
    kept.sort_by_key(kept_order);
    Ok(kept)
}

/// Whether a kept batch writes a record or a claim `batch` builds on ([`OpBatch::may_wait`]).
async fn builds_on_kept(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    batch: &OpBatch,
) -> Result<bool, AppError> {
    let built_on = batch.built_on();
    for (_, pending) in read_kept_batches(reader, meta, cert).await? {
        let kept = Batch::from_body(pending.body)?;
        let mut written = kept
            .ops()
            .iter()
            .filter_map(|op| Built::written(&op.body().kind));
        if written.any(|one| built_on.contains(&one)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Withhold the reply grant of the copy of `msg_id` a kept batch puts in the outbox
/// once it settles ([`super::ReplyGrantOnRelease::Withheld`]), in `tx`.
pub(crate) async fn withhold_kept_reply_grant(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    tx: &mut Tx,
) -> Result<(), AppError> {
    for (id, mut pending) in read_kept_batches(reader, meta, cert).await? {
        let mut withheld = false;
        for item in &mut pending.queued {
            if item.msg_id() == msg_id {
                withheld |= item.withhold_reply_grant();
            }
        }
        if withheld {
            put_kept(tx, &id, &pending)?;
        }
    }
    Ok(())
}

/// End a delivery with its hold and every retained copy that could queue it again.
/// The retained batches with their keys take at most 14.4 MiB, as
/// [`MAX_KEPT_BATCHES_BYTES`] bounds them; with one outbox value and the duty's
/// bookkeeping they fit one store commit (Dispatch spec 11).
pub(crate) async fn end_delivery(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    msg_id: &str,
    tx: &mut Tx,
) -> Result<(), AppError> {
    for (id, mut pending) in read_kept_batches(reader, meta, cert).await? {
        let before = pending.queued.len();
        pending.queued.retain(|item| item.msg_id() != msg_id);
        if pending.queued.len() != before {
            put_kept(tx, &id, &pending)?;
        }
    }
    super::kept::forget_delivery(tx, msg_id)?;
    super::send::end_all_message_holds(tx, msg_id)
}

/// End, in `tx`, the holds ([`App::hold_message`]) of the messages the kept batch
/// `batch_id` would queue, as the batch is dropped: the delivery of each ends with it,
/// unless the outbox holds the message or another kept batch this commit keeps would
/// queue it too.
pub(super) async fn stage_end_dropped_holds(
    reader: &Reader,
    meta: &Meta,
    cert: &AppCert,
    batch_id: &[u8; 16],
    pending: &PendingBatch,
    tx: &mut Tx,
) -> Result<(), AppError> {
    // A batch that queued no message holds none.
    if pending.queued.is_empty() {
        return Ok(());
    }
    let others: Vec<PendingBatch> = read_kept_batches(reader, meta, cert)
        .await?
        .into_iter()
        .filter(|(id, _)| id != batch_id && tx.pending_state(&pending_key(id)) != Some(false))
        .map(|(_, other)| other)
        .collect();
    for item in &pending.queued {
        let msg_id = item.msg_id();
        let in_outbox = match tx.pending_state(&super::send::out_key(msg_id)) {
            Some(put) => put,
            None => reader.exists(&super::send::out_key(msg_id)).await?,
        };
        let elsewhere = others
            .iter()
            .any(|other| other.queued.iter().any(|queued| queued.msg_id() == msg_id));
        if !in_outbox && !elsewhere {
            super::send::end_all_message_holds(tx, msg_id)?;
        }
    }
    Ok(())
}

/// Forget a kept batch whose error proves it was never applied (never sent, or first send
/// answered `429 rate_limited`), committing the deletion and returning the unwrapped error.
pub(super) async fn forget_unapplied(
    error: AppError,
    writer: &mut CommitWriter<'_>,
) -> Result<AppError, AppError> {
    let AppError::Kept { batch_id, error } = error else {
        return Ok(error);
    };
    if super::send::is_local(&error) && !error.gave_way() {
        return Ok(AppError::Kept { batch_id, error });
    }
    let reader = writer.reader();
    let kept: Option<PendingBatch> = reader.get(&pending_key(&batch_id)).await?;
    let limited = matches!(
        &*error,
        AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::RateLimited,
            ..
        })
    );
    if !kept.is_some_and(|kept| limited || kept.kept_ms.is_none()) {
        return Ok(AppError::Kept { batch_id, error });
    }
    let mut tx = writer.tx();
    tx.delete(&pending_key(&batch_id))?;
    tx.delete(&move_key(&batch_id))?;
    writer.commit(tx).await?;
    Ok(*error)
}

/// Local persistence action for a failed submission of a kept batch.
enum BatchSendErrorAction {
    ExpiredUnsent,
    RollbackStamp,
    DropRefused(ErrorCode),
    Keep,
}

/// Classify how a kept-batch send failure updates the stored `opq/` entry.
fn classify_batch_send_error(
    has_unsent: bool,
    resent: bool,
    error: &AppError,
) -> BatchSendErrorAction {
    if has_unsent
        && matches!(
            error,
            AppError::Transport(crate::error::TransportError::FirstSendExpired)
        )
    {
        return BatchSendErrorAction::ExpiredUnsent;
    }
    if has_unsent && never_left(error) {
        return BatchSendErrorAction::RollbackStamp;
    }
    if !resent && let Some(code) = refused_for_good(error) {
        return BatchSendErrorAction::DropRefused(code);
    }
    BatchSendErrorAction::Keep
}

/// Verify recovered proofs for a complete original batch: proof binding, contiguous sequence
/// and chain hash continuity, monotonic service time, `ServerTimeIn` conditions, and claim
/// attempt proofs.
fn verify_recovered_batch_proofs(
    batch: &Batch,
    signed: &[SignedDoc],
    service_key: &[u8; 32],
    identity: &[u8; 32],
    writer: [u8; 16],
    generation: u64,
) -> Option<Vec<TransitionProof>> {
    let proofs =
        pubky_dispatch_core::chain::bind_answer(batch.ops(), signed, service_key, identity).ok()?;
    let mut previous: Option<&TransitionProof> = None;
    for (op, proof) in batch.ops().iter().zip(&proofs) {
        let stub = proof.envelope();
        if previous.is_some_and(|prev| {
            prev.envelope().seq.checked_add(1) != Some(stub.seq)
                || prev.body().chain.chain_hash != stub.prev_chain_hash
                || prev.envelope().server_time > stub.server_time
        }) {
            return None;
        }
        previous = Some(proof);
        if op.body().conditions.iter().any(|condition| {
            matches!(
                condition,
                Condition::ServerTimeIn { start, end }
                    if start.is_some_and(|at| stub.server_time < at)
                        || end.is_some_and(|at| stub.server_time >= at)
            )
        }) {
            return None;
        }
        if let OpKind::Claim(fields) = &op.body().kind {
            let entry = fields.check().ok()?;
            if matches!(entry.kind, EntryKind::Attempt { .. })
                && pubky_dispatch_core::chain::check_attempt_proof(
                    proof, &entry, &writer, generation,
                )
                .is_err()
            {
                return None;
            }
        }
    }
    Some(proofs)
}

/// The bytes the kept batches take, those `tx` stages included, and the creation number
/// the next takes: the kept batches together stay within what a provider change carries
/// in its one commit ([`MAX_KEPT_BATCHES_BYTES`]).
pub(super) async fn read_kept_room(reader: &Reader, tx: &Tx) -> Result<(usize, u64), AppError> {
    let mut kept: usize = reader
        .scan_raw(PENDING_PREFIX)
        .await?
        .iter()
        .filter(|(suffix, _)| {
            tx.pending_state(&format!("{PENDING_PREFIX}{suffix}"))
                .is_none()
        })
        .map(|(_, value)| value.len())
        .sum();
    for suffix in tx.pending_put_keys(PENDING_PREFIX) {
        if let Some(Some(staged)) =
            tx.pending_get::<PendingBatch>(&format!("{PENDING_PREFIX}{suffix}"))?
        {
            kept = kept.saturating_add(super::state::encode(&staged)?.len());
        }
    }
    let next = match tx.pending_get::<u64>(KEPT_NEXT)? {
        Some(pending) => pending,
        None => reader.get(KEPT_NEXT).await?,
    };
    Ok((kept, next.unwrap_or(0)))
}

/// Keep a signed batch and its effects in the same commit that hands them to the queue.
pub(super) async fn stage_kept_batch(
    reader: &Reader,
    id: &[u8; 16],
    pending: &mut PendingBatch,
    signed: &Batch,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let (mut kept, next) = read_kept_room(reader, tx).await?;
    pending.queued_n = next;
    stage_signed_batch(id, pending, signed, &mut kept, tx)
}

/// Stage the signed submission and its index within the total space for retained batches.
pub(super) fn stage_signed_batch(
    id: &[u8; 16],
    pending: &PendingBatch,
    signed: &Batch,
    kept: &mut usize,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let this = super::state::encode(pending)?.len();
    if kept.saturating_add(this) > MAX_KEPT_BATCHES_BYTES {
        return Err(Refusal::NotNow(format!(
            "the batches kept unanswered take {kept} bytes, and this one {this} more, over \
             {MAX_KEPT_BATCHES_BYTES}: it is not kept, nor sent, until they are answered"
        ))
        .into());
    }
    *kept += this;
    tx.put(KEPT_NEXT, &pending.queued_n.saturating_add(1))?;
    put_kept(tx, id, pending)?;
    index_kept(tx, id, pending, signed)
}

impl App {
    /// A kept batch signed for a generation before a provider change that the app's chain
    /// can't tell about, sent again unchanged: the answer decides (Dispatch spec 12.5 "Kept
    /// batches", Dispatch wire 6.4 step 6). Its original proofs, or `409 conflict` after an
    /// import, show it applied: what it settles commits and nothing is signed again. `409
    /// stale_generation` shows it never applied: its operations are signed again for the
    /// generation followed, their bytes under a new wire batch ID while the batch stays kept
    /// under its first one (`kept.rs`), and sent, but only while the answer can
    /// tell: one kept longer than the service holds batch IDs is dropped instead, and
    /// reported with each `attempt` in it. Another refusal for good drops it; any other
    /// failure keeps it, and is the caller's error.
    pub(crate) fn resend_earlier<'a>(
        &'a mut self,
        id: &'a [u8; 16],
        pending: &'a PendingBatch,
        batch: &'a Batch,
    ) -> crate::transport::BoxFuture<'a, Result<(), AppError>> {
        // Boxed, as `App::receive_inner` says.
        Box::pin(async move {
            self.check_own_key().await?;
            let sent = self.submit_pending(id, pending, batch).await;
            if let Err(error) = &sent {
                let now = self.now();
                self.kept_wait.note(error, now);
            }
            let proofs = match sent {
                Ok(submitted) => submitted.proofs,
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Conflict,
                    ..
                })) => Vec::new(),
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::StaleGeneration,
                    ..
                })) if !self.answer_decides(pending.kept_ms) => {
                    // The service may have forgotten a batch it applied: past the window the
                    // answer decides nothing, and the batch goes (Dispatch spec 12.5 "Kept
                    // batches"), reported in the commit that drops it.
                    let (ctx, cursor, mut writer) = self.kept_drop_parts();
                    return commit_kept_drop(ctx, cursor, id, pending, batch, &mut writer).await;
                }
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::StaleGeneration,
                    ..
                })) => {
                    if pending.record_deletion.is_some() {
                        let (ctx, cursor, mut writer) = self.kept_drop_parts();
                        return commit_kept_batch_refused(
                            ctx,
                            cursor,
                            id,
                            pending,
                            ErrorCode::StaleGeneration,
                            true,
                            &mut writer,
                        )
                        .await;
                    }
                    let (renewed, signed) = self.sign_kept_again(id, pending, batch).await?;
                    // Its first send: a refusal for good, other than one about the caller, which
                    // keeps it, drops it with what it carried, and tells the protocol in that
                    // commit, as a kept batch's refusal does; no caller waits for this one.
                    return match self.send_unsent(id, &renewed, &signed).await {
                        Ok(()) | Err(AppError::ExpiredUnsent) => Ok(()),
                        Err(error) => Err(error),
                    };
                }
                Err(error) if refused_before_lookup(&error) => {
                    return self
                        .kept_refused_before_lookup(id, pending, batch, error)
                        .await;
                }
                Err(error) => {
                    if let Some(code) = refused_for_good(&error) {
                        let (ctx, cursor, mut writer) = self.kept_drop_parts();
                        return commit_kept_batch_refused(
                            ctx,
                            cursor,
                            id,
                            pending,
                            code,
                            true,
                            &mut writer,
                        )
                        .await;
                    }
                    return Err(error);
                }
            };
            // Applied: an attempt learned of this way isn't carried out on this answer; the
            // protocol reads its claim (Dispatch spec 12.5 "Kept batches").
            self.commit_applied_batch(id, pending, batch, &proofs, true)
                .await
        })
    }

    async fn commit_applied_batch(
        &mut self,
        id: &[u8; 16],
        pending: &PendingBatch,
        batch: &Batch,
        proofs: &[TransitionProof],
        report_applied: bool,
    ) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        for (index, op) in batch.ops().iter().enumerate() {
            self.settle_op(op, proofs.get(index), pending, &mut tx)
                .await?;
        }
        settle_kept_writes(&self.reader(), self.now(), pending, &mut tx).await?;
        let now = self.now();
        let recovery_from = self.state.own_doc.body().recovery_from;
        stage_end_kept_batch(
            &mut self.state.cursor,
            recovery_from,
            now,
            id,
            pending,
            Ended::Applied,
            &mut tx,
        )?;
        if report_applied {
            tx.report(AppEvent::KeptBatchApplied { batch_id: *id });
        } else {
            tx.put(key::CURSOR, &self.state.cursor)?;
        }
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        self.commit_with_scopes(tx).await
    }

    /// A lost answer can be recovered from the signed operations held after reading
    /// the affected records and claims. Match the complete original batch before
    /// committing its effects. The proofs say nothing about an unsigned cursor move.
    async fn settle_from_shared_evidence(
        &mut self,
        id: &[u8; 16],
        pending: &PendingBatch,
        batch: &Batch,
    ) -> Result<bool, AppError> {
        let Some(generation) = super::batch_generation(batch) else {
            return Ok(false);
        };
        let identity = self.identity();
        let writer = self.app_id();
        if batch.ops().iter().any(|op| {
            let body = op.body();
            body.identity != identity
                || body.app_id != Some(writer)
                || body.generation != generation
                || !matches!(body.kind, OpKind::RecordPut(_) | OpKind::Claim(_))
        }) {
            return Ok(false);
        }
        let Some(service) = self.service_key_of(generation).await? else {
            return Ok(false);
        };
        // Each claim's entries once, however many of them the batch writes.
        let records = self.records();
        let renewal = self.kept_renewal();
        let mut claims = BTreeMap::new();
        let mut signed = Vec::with_capacity(batch.ops().len());
        for op in batch.ops() {
            // A record write the app keeps only as a copy over a delete is no upload.
            let proof = match &op.body().kind {
                OpKind::RecordPut(put) => records
                    .held_for(&put.key, None)
                    .await?
                    .and_then(|held| held.proof_of(op.signed())),
                OpKind::Claim(fields) => {
                    let Ok(entry) = fields.check() else {
                        return Ok(false);
                    };
                    let kept = match claims.entry(entry.claim_key) {
                        Entry::Occupied(kept) => kept.into_mut(),
                        Entry::Vacant(none) => none.insert(
                            super::claims::kept_claim_ops(&records, renewal, &entry.claim_key)
                                .await?,
                        ),
                    };
                    let held = kept.iter().find(|held| held.op == *op.signed());
                    held.and_then(|held| held.proof.clone())
                }
                _ => None,
            };
            let Some(proof) = proof else {
                return Ok(false);
            };
            signed.push(proof);
        }
        let Some(proofs) =
            verify_recovered_batch_proofs(batch, &signed, &service, &identity, writer, generation)
        else {
            return Ok(false);
        };
        self.commit_applied_batch(id, pending, batch, &proofs, true)
            .await?;
        Ok(true)
    }

    /// A kept batch the old service applied, though its answer was lost: what it settles
    /// without its proofs goes into `tx`, and it is no longer kept, its end written.
    pub(super) async fn settle_kept_batch(
        &mut self,
        id: &[u8; 16],
        pending: &PendingBatch,
        lists: &super::list_settlement::OldListWrites,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let batch = Batch::from_body(pending.body.clone())?;
        let reader = self.reader();
        let epoch = FeedEpoch::from_doc(&self.state.own_doc);
        let lists_manage = self.state.cert.has_permission(Permission::ListsManage);
        for (index, op) in batch.ops().iter().enumerate() {
            if let Some(write) = lists.get(op, index) {
                settle_old_op(&reader, epoch, lists_manage, op, write, tx).await?;
            } else {
                self.settle_op(op, None, pending, tx).await?;
            }
        }
        settle_kept_writes(&reader, self.now(), pending, tx).await?;
        let now = self.now();
        let recovery_from = self.state.own_doc.body().recovery_from;
        stage_end_kept_batch(
            &mut self.state.cursor,
            recovery_from,
            now,
            id,
            pending,
            Ended::Applied,
            tx,
        )
    }
}

/// A `server_time_in` condition: the service's time when it applies the batch lies in
/// `[start, end)`, either bound open with `None` (Dispatch wire 6.3).
pub fn server_time_in(start: Option<u64>, end: Option<u64>) -> Condition {
    Condition::ServerTimeIn { start, end }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::admission::PeerReason;

    #[test]
    fn test_op_batch_adds_conditions_to_the_last_operation() {
        let batch = OpBatch::new()
            .op(OpKind::DenyPut { pubky: [1; 32] })
            .when(server_time_in(Some(1), None))
            .op(OpKind::AllowPut {
                pubky: [2; 32],
                reason: PeerReason::Kept,
            });
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.ops()[0].0.len(), 1);
        assert!(batch.ops()[1].0.is_empty());
        let ops = batch.into_ops();
        assert!(matches!(ops[1].1, OpKind::AllowPut { .. }));
    }

    #[test]
    fn test_op_batch_condition_without_an_operation_is_dropped() {
        let batch = OpBatch::new().when(server_time_in(None, Some(2)));
        assert!(batch.is_empty());
    }

    #[test]
    fn test_kept_order_follows_creation_whatever_was_sent_first() {
        let kept = |id: u8, queued_n: u64, kept_ms: Option<u64>| {
            (
                [id; 16],
                PendingBatch {
                    queued_n,
                    kept_ms,
                    ..PendingBatch::default()
                },
            )
        };
        let mut batches = [
            // The later one sent first, and at an earlier time.
            kept(1, 8, Some(1_000)),
            kept(2, 7, None),
            kept(3, 9, Some(500)),
        ];
        batches.sort_by_key(kept_order);
        let ids: Vec<u8> = batches.iter().map(|(id, _)| id[0]).collect();
        assert_eq!(ids, [2, 1, 3]);
    }

    #[test]
    fn test_pending_batch_debug_hides_the_body_and_codes() {
        let pending = PendingBatch {
            body: b"secret-body".to_vec(),
            invites: vec![InviteNote {
                code_hash: "h".into(),
                code: "secret-code".into(),
            }],
            deadlines: Vec::new(),
            ..PendingBatch::default()
        };
        let text = format!("{pending:?} {:?}", pending.invites);
        assert!(!text.contains("secret"), "{text}");
    }

    fn test_store() -> (Reader, crate::store::StoreHandle) {
        let store = crate::store::StoreHandle::inline(std::sync::Arc::new(
            crate::store::MemoryStore::new(),
        ));
        (Reader::new("client/batch-test", store.clone()), store)
    }

    fn test_identity_and_meta() -> (
        pubky_dispatch_core::keys::IdentityKey,
        pubky_dispatch_core::keys::AppKeys,
        AppCert,
        Meta,
    ) {
        use crate::testing::{AppSpec, issue_cert};
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        let id = IdentityKey::from_secret([71; 32]);
        let app = AppKeys::from_secrets([72; 32], [73; 32]);
        let cert = issue_cert(&id, &app, &AppSpec::new(&["notes"]), 1_000).unwrap();
        let meta = Meta {
            identity: id.public(),
            app_id: app.app_id_bytes(),
            origin: "https://own.example".into(),
            service_key: [74; 32],
            generation: 2,
        };
        (id, app, cert, meta)
    }

    #[test]
    fn test_strip_stale_cursor_drops_old_generation_or_behind_seq_and_keeps_current() {
        use pubky_dispatch_core::keys::AppKeys;
        use pubky_dispatch_core::ops::{BatchRef, OpBody, Position};

        let app = AppKeys::from_secrets([75; 32], [76; 32]);
        let op = SignedOp::sign(
            &app,
            OpBody {
                identity: [77; 32],
                app_id: Some(app.app_id_bytes()),
                generation: 2,
                batch: BatchRef {
                    id: [1; 16],
                    count: 1,
                },
                conditions: Vec::new(),
                kind: OpKind::AllowPut {
                    pubky: [2; 32],
                    reason: PeerReason::Kept,
                },
            },
        )
        .unwrap();

        let with_old_gen = Batch::new(
            vec![op.clone()],
            Some(Position {
                generation: 1,
                seq: 50,
            }),
        )
        .unwrap();
        let stripped = strip_stale_cursor(with_old_gen, 2, 10).unwrap();
        assert!(stripped.cursor().is_none());
        assert_eq!(stripped.id(), Some([1; 16]));

        let with_behind_seq = Batch::new(
            vec![op.clone()],
            Some(Position {
                generation: 2,
                seq: 9,
            }),
        )
        .unwrap();
        assert!(
            strip_stale_cursor(with_behind_seq, 2, 10)
                .unwrap()
                .cursor()
                .is_none()
        );

        let with_fresh_seq = Batch::new(
            vec![op],
            Some(Position {
                generation: 2,
                seq: 10,
            }),
        )
        .unwrap();
        assert_eq!(
            strip_stale_cursor(with_fresh_seq, 2, 10).unwrap().cursor(),
            Some(Position {
                generation: 2,
                seq: 10,
            })
        );
    }

    #[test]
    fn test_reseal_batch_reseals_to_new_epoch_and_refuses_missing_target_key() {
        use pubky_dispatch_core::ident::Policy;
        use pubky_dispatch_core::keys::IdentityKey;
        use pubky_dispatch_core::ops::{IdInputs, RecordPut, RecordVersion};

        let id = IdentityKey::from_secret([78; 32]);
        let both = ScopeKeys::derive_range(&id, &["notes".into()], 1, 2);
        let only_epoch_1 = ScopeKeys::derive_range(&id, &["notes".into()], 1, 1);
        let k1 = both.get(1, "notes").unwrap();
        let k2 = both.get(2, "notes").unwrap();
        let record_key = [8; 32];
        let sealed =
            SealedValue::seal(&k1, &id.public(), 1, "notes", &record_key, br#"{"a":1}"#).unwrap();
        let batch = OpBatch::new().op(OpKind::RecordPut(RecordPut {
            key: record_key,
            collection: [9; 32],
            policy: Policy::new("notes", &["notes"]),
            expected_version: RecordVersion::NONE,
            value_sealed: sealed,
            id_inputs: IdInputs {
                blinded_key: [10; 32],
            },
        }));

        // Same epoch produces None (no rewrite needed).
        assert!(
            reseal_batch(batch.clone(), id.public(), 1, &both)
                .unwrap()
                .is_none()
        );

        // Advancing to epoch 2 re-seals under k2 and opens to the exact original JSON.
        let resealed = reseal_batch(batch.clone(), id.public(), 2, &both)
            .unwrap()
            .unwrap();
        let OpKind::RecordPut(put) = &resealed.ops()[0].1 else {
            panic!("expected RecordPut");
        };
        assert_eq!(put.value_sealed.data_epoch, 2);
        assert_eq!(
            put.value_sealed
                .open(&k2, &id.public(), &record_key)
                .unwrap(),
            RecordValue::Json(br#"{"a":1}"#.to_vec())
        );

        // Missing epoch-2 key returns Refusal::NotNow.
        assert!(matches!(
            reseal_batch(batch, id.public(), 2, &only_epoch_1),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
    }

    #[tokio::test]
    async fn test_read_kept_batches_room_and_markers_without_app() {
        use crate::testing::{ProtocolSpec, TestProtocol};
        use std::sync::Arc;

        let (reader, store) = test_store();
        let (_, _, cert, meta) = test_identity_and_meta();
        let p1 = PendingBatch {
            queued_n: 2,
            ..PendingBatch::default()
        };
        let p2 = PendingBatch {
            queued_n: 1,
            ..PendingBatch::default()
        };

        let mut tx = Tx::new("client/batch-test");
        put_kept(&mut tx, &[2; 16], &p1).unwrap();
        put_kept(&mut tx, &[1; 16], &p2).unwrap();
        tx.put(KEPT_NEXT, &3u64).unwrap();
        tx.commit(&store).await.unwrap();

        let ordered = read_kept_in_order(&reader, &meta, &cert).await.unwrap();
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].0, [1; 16]);
        assert_eq!(ordered[1].0, [2; 16]);

        // read_kept_room accounts for committed rows plus staged puts and staged KEPT_NEXT.
        let mut tx = Tx::new("client/batch-test");
        let (base_bytes, next) = read_kept_room(&reader, &tx).await.unwrap();
        assert!(base_bytes > 0);
        assert_eq!(next, 3);
        let p3 = PendingBatch {
            queued_n: 3,
            body: vec![7; 64],
            ..PendingBatch::default()
        };
        put_kept(&mut tx, &[3; 16], &p3).unwrap();
        tx.put(KEPT_NEXT, &4u64).unwrap();
        let (staged_bytes, staged_next) = read_kept_room(&reader, &tx).await.unwrap();
        assert!(staged_bytes > base_bytes);
        assert_eq!(staged_next, 4);

        // kept_id_markers enforces protocol registration, uniqueness, and vacancy/replacement.
        let protocols = ProtocolSet::from(Arc::new(TestProtocol::new(ProtocolSpec {
            name: "notes".into(),
            ..ProtocolSpec::default()
        })));
        let batch = OpBatch::for_protocol("notes").keep_id_at(b"slot-1".to_vec());
        let markers = kept_id_markers(&reader, &protocols, &batch, None)
            .await
            .unwrap();
        assert_eq!(markers.len(), 1);
        let dup = OpBatch::for_protocol("notes")
            .keep_id_at(b"slot-1".to_vec())
            .keep_id_at(b"slot-1".to_vec());
        assert!(matches!(
            kept_id_markers(&reader, &protocols, &dup, None).await,
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        // Occupied marker slot rejects None or mismatched prior ID, and allows matching prior ID.
        let occupied_id = [42u8; 16];
        let qualified = crate::app::protocols::qualified_key("notes", b"slot-1");
        let full = [PROTOCOL_PREFIX, qualified.as_slice()].concat();
        let mut tx = Tx::new("client/batch-test");
        tx.put_raw_bytes(full, occupied_id.to_vec()).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(matches!(
            kept_id_markers(&reader, &protocols, &batch, None).await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        assert!(matches!(
            kept_id_markers(&reader, &protocols, &batch, Some([99u8; 16])).await,
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        let replaced = kept_id_markers(&reader, &protocols, &batch, Some(occupied_id))
            .await
            .unwrap();
        assert_eq!(replaced.len(), 1);

        // Corrupt non-base64 key under opq/ fails read_kept_batches as StoreError::Corrupt.
        let mut tx = Tx::new("client/batch-test");
        tx.put(&format!("{PENDING_PREFIX}not-valid-id"), &p1)
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(matches!(
            read_kept_batches(&reader, &meta, &cert).await,
            Err(AppError::Store(crate::error::StoreError::Corrupt))
        ));
    }

    #[tokio::test]
    async fn test_forget_unapplied_handles_rate_limit_unsent_sent_and_local_errors() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::TransportError;

        let (reader, store) = test_store();
        let unsent_id = [21; 16];
        let sent_id = [22; 16];
        let unsent = PendingBatch {
            kept_ms: None,
            ..PendingBatch::default()
        };
        let sent = PendingBatch {
            kept_ms: Some(1_000),
            ..PendingBatch::default()
        };
        let mut tx = Tx::new("client/batch-test");
        put_kept(&mut tx, &unsent_id, &unsent).unwrap();
        put_kept(&mut tx, &sent_id, &sent).unwrap();
        tx.commit(&store).await.unwrap();

        let mut session = StoreSession::new(store, "client/batch-test".to_owned());
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [2; EPOCH_LEN],
        };
        let mut writer = session.test_writer(
            FeedEpoch::new(1, None),
            &mut next_duty,
            duty_epoch,
            &mut events,
        );

        // Local store error on an unsent batch keeps it (not unapplied).
        let local_err = AppError::Kept {
            batch_id: unsent_id,
            error: Box::new(AppError::Store(crate::error::StoreError::Corrupt)),
        };
        assert!(matches!(
            forget_unapplied(local_err, &mut writer).await.unwrap(),
            AppError::Kept { .. }
        ));

        // Transport timeout on an already-sent batch keeps it (outcome unknown).
        let sent_timeout = AppError::Kept {
            batch_id: sent_id,
            error: Box::new(TransportError::Timeout.into()),
        };
        assert!(matches!(
            forget_unapplied(sent_timeout, &mut writer).await.unwrap(),
            AppError::Kept { .. }
        ));

        // 429 rate_limited on a sent batch forgets it and returns the bare error.
        let rate_limited = AppError::Kept {
            batch_id: sent_id,
            error: Box::new(AppError::Dispatch(ClientError::Dispatch {
                status: 429,
                code: ErrorCode::RateLimited,
                message: "slow down".into(),
                current: serde_json::Value::Null,
                known_version: None,
                retry_after: Some(5),
                head_present: false,
            })),
        };
        assert!(matches!(
            forget_unapplied(rate_limited, &mut writer).await.unwrap(),
            AppError::Dispatch(_)
        ));
        assert!(!reader.exists(&pending_key(&sent_id)).await.unwrap());

        // GaveWay on an unsent batch forgets it cleanly.
        let gave_way = AppError::Kept {
            batch_id: unsent_id,
            error: Box::new(TransportError::GaveWay.into()),
        };
        assert!(matches!(
            forget_unapplied(gave_way, &mut writer).await.unwrap(),
            AppError::Transport(TransportError::GaveWay)
        ));
        assert!(!reader.exists(&pending_key(&unsent_id)).await.unwrap());
    }

    #[test]
    fn test_classify_batch_send_error_covers_expiry_rollback_drop_and_resent() {
        use crate::error::TransportError;

        // FirstSendExpired on first send drops unsent; without unsent stays Keep.
        let expired: AppError = TransportError::FirstSendExpired.into();
        assert!(matches!(
            classify_batch_send_error(true, false, &expired),
            BatchSendErrorAction::ExpiredUnsent
        ));
        assert!(matches!(
            classify_batch_send_error(false, true, &expired),
            BatchSendErrorAction::Keep
        ));

        // never_left (Connect / Refused) rolls back the stamp on a first send.
        let connect_err: AppError = TransportError::Connect("refused".into()).into();
        assert!(matches!(
            classify_batch_send_error(true, false, &connect_err),
            BatchSendErrorAction::RollbackStamp
        ));

        // Refusal for good drops on first send, but keeps on resent (caller drops in one commit).
        let conflict = AppError::Dispatch(ClientError::Dispatch {
            status: 409,
            code: ErrorCode::Conflict,
            message: "conflict".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        assert!(matches!(
            classify_batch_send_error(false, false, &conflict),
            BatchSendErrorAction::DropRefused(ErrorCode::Conflict)
        ));
        assert!(matches!(
            classify_batch_send_error(false, true, &conflict),
            BatchSendErrorAction::Keep
        ));
    }

    #[tokio::test]
    async fn test_commit_first_send_stamps_persists_or_leaves_unstamped_on_failed_save_without_app()
    {
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/batch-stamp-test";
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let id_a = [31; 16];
        let id_b = [32; 16];
        let pending_a = PendingBatch {
            queued_n: 1,
            kept_ms: None,
            cursor_seq: Some(14),
            ..PendingBatch::default()
        };
        let pending_b = PendingBatch {
            queued_n: 2,
            kept_ms: None,
            cursor_seq: None,
            ..PendingBatch::default()
        };
        let mut seed_tx = Tx::new(ns);
        put_kept(&mut seed_tx, &id_a, &pending_a).unwrap();
        put_kept(&mut seed_tx, &id_b, &pending_b).unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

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
            epoch: [3; EPOCH_LEN],
        };
        let unsent = [(&id_a, &pending_a), (&id_b, &pending_b)];

        // Failed commit leaves opq/ unstamped and marks the session needing reload.
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            let err = commit_first_send_stamps(&unsent, 42_000, &mut writer)
                .await
                .unwrap_err();
            assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        }
        assert!(session.needs_reload());
        assert!(session.save_needs_reload());
        let reader = session.reader();
        assert_eq!(
            reader
                .get::<PendingBatch>(&pending_key(&id_a))
                .await
                .unwrap()
                .unwrap()
                .kept_ms,
            None
        );
        assert_eq!(
            reader
                .get::<PendingBatch>(&pending_key(&id_b))
                .await
                .unwrap()
                .unwrap()
                .kept_ms,
            None
        );

        // Reload and replay commits both stamps atomically and preserves opqm/ cursor moves.
        session.clear_reloaded();
        let stamped = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_first_send_stamps(&unsent, 42_000, &mut writer)
                .await
                .unwrap()
        };
        assert!(!session.needs_reload());
        assert_eq!(stamped.len(), 2);
        assert_eq!(stamped[0].kept_ms, Some(42_000));
        assert_eq!(stamped[1].kept_ms, Some(42_000));
        assert_eq!(
            reader
                .get::<PendingBatch>(&pending_key(&id_a))
                .await
                .unwrap()
                .unwrap()
                .kept_ms,
            Some(42_000)
        );
        assert_eq!(reader.get::<u64>(&move_key(&id_a)).await.unwrap(), Some(14));
        assert_eq!(
            reader
                .get::<PendingBatch>(&pending_key(&id_b))
                .await
                .unwrap()
                .unwrap()
                .kept_ms,
            Some(42_000)
        );
        assert_eq!(reader.get::<u64>(&move_key(&id_b)).await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_forget_unapplied_commits_and_recovers_from_failed_save_without_app() {
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::{StoreError, TransportError};
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/batch-forget-test";
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let unsent_id = [41; 16];
        let sent_id = [42; 16];
        let unsent = PendingBatch {
            queued_n: 1,
            kept_ms: None,
            cursor_seq: Some(9),
            ..PendingBatch::default()
        };
        let sent = PendingBatch {
            queued_n: 2,
            kept_ms: Some(5_000),
            ..PendingBatch::default()
        };
        let mut seed_tx = Tx::new(ns);
        put_kept(&mut seed_tx, &unsent_id, &unsent).unwrap();
        put_kept(&mut seed_tx, &sent_id, &sent).unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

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
            epoch: [4; EPOCH_LEN],
        };

        // Failed commit leaves unsent opq/ and opqm/ intact and arms reload.
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            let err = forget_unapplied(
                AppError::Kept {
                    batch_id: unsent_id,
                    error: Box::new(TransportError::GaveWay.into()),
                },
                &mut writer,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        }
        assert!(session.needs_reload());
        let reader = session.reader();
        assert!(reader.exists(&pending_key(&unsent_id)).await.unwrap());
        assert_eq!(
            reader.get::<u64>(&move_key(&unsent_id)).await.unwrap(),
            Some(9)
        );

        // Reload and replay deletes both opq/ and opqm/ and returns the unwrapped error.
        session.clear_reloaded();
        let returned = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            forget_unapplied(
                AppError::Kept {
                    batch_id: unsent_id,
                    error: Box::new(TransportError::GaveWay.into()),
                },
                &mut writer,
            )
            .await
            .unwrap()
        };
        assert_eq!(returned, AppError::from(TransportError::GaveWay));
        assert!(!session.needs_reload());
        assert!(!reader.exists(&pending_key(&unsent_id)).await.unwrap());
        assert!(!reader.exists(&move_key(&unsent_id)).await.unwrap());

        // Ambiguous timeout on an already-sent batch keeps opq/ without committing.
        let kept = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            forget_unapplied(
                AppError::Kept {
                    batch_id: sent_id,
                    error: Box::new(TransportError::Timeout.into()),
                },
                &mut writer,
            )
            .await
            .unwrap()
        };
        assert_eq!(kept.kept_batch(), Some(sent_id));
        assert!(reader.exists(&pending_key(&sent_id)).await.unwrap());
    }

    #[test]
    fn test_kept_batch_wait_window_preserves_longer_active_wait() {
        use crate::error::{ClientError, TransportError};
        use pubky_dispatch_core::http::ErrorCode;
        use serde_json::Value;

        let rate_limit_error = |retry_after_secs: u64| {
            AppError::Dispatch(ClientError::Dispatch {
                status: 429,
                code: ErrorCode::RateLimited,
                message: String::new(),
                current: Value::Null,
                known_version: None,
                retry_after: Some(retry_after_secs),
                head_present: false,
            })
        };

        let mut wait = KeptBatchWait::default();
        assert_eq!(wait.code(1_000), None);
        assert_eq!(wait.until(), None);

        // Non-wait errors do not record a wait.
        wait.note(&AppError::Transport(TransportError::Timeout), 1_000);
        assert_eq!(wait.until(), None);

        // Record a 60s wait at t=1_000 -> [1_000, 61_000).
        wait.note(&rate_limit_error(60), 1_000);
        assert_eq!(wait.until(), Some(61_000));
        assert_eq!(wait.code(999), None);
        assert_eq!(wait.code(1_000), Some("rate_limited"));
        assert_eq!(wait.code(60_999), Some("rate_limited"));
        assert_eq!(wait.code(61_000), None);

        // Shorter active wait (10s at t=2_000 -> 12_000 < 61_000) is ignored.
        wait.note(&rate_limit_error(10), 2_000);
        assert_eq!(wait.until(), Some(61_000));

        // Longer wait (100s at t=2_000 -> 102_000 > 61_000) replaces it.
        wait.note(&rate_limit_error(100), 2_000);
        assert_eq!(wait.until(), Some(102_000));

        wait.clear();
        assert_eq!(wait.until(), None);
    }

    fn kept_drop_fixture() -> (
        pubky_dispatch_core::keys::AppKeys,
        AppCert,
        Meta,
        ProtocolSet,
    ) {
        use std::sync::Arc;

        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::AppCertBody;

        use crate::testing::{ProtocolSpec, TestProtocol};

        let id_key = IdentityKey::from_secret([91; 32]);
        let app_keys = AppKeys::from_secrets([92; 32], [93; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["tasks".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let meta = Meta {
            identity: id_key.public(),
            app_id: cert.app_id(),
            origin: "https://own.example".into(),
            service_key: [1; 32],
            generation: 1,
        };
        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        (app_keys, cert, meta, ProtocolSet::from(proto))
    }

    #[tokio::test]
    async fn test_commit_kept_drop_and_refused_handle_failed_save_and_deliver_duties_without_app() {
        use std::sync::Arc;

        use pubky_dispatch_core::ops::{BatchRef, OpBody, Position};

        use crate::app::claims::ClaimOp;
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::kept::{KeptBatchStatus, read_kept_batch};
        use crate::app::session::StoreSession;
        use crate::clock::TestClock;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/batch-drop-detached";
        let (app_keys, cert, meta, protocols) = kept_drop_fixture();

        let claim_key = [44; 32];
        let attempt_id = [55; 16];
        let drop_id = [11; 16];
        let op = SignedOp::sign(
            &app_keys,
            OpBody {
                identity: meta.identity,
                app_id: Some(meta.app_id),
                generation: 1,
                batch: BatchRef {
                    id: drop_id,
                    count: 1,
                },
                conditions: Vec::new(),
                kind: ClaimOp::attempt(claim_key, 0, attempt_id, 60, None).kind(),
            },
        )
        .unwrap();
        let batch_drop = Batch::new(vec![op], None).unwrap();
        let pending_drop = PendingBatch {
            body: batch_drop.body().to_vec(),
            protocol: Some("tasks".into()),
            kept_ms: Some(1_000),
            ..PendingBatch::default()
        };

        let refuse_id = [22; 16];
        let op2 = SignedOp::sign(
            &app_keys,
            OpBody {
                identity: meta.identity,
                app_id: Some(meta.app_id),
                generation: 1,
                batch: BatchRef {
                    id: refuse_id,
                    count: 1,
                },
                conditions: Vec::new(),
                kind: OpKind::DenyPut { pubky: [66; 32] },
            },
        )
        .unwrap();
        let batch_refuse = Batch::new(
            vec![op2],
            Some(Position {
                generation: 1,
                seq: 5,
            }),
        )
        .unwrap();
        let pending_refuse = PendingBatch {
            body: batch_refuse.body().to_vec(),
            protocol: Some("tasks".into()),
            kept_ms: Some(1_000),
            ..PendingBatch::default()
        };

        let backing = Arc::new(MemoryStore::new());
        let mut seed = Tx::new(ns);
        put_kept(&mut seed, &drop_id, &pending_drop).unwrap();
        put_kept(&mut seed, &refuse_id, &pending_refuse).unwrap();
        seed.commit(&StoreHandle::inline(
            Arc::clone(&backing) as Arc<dyn StateStore>
        ))
        .await
        .unwrap();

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
            epoch: [8; EPOCH_LEN],
        };
        let mut cursor = Cursor {
            generation: 1,
            seq: 10,
            ..Cursor::default()
        };
        let clock = Arc::new(TestClock::new(5_000));
        let ctx = KeptDropContext {
            meta: &meta,
            cert: &cert,
            protocols: &protocols,
            recovery_from: None,
            clock: clock.as_ref(),
        };

        // 1. Failed save in `commit_kept_drop` preserves `opq/`, leaves `next_duty` untouched,
        // and delivers no duties.
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_kept_drop(
                ctx,
                &mut cursor,
                &drop_id,
                &pending_drop,
                &batch_drop,
                &mut writer,
            )
            .await
            .unwrap_err()
        };
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.save_needs_reload());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());
        assert!(
            session
                .reader()
                .exists(&pending_key(&drop_id))
                .await
                .unwrap()
        );

        // 2. Reload + retry removes `opq/`, records Dropped(Uncertain), and delivers both
        // KeptBatchDropped and AttemptDropped post-commit.
        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_kept_drop(
                ctx,
                &mut cursor,
                &drop_id,
                &pending_drop,
                &batch_drop,
                &mut writer,
            )
            .await
            .unwrap();
        }
        assert!(
            !session
                .reader()
                .exists(&pending_key(&drop_id))
                .await
                .unwrap()
        );
        assert_eq!(
            read_kept_batch(session.read_only(), ns, clock.as_ref(), drop_id).unwrap(),
            Some(KeptBatchStatus::Dropped {
                dropped_at_ms: 5_000,
                reason: KeptBatchDrop::Uncertain,
            })
        );
        assert_eq!(next_duty, 3);
        let dropped_events = events.take_report();
        assert_eq!(dropped_events.len(), 2);
        assert!(matches!(
            dropped_events[0],
            AppEvent::KeptBatchDropped { batch_id, .. } if batch_id == drop_id
        ));
        assert!(matches!(
            dropped_events[1],
            AppEvent::AttemptDropped {
                claim_key: k,
                attempt_id: a,
                ..
            } if k == claim_key && a == attempt_id
        ));

        // 3. `commit_kept_batch_refused(..., notify: true)` removes `opq/`, records Refused end,
        // and delivers BatchRefused strictly post-commit.
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_kept_batch_refused(
                ctx,
                &mut cursor,
                &refuse_id,
                &pending_refuse,
                ErrorCode::QuotaExceeded,
                true,
                &mut writer,
            )
            .await
            .unwrap();
        }
        assert!(
            !session
                .reader()
                .exists(&pending_key(&refuse_id))
                .await
                .unwrap()
        );
        assert_eq!(
            read_kept_batch(session.read_only(), ns, clock.as_ref(), refuse_id).unwrap(),
            Some(KeptBatchStatus::Dropped {
                dropped_at_ms: 5_000,
                reason: KeptBatchDrop::Refused {
                    code: "quota_exceeded".into(),
                },
            })
        );
        let refused_events = events.take_report();
        assert_eq!(refused_events.len(), 1);
        assert!(matches!(
            &refused_events[0],
            AppEvent::BatchRefused { batch_id, code, .. }
                if *batch_id == refuse_id && code == "quota_exceeded"
        ));
    }

    #[tokio::test]
    async fn test_kept_drop_samples_clock_after_awaited_reads_and_preserves_retention() {
        use std::sync::Arc;

        use pubky_dispatch_core::message::{Message, Sender};
        use pubky_dispatch_core::ops::{BatchRef, OpBody};

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::kept::{KeptBatchStatus, read_kept_batch};
        use crate::app::send::{SENT_RETENTION_MS, build_stored_item_for_test};
        use crate::app::session::StoreSession;
        use crate::clock::TestClock;
        use crate::error::StoreError;
        use crate::store::{
            AcquireOutcome, CommitOutcome, Fault, FaultStore, KeyValue, MemoryStore, StateStore,
            StoreHandle, StoreOwner, WriteBatch,
        };

        struct AdvancingOnScanStore {
            inner: Arc<dyn StateStore>,
            clock: Arc<TestClock>,
            advance_ms: u64,
        }

        impl StateStore for AdvancingOnScanStore {
            fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
                self.inner.get(ns, key)
            }

            fn scan(
                &self,
                ns: &str,
                prefix: &[u8],
                after: Option<&[u8]>,
                limit: u32,
            ) -> Result<Vec<KeyValue>, StoreError> {
                if prefix == PENDING_PREFIX.as_bytes() {
                    self.clock.advance_ms(self.advance_ms);
                }
                self.inner.scan(ns, prefix, after, limit)
            }

            fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
                self.inner.commit(batch)
            }

            fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
                self.inner.acquire(ns, owner)
            }

            fn commit_if(
                &self,
                ns: &str,
                owner: StoreOwner,
                batch: WriteBatch,
            ) -> Result<CommitOutcome, StoreError> {
                self.inner.commit_if(ns, owner, batch)
            }
        }

        let ns = "client/batch-drop-clock";
        let (app_keys, cert, meta, protocols) = kept_drop_fixture();

        let make_batch = |id: [u8; 16], msg_seed: u8| {
            let op = SignedOp::sign(
                &app_keys,
                OpBody {
                    identity: meta.identity,
                    app_id: Some(meta.app_id),
                    generation: 1,
                    batch: BatchRef { id, count: 1 },
                    conditions: Vec::new(),
                    kind: OpKind::DenyPut {
                        pubky: [msg_seed; 32],
                    },
                },
            )
            .unwrap();
            let batch = Batch::new(vec![op], None).unwrap();
            let msg = Message::new(
                "tasks.note",
                Sender {
                    identity: meta.identity,
                    app_id: meta.app_id,
                },
                [msg_seed; 32],
                1_000,
                Vec::new(),
                serde_json::Map::new(),
            )
            .unwrap();
            let plaintext = msg.sign(&app_keys).unwrap();
            let queued =
                build_stored_item_for_test(&protocols, &meta, &cert, 1_000, &plaintext, false)
                    .unwrap();
            let pending = PendingBatch {
                body: batch.body().to_vec(),
                protocol: Some("tasks".into()),
                queued: vec![queued],
                kept_ms: Some(1_000),
                ..PendingBatch::default()
            };
            (batch, pending)
        };

        let drop_id = [31; 16];
        let refuse_id = [32; 16];
        let (batch_drop, pending_drop) = make_batch(drop_id, 71);
        let (_, pending_refuse) = make_batch(refuse_id, 72);

        let backing = Arc::new(MemoryStore::new());
        let mut seed = Tx::new(ns);
        put_kept(&mut seed, &drop_id, &pending_drop).unwrap();
        put_kept(&mut seed, &refuse_id, &pending_refuse).unwrap();
        seed.commit(&StoreHandle::inline(
            Arc::clone(&backing) as Arc<dyn StateStore>
        ))
        .await
        .unwrap();

        let clock = Arc::new(TestClock::new(5_000));
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let advancing = Arc::new(AdvancingOnScanStore {
            inner: Arc::clone(&fault) as Arc<dyn StateStore>,
            clock: Arc::clone(&clock),
            advance_ms: 3_000,
        });
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&advancing) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [9; EPOCH_LEN],
        };
        let mut cursor = Cursor {
            generation: 1,
            seq: 10,
            ..Cursor::default()
        };
        let ctx = KeptDropContext {
            meta: &meta,
            cert: &cert,
            protocols: &protocols,
            recovery_from: None,
            clock: clock.as_ref(),
        };

        // First attempt advances clock during `stage_end_dropped_holds` (5_000 -> 8_000) and fails
        // before persisting anything.
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_kept_drop(
                ctx,
                &mut cursor,
                &drop_id,
                &pending_drop,
                &batch_drop,
                &mut writer,
            )
            .await
            .unwrap_err()
        };
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert_eq!(clock.now_ms(), 8_000);
        assert!(events.pending().is_empty());

        // Reload + replay scans `opq/` again (8_000 -> 11_000) and persists the post-read time.
        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_kept_drop(
                ctx,
                &mut cursor,
                &drop_id,
                &pending_drop,
                &batch_drop,
                &mut writer,
            )
            .await
            .unwrap();
        }
        assert_eq!(clock.now_ms(), 11_000);
        assert_eq!(
            read_kept_batch(session.read_only(), ns, clock.as_ref(), drop_id).unwrap(),
            Some(KeptBatchStatus::Dropped {
                dropped_at_ms: 11_000,
                reason: KeptBatchDrop::Uncertain,
            })
        );

        // Exact retention boundary reflects post-read 11_000 (not pre-read 5_000 or 8_000).
        clock.advance_ms(SENT_RETENTION_MS - 1);
        assert_eq!(
            read_kept_batch(session.read_only(), ns, clock.as_ref(), drop_id).unwrap(),
            Some(KeptBatchStatus::Dropped {
                dropped_at_ms: 11_000,
                reason: KeptBatchDrop::Uncertain,
            })
        );
        clock.advance_ms(1);
        assert_eq!(
            read_kept_batch(session.read_only(), ns, clock.as_ref(), drop_id).unwrap(),
            None
        );

        // `commit_kept_batch_refused` likewise samples after `stage_end_dropped_holds`.
        let before_refuse = clock.now_ms();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_kept_batch_refused(
                ctx,
                &mut cursor,
                &refuse_id,
                &pending_refuse,
                ErrorCode::QuotaExceeded,
                false,
                &mut writer,
            )
            .await
            .unwrap();
        }
        assert_eq!(
            read_kept_batch(session.read_only(), ns, clock.as_ref(), refuse_id).unwrap(),
            Some(KeptBatchStatus::Dropped {
                dropped_at_ms: before_refuse + 3_000,
                reason: KeptBatchDrop::Refused {
                    code: "quota_exceeded".into(),
                },
            })
        );
    }
}
