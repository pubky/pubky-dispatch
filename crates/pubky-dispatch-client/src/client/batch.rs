//! Batches: signed once, resent byte for byte, and their answers bound to them (Dispatch wire
//! 2.1, 6.4, 6.5).

use pubky_dispatch_core::chain::{SignedHead, TransitionProof, bind_answer};
use pubky_dispatch_core::ops::{
    Condition, Entry, MAX_BATCH_ENTRIES, OpKind, OpsRequest, Position, SignedOp, check_batch,
    random_batch_id, sign_batch,
};

use super::read::{self, Obj};
use super::{Auth, Body, CallError, CheckedResponse, Credentials, DispatchClient, DynSigner};
use crate::error::ClientError;
use crate::transport::TimeoutClass;

/// A batch for `POST /v1/{id}/ops` (Dispatch wire 6.4): its signed operations, its cursor move
/// and the exact request body.
///
/// Its operations are signed once, when it is made, and the body is kept: a retry, the
/// binding of the answer and a batch read back from storage all use the very bytes sent, by
/// which the service recognizes a retry (Dispatch wire 2.1 "Sign once", 6.4 step 5). A host
/// that must survive a crash stores [`Batch::body`] before it first sends it and resumes with
/// [`Batch::from_body`].
#[derive(Clone, Debug, PartialEq)]
pub struct Batch {
    ops: Vec<SignedOp>,
    cursor: Option<Position>,
    body: Vec<u8>,
}

impl Batch {
    /// A batch of signed operations, then the cursor move if any.
    ///
    /// # Errors
    ///
    /// [`ClientError::Usage`] for no entry, more than 8 entries with the cursor, or
    /// operations that break the batch rules (Dispatch wire 6.4 step 4).
    pub fn new(ops: Vec<SignedOp>, cursor: Option<Position>) -> Result<Self, ClientError> {
        let entries = ops.len().saturating_add(usize::from(cursor.is_some()));
        if !(1..=MAX_BATCH_ENTRIES).contains(&entries) {
            return Err(ClientError::Usage(
                "Dispatch wire 6.4: a batch has 1 to 8 entries".into(),
            ));
        }
        check_batch(&ops).map_err(|refusal| ClientError::Usage(refusal.to_string()))?;
        let body = OpsRequest::new(&ops, cursor).to_json();
        Ok(Self { ops, cursor, body })
    }

    /// A batch of only a cursor move: no batch ID, no `seq`, applied again on every retry
    /// (Dispatch wire 6.4).
    pub fn cursor_only(position: Position) -> Self {
        Self {
            ops: Vec::new(),
            cursor: Some(position),
            body: OpsRequest::new(&[], Some(position)).to_json(),
        }
    }

    /// A batch read back from the exact body it was first sent with, as a host resumes one
    /// after a restart. The operations are read, not verified; their bytes are the ones
    /// sent.
    ///
    /// # Errors
    ///
    /// [`ClientError::Usage`] for a body that isn't a batch of Dispatch wire 6.4.
    pub fn from_body(body: Vec<u8>) -> Result<Self, ClientError> {
        let request =
            OpsRequest::parse(&body).map_err(|refusal| ClientError::Usage(refusal.to_string()))?;
        let mut ops = Vec::new();
        let mut cursor = None;
        for entry in &request.entries {
            match entry {
                Entry::Signed(signed) => ops.push(
                    SignedOp::peek(signed)
                        .map_err(|refusal| ClientError::Usage(refusal.to_string()))?,
                ),
                Entry::Cursor(position) => cursor = Some(*position),
            }
        }
        check_batch(&ops).map_err(|refusal| ClientError::Usage(refusal.to_string()))?;
        Ok(Self { ops, cursor, body })
    }

    /// The signed operations, in order.
    pub fn ops(&self) -> &[SignedOp] {
        &self.ops
    }

    /// The cursor move, if any.
    pub fn cursor(&self) -> Option<Position> {
        self.cursor
    }

    /// Each claim proof carries its claim view. A refusal can carry a held app or receive
    /// key record, a shared record view or a claim view (Dispatch wire 6.3, 6.5, 7.6).
    pub(crate) fn timeout(&self) -> TimeoutClass {
        let carries_state = self.ops.iter().any(|op| {
            let body = op.body();
            let state_in_answer = match &body.kind {
                OpKind::Claim(_)
                | OpKind::RecordPut(_)
                | OpKind::AppPut { .. }
                | OpKind::ReceiveKeyPut { .. } => true,
                OpKind::AllowPut { .. }
                | OpKind::AllowDelete { .. }
                | OpKind::DenyPut { .. }
                | OpKind::DenyDelete { .. }
                | OpKind::InviteCodePut(_)
                | OpKind::InviteCodeDelete { .. }
                | OpKind::KeyBundlePut(_)
                | OpKind::CertPut { .. } => false,
            };
            state_in_answer
                || body.conditions.iter().any(|condition| match condition {
                    Condition::RecordCurrent { .. } | Condition::ClaimStep { .. } => true,
                    Condition::RecordVersion { .. } | Condition::ServerTimeIn { .. } => false,
                })
        });
        if carries_state {
            TimeoutClass::Bulk
        } else {
            TimeoutClass::Ordinary
        }
    }

    /// The exact request body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The batch ID; `None` for a batch of only a cursor move.
    pub fn id(&self) -> Option<[u8; 16]> {
        self.ops.first().map(|op| op.body().batch.id)
    }
}

/// The verified answer of a batch (Dispatch wire 6.4, 6.5): one proof per signed operation, in
/// order, each bound to its operation, or none for an unchanged batch; the newest head; and when
/// the service answered.
#[derive(Clone, Debug, PartialEq)]
pub struct Submitted {
    /// The transition proofs, verified with the pinned key and bound to the operations.
    pub proofs: Vec<TransitionProof>,
    /// The newest head, verified with the pinned key.
    pub head: SignedHead,
    /// The service time of the answer, in Unix milliseconds, verified with it (Dispatch wire 7.1).
    pub server_time_ms: u64,
}

impl DispatchClient {
    /// Sign a batch with these credentials for the account's `generation`, with a fresh
    /// random batch ID (Dispatch wire 6.1, 6.4).
    ///
    /// # Errors
    ///
    /// [`ClientError::Usage`] for the next service's credentials or the signer's request-only
    /// credential ([`Credentials::SignerRequests`]), or at another identity's account;
    /// [`ClientError::Core`] when the generator fails or an operation can't be signed;
    /// otherwise as [`Batch::new`].
    pub fn sign_batch(
        &self,
        generation: u64,
        ops: Vec<(Vec<Condition>, OpKind)>,
        cursor: Option<Position>,
    ) -> Result<Batch, ClientError> {
        self.sign_batch_with_id(generation, random_batch_id()?, ops, cursor)
    }

    /// [`DispatchClient::sign_batch`] with a given batch ID.
    ///
    /// # Errors
    ///
    /// As [`DispatchClient::sign_batch`].
    pub fn sign_batch_with_id(
        &self,
        generation: u64,
        batch_id: [u8; 16],
        ops: Vec<(Vec<Condition>, OpKind)>,
        cursor: Option<Position>,
    ) -> Result<Batch, ClientError> {
        if self.is_foreign() {
            return Err(ClientError::Usage(
                "Dispatch wire 6.4: operations are written only at the caller's own account".into(),
            ));
        }
        let account = self.account();
        let signed = match self.credentials() {
            Credentials::App { keys, .. } => sign_batch(
                keys,
                &account,
                Some(keys.app_id_bytes()),
                generation,
                batch_id,
                ops,
            )?,
            Credentials::Signer { key, .. } => sign_batch(
                &DynSigner(key.as_ref()),
                &account,
                None,
                generation,
                batch_id,
                ops,
            )?,
            Credentials::NextService { .. } => {
                return Err(ClientError::Usage(
                    "the next service writes no operations".into(),
                ));
            }
            Credentials::SignerRequests { .. } => return Err(super::request_only()),
        };
        Batch::new(signed, cursor)
    }

    /// `POST /v1/{id}/ops` (Dispatch wire 6.4): send the batch's exact body, then bind the
    /// answer to it with the pinned key (Dispatch wire 6.5 "Binding"). Sending the same batch
    /// again sends the same bytes, as a retry must.
    ///
    /// # Errors
    ///
    /// [`ClientError::Chain`] for proofs that don't bind the batch: missing, extra,
    /// reordered, of other operations, or not signed by the pinned key, and for a head the
    /// key didn't sign. Nothing in such an answer is acted on; as a signed contradiction it
    /// is misbehaviour (Dispatch spec 10.1). Otherwise as every call.
    pub async fn submit(&self, batch: &Batch) -> Result<Submitted, ClientError> {
        let key = self.pinned_key().ok_or(ClientError::Unpinned)?;
        self.submit_proved_by(batch, &key)
            .await
            .map_err(ClientError::from)
    }

    /// [`DispatchClient::submit`], with the proofs checked with `proof_key`: the key of the
    /// generation a kept batch was signed for, whose original proofs a key change in place
    /// keeps and a resend returns (Dispatch wire 6.4 step 6). The head is checked with the
    /// pinned key.
    pub(crate) async fn submit_proved_by(
        &self,
        batch: &Batch,
        proof_key: &[u8; 32],
    ) -> Result<Submitted, CallError> {
        self.submit_before(batch, proof_key, None).await
    }

    pub(crate) async fn submit_before(
        &self,
        batch: &Batch,
        proof_key: &[u8; 32],
        first: Option<&crate::transport::FirstSend>,
    ) -> Result<Submitted, CallError> {
        let checked = self
            .call_with_head(
                "POST",
                &self.path("ops"),
                batch.body.clone(),
                Body::Json,
                Auth {
                    first_send: first,
                    ..Auth::new(batch.timeout())
                },
            )
            .await;
        // Taking the answer, a refusal's too, can need a request of its own.
        self.give_way_no_more();
        let checked = checked?;
        self.batch_answer(batch, proof_key, &checked)
            .map_err(CallError::from)
    }

    fn batch_answer(
        &self,
        batch: &Batch,
        proof_key: &[u8; 32],
        checked: &CheckedResponse,
    ) -> Result<Submitted, ClientError> {
        let (value, what) = read::body(&checked.body, "Dispatch wire 6.4: a batch answer")?;
        let o = Obj::of(&value, what)?;
        let key = self.pinned_key().ok_or(ClientError::Unpinned)?;
        let head = o.head("head")?;
        self.answer_head(&head, &key)?;
        let docs = o.required_each("proofs", read::doc)?;
        let proofs = bind_answer(&batch.ops, &docs, proof_key, &self.account())?;
        let server_time_ms = checked.server_time_ms;
        Ok(Submitted {
            proofs,
            head,
            server_time_ms,
        })
    }
}
