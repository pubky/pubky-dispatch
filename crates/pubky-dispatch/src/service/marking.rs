//! The verdict of an account and its mark on the request path (Dispatch wire 7.3 steps 2 and
//! 10, "Accounts and marks", Tables 1 to 3; Dispatch spec 6.5).
//!
//! Every request reads the identity's account, its mark, the erasure's record and the
//! selected retirement, and [`verdict::judge`] gives the verdict: at step 2, from the lookup before
//! the account's lock, and again under the lock before the endpoint, since the state may have
//! changed while the request waited. [`verdict::answer`] gives what the request gets and the
//! key it is signed with. The notice, the not-hosted `404` and the `503` of an unknown verdict
//! are answered in place of whatever later steps would answer. Nothing else in the service
//! compares a state with its mark.

mod recovery;

use std::collections::HashMap;
#[cfg(any(test, feature = "test-util"))]
use std::sync::atomic::AtomicBool;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use pubky_dispatch_core::{
    http::{IdentityDelivery, NoticeReason, RecoveryNotice, Uncompared, not_hosted_current},
    records::{AccountActivation, AccountBinding, IdentityBody},
    sig::SignedDoc,
};

use super::{
    Service,
    signed::{AnswerTime, Asked},
    verdict::{self, Account, Inputs, Judgement, MarkInput, MoveStep, RequestClass, Route},
};
use crate::{
    http::{
        DispatchRequest, DispatchResponse,
        error::{ApiError, ErrorCode},
        route::Call,
    },
    marks::{
        AccountMark, Advance, MarkRead, MarkStoreError, MarkTarget, MarkWrite, TIME_FLOOR_STEP_MS,
    },
    store::AccountTxn,
};

/// How many accounts' notices one process logs, each once.
const MARK_REFUSALS_LOGGED: usize = 1024;

/// Maximum number of identities tracked for once-per-pending-state erasure settlement.
const MAX_SETTLEMENT_ENTRIES: usize = 4096;

/// Cooldown before retrying a transiently failed `EraseAgain` or `LeftoverMark` settlement
/// so a single store error does not wedge the identity while repeated unauthenticated
/// requests stay bounded (Dispatch spec 6.1; Dispatch wire 7.3, Tables 1 and 3).
const DEFAULT_RETRY_COOLDOWN_MS: u64 = 5_000;

/// A specific pending erasure state for one identity (Dispatch spec 6.1, Dispatch wire 7.3).
/// Settlement runs once per distinct pending state rather than on every request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PendingErasureState {
    /// An unresolved erasure attempt in the mark store, identified by its unique token.
    Attempt([u8; 32]),
    /// A restored account that predates an erasure record and must be erased again.
    EraseAgain {
        account_created_at_ms: u64,
        erased_at_ms: u64,
    },
    /// A leftover mark for an erased identity with no account.
    LeftoverMark { erased_at_ms: u64 },
}

impl PendingErasureState {
    /// Whether a failed settlement of this pending state may be retried after the cooldown
    /// rather than staying wedged until the next state change.
    fn retryable(&self) -> bool {
        matches!(self, Self::EraseAgain { .. } | Self::LeftoverMark { .. })
    }
}

enum SettlementEntry {
    InFlight {
        done: Arc<tokio::sync::watch::Sender<bool>>,
    },
    Tried {
        state: PendingErasureState,
        tried_at: Option<Instant>,
    },
}

/// Coalesces concurrent and repeated erasure-settlement attempts per pending state so
/// unauthenticated requests cannot repeatedly take the identity lock (Dispatch spec 6.1;
/// Dispatch wire 7.3, Tables 1 and 3).
pub(super) struct ErasureSettlement {
    entries: parking_lot::Mutex<HashMap<String, SettlementEntry>>,
    runs: AtomicU64,
    retry_cooldown_ms: AtomicU64,
    #[cfg(any(test, feature = "test-util"))]
    fail_next_erase_again: AtomicBool,
}

impl Default for ErasureSettlement {
    fn default() -> Self {
        Self {
            entries: parking_lot::Mutex::new(HashMap::new()),
            runs: AtomicU64::new(0),
            retry_cooldown_ms: AtomicU64::new(DEFAULT_RETRY_COOLDOWN_MS),
            #[cfg(any(test, feature = "test-util"))]
            fail_next_erase_again: AtomicBool::new(false),
        }
    }
}

pub(super) enum SettlementClaim<'a> {
    /// This exact pending state was already tried once in this process and did not settle.
    AlreadyTried,
    /// Another request is currently settling this identity; await completion via the
    /// subscribed watch receiver (never misses an already-completed signal).
    Wait(tokio::sync::watch::Receiver<bool>),
    /// This caller claimed the single settlement run for this pending state.
    Run(SettlementGuard<'a>),
}

pub(super) struct SettlementGuard<'a> {
    settlement: &'a ErasureSettlement,
    identity: String,
    state: PendingErasureState,
    done: Arc<tokio::sync::watch::Sender<bool>>,
    finished: bool,
}

impl SettlementGuard<'_> {
    /// Mark this pending state resolved and wake any concurrent waiters.
    pub(super) fn finish_resolved(mut self) {
        self.finished = true;
        let mut map = self.settlement.entries.lock();
        if matches!(
            map.get(&self.identity),
            Some(SettlementEntry::InFlight { done }) if Arc::ptr_eq(done, &self.done)
        ) {
            map.remove(&self.identity);
        }
        drop(map);
        let _ = self.done.send(true);
    }

    /// Mark this pending state tried without resolving, so further requests naming the same
    /// pending state skip taking the identity lock (until the retry cooldown for retryable
    /// `EraseAgain`/`LeftoverMark` states).
    pub(super) fn finish_unresolved(self) {
        self.finish_unresolved_at(Instant::now());
    }

    fn finish_unresolved_at(mut self, now: Instant) {
        self.finished = true;
        let tried_at = self.state.retryable().then_some(now);
        let mut map = self.settlement.entries.lock();
        if matches!(
            map.get(&self.identity),
            Some(SettlementEntry::InFlight { done }) if Arc::ptr_eq(done, &self.done)
        ) {
            if map.len() >= MAX_SETTLEMENT_ENTRIES {
                map.retain(|_, entry| matches!(entry, SettlementEntry::InFlight { .. }));
            }
            map.insert(
                self.identity.clone(),
                SettlementEntry::Tried {
                    state: self.state.clone(),
                    tried_at,
                },
            );
        }
        drop(map);
        let _ = self.done.send(true);
    }
}

impl Drop for SettlementGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut map = self.settlement.entries.lock();
        if matches!(
            map.get(&self.identity),
            Some(SettlementEntry::InFlight { done }) if Arc::ptr_eq(done, &self.done)
        ) {
            map.remove(&self.identity);
        }
        drop(map);
        let _ = self.done.send(true);
    }
}

impl ErasureSettlement {
    /// Claim a single settlement run for `(identity, state)`.
    pub(super) fn claim<'a>(
        &'a self,
        identity: &str,
        state: PendingErasureState,
    ) -> SettlementClaim<'a> {
        self.claim_at(identity, state, Instant::now())
    }

    fn claim_at<'a>(
        &'a self,
        identity: &str,
        state: PendingErasureState,
        now: Instant,
    ) -> SettlementClaim<'a> {
        let cooldown = Duration::from_millis(self.retry_cooldown_ms.load(Ordering::Relaxed));
        let mut map = self.entries.lock();
        if let Some(existing) = map.get(identity) {
            match existing {
                SettlementEntry::Tried {
                    state: tried,
                    tried_at,
                } if *tried == state
                    && tried_at.is_none_or(|at| now.saturating_duration_since(at) < cooldown) =>
                {
                    return SettlementClaim::AlreadyTried;
                }
                SettlementEntry::InFlight { done } => {
                    return SettlementClaim::Wait(done.subscribe());
                }
                SettlementEntry::Tried { .. } => {}
            }
        }
        if map.len() >= MAX_SETTLEMENT_ENTRIES {
            map.retain(|_, entry| matches!(entry, SettlementEntry::InFlight { .. }));
        }
        let (tx, _) = tokio::sync::watch::channel(false);
        let done = Arc::new(tx);
        map.insert(
            identity.to_owned(),
            SettlementEntry::InFlight {
                done: Arc::clone(&done),
            },
        );
        self.runs.fetch_add(1, Ordering::Relaxed);
        SettlementClaim::Run(SettlementGuard {
            settlement: self,
            identity: identity.to_owned(),
            state,
            done,
            finished: false,
        })
    }

    /// Clear any recorded unresolved settlement for `identity` once state changes.
    pub(super) fn clear(&self, identity: &str) {
        let mut map = self.entries.lock();
        if matches!(map.get(identity), Some(SettlementEntry::Tried { .. })) {
            map.remove(identity);
        }
    }

    /// Clear only a recorded unresolved attempt settlement for `identity`, leaving any
    /// unresolved `EraseAgain` or `LeftoverMark` state intact.
    pub(super) fn clear_attempt(&self, identity: &str) {
        let mut map = self.entries.lock();
        if matches!(
            map.get(identity),
            Some(SettlementEntry::Tried {
                state: PendingErasureState::Attempt(_),
                ..
            })
        ) {
            map.remove(identity);
        }
    }

    /// Override the cooldown before retrying failed `EraseAgain`/`LeftoverMark` settlement,
    /// for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn set_retry_cooldown(&self, cooldown: Duration) {
        let ms = u64::try_from(cooldown.as_millis()).unwrap_or(u64::MAX);
        self.retry_cooldown_ms.store(ms, Ordering::Relaxed);
    }

    /// Inject a single transient failure on the next `erase_again` call, for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn fail_next_erase_again(&self) {
        self.fail_next_erase_again.store(true, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn take_fail_next_erase_again(&self) -> bool {
        self.fail_next_erase_again.swap(false, Ordering::Relaxed)
    }

    /// How many locked settlement runs started in this process, for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }
}

/// What an identity's verdict reads apart from its account (Dispatch wire 7.3, "The store").
#[derive(Clone, Debug)]
pub(super) struct MarkInputs {
    store_id: Option<[u8; 16]>,
    mark: MarkInput,
    erasure_at_ms: Option<u64>,
    erasure: ErasureCheck,
    /// True when per-identity erasure/attempt confirmation succeeded and observed no pending
    /// erasure attempt, even if the mark file itself was unreadable.
    attempt_clear: bool,
    invalid_identity: bool,
}

/// A retry carries the exact authenticated attempt whose identity lock it holds.
#[derive(Clone, Debug)]
enum ErasureCheck {
    Clear,
    Pending(crate::marks::ErasureAttempt),
    Retry(crate::marks::ErasureAttempt),
}

impl MarkInputs {
    /// The readable mark-store identity confirmed before the SQL read, matching
    /// [`crate::marks::MarkStore::identity`].
    pub(super) fn store_id(&self) -> Option<[u8; 16]> {
        self.store_id
    }

    /// The time floor of the mark read, where it reads as one (Dispatch wire 7.3, "Trusted
    /// time").
    pub(super) fn time_floor_ms(&self) -> Option<u64> {
        match &self.mark {
            MarkInput::Mark(mark) => Some(mark.time_floor_ms),
            MarkInput::StoreUnreadable | MarkInput::Missing | MarkInput::NotAMark => None,
        }
    }

    pub(super) fn has_pending_erasure(&self) -> bool {
        matches!(self.erasure, ErasureCheck::Pending(_))
    }

    pub(super) fn for_erasure(
        mut self,
        attempt: &crate::marks::ErasureAttempt,
    ) -> Result<Self, ApiError> {
        if !matches!(&self.erasure, ErasureCheck::Pending(held) if held == attempt) {
            return Err(ApiError::unavailable("7.6: the erasure attempt changed"));
        }
        self.erasure = ErasureCheck::Retry(attempt.clone());
        Ok(self)
    }
}

/// The verdict of an identity's account and mark, with what it was judged from.
#[derive(Clone, Debug)]
pub(super) struct Judged {
    /// The verdict and its key.
    pub(super) judgement: Judgement,
    /// The identity's mark, as read.
    pub(super) mark: MarkInput,
    /// The time of the erasure's record for the identity, if any.
    pub(super) erasure_at_ms: Option<u64>,
    /// The account, as judged.
    pub(super) account: Option<Account>,
    /// The mark store's identity when the pre-SQL read (`mark_inputs`), post-lookup
    /// confirmation (`confirm_verdict`), and any post-`evidence_at` recheck (either
    /// `read_identity_inputs` when a positive mark count finds no tag or `identity()` when
    /// `evidence_at` succeeds with a tag or zero count) all observed the same readable store
    /// (Dispatch account binding 2).
    pub(super) store_id: Option<[u8; 16]>,
}

impl Judged {
    /// The mark, where it reads as one.
    pub(super) fn mark(&self) -> Option<&AccountMark> {
        match &self.mark {
            MarkInput::Mark(mark) => Some(mark),
            MarkInput::StoreUnreadable | MarkInput::Missing | MarkInput::NotAMark => None,
        }
    }

    /// The mark's time floor, where it reads as one (Dispatch wire 7.3, "Trusted time").
    pub(super) fn time_floor_ms(&self) -> Option<u64> {
        self.mark().map(|mark| mark.time_floor_ms)
    }

    /// Select the lifetime without discarding either physical input's bounds
    /// (Dispatch account binding 1.1).
    pub(super) fn account_binding(&self) -> pubky_dispatch_core::Result<AccountBinding> {
        verdict::account_binding(self.account.as_ref(), &self.mark)
    }

    /// The selected creation, with unknown inputs kept distinct from absence (Dispatch
    /// account binding 1.1).
    pub(super) fn created_at_ms(&self) -> Result<Option<u64>, ApiError> {
        self.account_binding()
            .map(AccountBinding::created)
            .map_err(|_| ApiError::unavailable("account binding: creation is unknown"))
    }

    /// Whether the account answers the notice: it fails stop or is bounded (Table 2).
    pub(super) fn answers_notice(&self) -> bool {
        matches!(
            self.judgement.decision.verdict,
            verdict::Verdict::Bounded { .. } | verdict::Verdict::Failing { .. }
        )
    }
}

/// The `404 not_found` of an identity the service doesn't host, `current: { "hosted": false
/// }` (Dispatch wire 7.3 step 2).
pub(super) fn not_hosted() -> ApiError {
    ApiError::not_found("no such account").with_current(not_hosted_current())
}

/// The class of `request`, by the columns of Table 2, read before anything is verified: a
/// delivery's generation and `recovery_from`. A body that doesn't read as a delivery is
/// judged as one that starts nothing, which the endpoint then refuses.
pub(super) fn class_of(request: &DispatchRequest) -> RequestClass {
    match &request.route.call {
        Call::Enroll => RequestClass::Enroll,
        Call::PutIdentity => {
            let body = IdentityDelivery::parse(&request.body)
                .ok()
                .and_then(|delivery| delivery.identity.peek::<IdentityBody>().ok());
            RequestClass::PutIdentity {
                generation: body.as_ref().map_or(0, |body| body.generation),
                recovery_from: body.and_then(|body| body.recovery_from),
            }
        }
        Call::Erase => RequestClass::Erase,
        Call::RecoveryUpload | Call::Import | Call::ImportChunk(_) => {
            RequestClass::Move(MoveStep::ImportOrUpload)
        }
        // Whether the import clears the mark is the endpoint's to compute from the import,
        // which isn't read here: the activation is classed as unjudged (Table 2).
        Call::ImportActivate => RequestClass::Move(MoveStep::ActivateUnjudged),
        Call::Unfreeze => RequestClass::Move(MoveStep::Abort),
        Call::Export | Call::ExportChunk(_) => RequestClass::Move(MoveStep::Export),
        _ => RequestClass::Ordinary,
    }
}

impl Service {
    /// An account as the verdict judges it ([`Account::judged`]), naming this origin and a
    /// key the key store holds.
    pub(super) fn account_input(
        &self,
        generation: u64,
        chain: Option<(u64, [u8; 32])>,
        count: crate::account::Count,
        created_at_ms: u64,
        doc: Option<&IdentityBody>,
        activation: AccountActivation,
    ) -> Account {
        Account::judged(
            &self.origin,
            |key| self.keys.signer_for(key).is_some(),
            generation,
            chain,
            count,
            created_at_ms,
            doc,
            activation,
        )
    }

    /// The account a lookup found, as the verdict judges it. Its document was verified when
    /// the account took it; only what it names is read here.
    pub(super) fn found_input(&self, found: &crate::store::FoundAccount) -> Account {
        let body = found
            .identity_doc
            .as_ref()
            .and_then(|doc: &SignedDoc| doc.peek::<IdentityBody>().ok());
        self.account_input(
            found.generation,
            found.chain,
            crate::account::Count {
                version: found.state_version,
                tag: found.state_tag,
            },
            found.created_at_ms,
            body.as_ref(),
            found.activation,
        )
    }

    /// Read `identity`'s mark and the erasure's record before the state
    /// they are judged with: a mark moves only after the head it names is committed, so a
    /// state read after its mark is at the mark or past it, unless state was lost (Dispatch
    /// wire 7.3, "Moving it"). A store that can't be read leaves the verdict unknown.
    pub(super) async fn mark_inputs(&self, identity: &str) -> MarkInputs {
        match self.marks.read_identity_inputs(identity).await {
            Ok(read) => match read.records {
                Ok(confirmed) => {
                    let mark = match confirmed.mark {
                        Ok(mark) => MarkInput::from(&Ok::<_, MarkStoreError>(mark)),
                        Err(failure) => {
                            tracing::error!(%failure, "reading a mark");
                            MarkInput::StoreUnreadable
                        }
                    };
                    let attempt_clear = confirmed.attempt.is_none();
                    MarkInputs {
                        store_id: Some(read.store_id),
                        mark,
                        erasure_at_ms: confirmed.erasure_at_ms,
                        erasure: confirmed
                            .attempt
                            .map_or(ErasureCheck::Clear, ErasureCheck::Pending),
                        attempt_clear,
                        invalid_identity: false,
                    }
                }
                Err(failure) => {
                    tracing::error!(%failure, "reading the erasures' records");
                    MarkInputs {
                        store_id: Some(read.store_id),
                        mark: MarkInput::StoreUnreadable,
                        erasure_at_ms: None,
                        erasure: ErasureCheck::Clear,
                        attempt_clear: false,
                        invalid_identity: false,
                    }
                }
            },
            // No file can name it: it has no mark.
            Err(MarkStoreError::InvalidIdentity) => MarkInputs {
                store_id: None,
                mark: MarkInput::Missing,
                erasure_at_ms: None,
                erasure: ErasureCheck::Clear,
                attempt_clear: false,
                invalid_identity: true,
            },
            Err(failure) => {
                tracing::error!(%failure, "reading a mark");
                MarkInputs {
                    store_id: None,
                    mark: MarkInput::StoreUnreadable,
                    erasure_at_ms: None,
                    erasure: ErasureCheck::Clear,
                    attempt_clear: false,
                    invalid_identity: false,
                }
            }
        }
    }

    /// Judge `identity`'s `account` with its mark, the erasure's record and the retirements
    /// (Dispatch wire 7.3, Table 1), read now. Only under the account's lock, where no commit
    /// moves the state meanwhile.
    pub(super) async fn judge(
        &self,
        txn: &mut crate::store::AccountTxn,
        identity: &str,
        account: Option<Account>,
    ) -> Judged {
        let inputs = self.mark_inputs(identity).await;
        self.judge_with(txn.conn(), identity, account, inputs).await
    }

    /// Judge `identity`'s `account` with `inputs`, read before the account was (Dispatch wire
    /// 7.3, Table 1). Read the selected retirement once its generation is known. A stub
    /// or retirement that can't be read is a store that can't be read: the verdict
    /// is unknown.
    pub(super) async fn judge_with<'a>(
        &self,
        reader: impl sqlx::PgExecutor<'a>,
        identity: &str,
        account: Option<Account>,
        inputs: MarkInputs,
    ) -> Judged {
        let MarkInputs {
            store_id: before_store_id,
            mut mark,
            erasure_at_ms,
            erasure,
            attempt_clear: _,
            invalid_identity: _,
        } = inputs;
        // The account read may have waited while deletion committed. Recheck the pending
        // boundary afterwards so that an older "clear" observation proves no absence.
        let expected_attempt = match &erasure {
            ErasureCheck::Clear => Some(None),
            ErasureCheck::Retry(expected) => Some(Some(expected.clone())),
            ErasureCheck::Pending(_) => None,
        };
        // Table 1 reads exactly one retirement, the model's selected generation: no
        // unrelated generation affects this verdict. When `mark` is unreadable or `erasure`
        // fails the check, `verdict::retirement_generation` returns `None` and `verdict::judge`
        // returns `Unknown` regardless of retirements.
        let generation = expected_attempt
            .as_ref()
            .and_then(|_| verdict::retirement_generation(account.as_ref(), &mark, erasure_at_ms));
        let mut after_store_id = None;
        let mut retired = None;
        match self
            .marks
            .confirm_verdict(identity, expected_attempt, generation)
            .await
        {
            Ok(check) => {
                after_store_id = Some(check.store_id);
                match check.records {
                    Ok(confirmed) => {
                        let clear = match (erasure, confirmed.attempt) {
                            (ErasureCheck::Retry(expected), Some(current)) => current == expected,
                            (ErasureCheck::Clear, None) => true,
                            _ => false,
                        };
                        if !clear {
                            mark = MarkInput::StoreUnreadable;
                        } else if let Some(result) = confirmed.retired {
                            match result {
                                Ok(true) => retired = generation,
                                Ok(false) => {}
                                Err(failure) => {
                                    tracing::error!(%failure, "reading the retirement");
                                    mark = MarkInput::StoreUnreadable;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        mark = MarkInput::StoreUnreadable;
                    }
                }
            }
            Err(MarkStoreError::InvalidIdentity) => {
                if !matches!(erasure, ErasureCheck::Clear) {
                    mark = MarkInput::StoreUnreadable;
                }
            }
            Err(_) => {
                mark = MarkInput::StoreUnreadable;
            }
        }
        let mut store_id = before_store_id.filter(|before| after_store_id == Some(*before));
        let mut evidence = crate::store::heads::MarkEvidence::default();
        if let MarkInput::Mark(held) = &mark
            && let Some(account) = account.filter(|a| a.model.created_at_ms == held.created_at_ms)
        {
            let state = account.model.state.state().map(|s| (s.generation, s.seq));
            let stub = verdict::stub_for_fork_rule(state, held);
            match crate::store::heads::evidence_at(reader, identity, stub, held).await {
                Ok(found) => {
                    evidence = found;
                    if held.state_version > 0 && found.tag.is_none() {
                        match self.marks.read_identity_inputs(identity).await {
                            Ok(rechecked) => {
                                store_id = store_id.filter(|id| *id == rechecked.store_id);
                                let matches_held = matches!(
                                    rechecked.records,
                                    Ok(crate::marks::ConfirmedIdentityInputs {
                                        mark: Ok(MarkRead::Mark(m)),
                                        ..
                                    }) if m == *held
                                );
                                if !matches_held {
                                    mark = MarkInput::StoreUnreadable;
                                }
                            }
                            Err(_) => {
                                mark = MarkInput::StoreUnreadable;
                                store_id = None;
                            }
                        }
                    } else if let Some(expected) = store_id {
                        // `evidence_at` awaited PostgreSQL; reconfirm the mark store identity
                        // afterward so a store replaced during the history query cannot sign an
                        // observation or bound decision under the old store ID (account binding 2).
                        match self.marks.identity().await {
                            Ok(current) if current == expected => {}
                            _ => {
                                mark = MarkInput::StoreUnreadable;
                                store_id = None;
                            }
                        }
                    }
                }
                Err(failure) => {
                    tracing::error!(%failure, "reading the history at the mark");
                    mark = MarkInput::StoreUnreadable;
                    store_id = None;
                }
            }
        }
        let judgement = verdict::judge(&Inputs {
            account: account.as_ref(),
            mark: &mark,
            stub_at_mark: evidence.stub,
            tag_at_mark: evidence.tag,
            erasure_at_ms,
            retired: retired.as_slice(),
            current_key: verdict_key(self),
        });
        Judged {
            judgement,
            mark,
            erasure_at_ms,
            account,
            store_id,
        }
    }

    /// Complete the erasure the identity's current record requires, under its lock, then
    /// delete only a mark the record covers (Dispatch wire 7.3, Tables 1 and 3).
    ///
    /// # Errors
    ///
    /// `503` when the erasure doesn't commit: nothing is served for the account, and the
    /// next request tries again.
    pub(super) async fn erase_again(&self, identity: &str) -> Result<(), ApiError> {
        #[cfg(any(test, feature = "test-util"))]
        if self.erasure_settlement.take_fail_next_erase_again() {
            return Err(ApiError::unavailable("7.6: a temporary failure"));
        }
        if !self.erase_restored(identity).await {
            return Err(ApiError::unavailable("7.6: a temporary failure"));
        }
        Ok(())
    }

    /// Delete `identity`'s mark where it is an erasure's leftover: one created at or before
    /// the erasure's record at `erased_at_ms`, with no account (Dispatch wire 7.3, Table 1),
    /// under the identity's lock, so no enrollment creates the account meanwhile. Whether no
    /// leftover is left: `false` when the lock, the account or the mark store can't be read,
    /// or the deletion failed.
    pub(super) async fn delete_leftover(&self, identity: &str, erased_at_ms: u64) -> bool {
        let mut lock = match self.store.lock_identity(identity).await {
            Ok(lock) => lock,
            Err(failure) => {
                let _ = super::store_error(&failure);
                return false;
            }
        };
        match lock.has_account().await {
            // A later account's: its mark stays.
            Ok(true) => return true,
            Ok(false) => {}
            Err(failure) => {
                let _ = super::store_error(&failure);
                return false;
            }
        }
        match self.marks.delete_created_by(identity, erased_at_ms).await {
            Ok(_) => true,
            Err(failure) => {
                tracing::warn!(%failure, "deleting an erasure's leftover mark");
                false
            }
        }
    }

    /// Judge `identity` at step 2 from its lookup (Dispatch wire 7.3): an account that the
    /// first row of Table 1 erases again is erased here, and the identity judged without it;
    /// a leftover mark is deleted.
    ///
    /// # Errors
    ///
    /// `503` when the account can't be looked up or erased again.
    pub(super) async fn judge_at_step_two(
        &self,
        identity: &str,
    ) -> Result<(Option<crate::store::FoundAccount>, Judged), ApiError> {
        self.judge_at_step_two_with(identity, true).await
    }

    /// Judge `identity` at step 2 from its lookup (Dispatch spec 6.1, Dispatch wire 7.3),
    /// running locked erasure settlement only when `settle` is true (so a source already
    /// past its pre-authentication rate limit causes no identity lock or erasure settlement)
    /// and at most once per pending state.
    ///
    /// # Errors
    ///
    /// `503` when the account can't be looked up or erased again.
    pub(super) async fn judge_at_step_two_with(
        &self,
        identity: &str,
        settle: bool,
    ) -> Result<(Option<crate::store::FoundAccount>, Judged), ApiError> {
        let mut inputs = self.mark_inputs(identity).await;
        if settle {
            if inputs.invalid_identity {
                // Keep the account lookup and its committed time while refusing unresolved
                // authority through the same verdict as every unreadable mark store.
                inputs.mark = MarkInput::StoreUnreadable;
            } else if inputs.has_pending_erasure() {
                let reconciled = self.reconcile_erasure(identity).await;
                inputs = self.mark_inputs(identity).await;
                if reconciled.is_err() {
                    inputs.mark = MarkInput::StoreUnreadable;
                }
            } else if inputs.attempt_clear {
                self.erasure_settlement.clear_attempt(identity);
            }
        }
        let found = self
            .store
            .lookup(identity)
            .await
            .map_err(|error| super::store_error(&error))?;
        let account = found.as_ref().map(|found| self.found_input(found));
        let mut judged = self
            .judge_with(self.store.pool(), identity, account, inputs)
            .await;
        let mut found = found;
        if settle && judged.judgement.decision.erase_account_again {
            let state = PendingErasureState::EraseAgain {
                account_created_at_ms: found.as_ref().map_or(0, |f| f.created_at_ms),
                erased_at_ms: judged.erasure_at_ms.unwrap_or(0),
            };
            match self.erasure_settlement.claim(identity, state) {
                SettlementClaim::AlreadyTried => {
                    return Err(ApiError::unavailable(
                        "7.6: an erasure outcome is unresolved",
                    ));
                }
                SettlementClaim::Wait(mut done) => {
                    let _ = done.wait_for(|finished| *finished).await;
                }
                SettlementClaim::Run(guard) => match self.erase_again(identity).await {
                    Ok(()) => guard.finish_resolved(),
                    Err(error) => {
                        guard.finish_unresolved();
                        return Err(error);
                    }
                },
            }
            // Gone now, or a later account made meanwhile.
            let inputs = self.mark_inputs(identity).await;
            found = self
                .store
                .lookup(identity)
                .await
                .map_err(|error| super::store_error(&error))?;
            let account = found.as_ref().map(|found| self.found_input(found));
            judged = self
                .judge_with(self.store.pool(), identity, account, inputs)
                .await;
        }
        if settle
            && let (verdict::Verdict::NotHosted { delete_mark: true }, Some(erased_at_ms)) =
                (judged.judgement.decision.verdict, judged.erasure_at_ms)
        {
            let state = PendingErasureState::LeftoverMark { erased_at_ms };
            match self.erasure_settlement.claim(identity, state) {
                SettlementClaim::AlreadyTried => {}
                SettlementClaim::Wait(mut done) => {
                    let _ = done.wait_for(|finished| *finished).await;
                }
                SettlementClaim::Run(guard) => {
                    if self.delete_leftover(identity, erased_at_ms).await {
                        guard.finish_resolved();
                    } else {
                        guard.finish_unresolved();
                    }
                }
            }
        }
        Ok((found, judged))
    }

    /// Judge again after a request loses its account or observes an erasure while waiting.
    /// An erasure's intent alone confirms no absence: finish it first, then judge the
    /// remaining mark. If an account can serve again, a fresh request must repeat its
    /// checks against that account (Dispatch wire 7.3, Tables 1 and 2).
    pub(super) async fn answer_after_account_change(
        &self,
        identity: &str,
        class: &RequestClass,
        asked: Asked<'_>,
        base_ms: u64,
        committed_ms: Option<u64>,
        bound_signer: Option<&DispatchRequest>,
    ) -> DispatchResponse {
        let failed_at = committed_ms.map_or(
            AnswerTime::TimeBase(base_ms, Uncompared::Unavailable),
            AnswerTime::Account,
        );
        let (found, judged) = match self.judge_at_step_two(identity).await {
            Ok(judged) => judged,
            Err(error) => return self.service_error(asked, failed_at, &error),
        };
        if let Some(request) = bound_signer {
            // Cleanup may leave a different lifetime's mark. The authenticated request
            // still names its original creation (Dispatch account binding 1).
            return self
                .signer_notice_under_lock(identity, request, class, asked, base_ms)
                .await;
        }
        let routed = verdict::answer(&judged.judgement, class, self.current_key());
        let committed_ms = found
            .as_ref()
            .map(|found| found.committed_ms(self.run, judged.time_floor_ms()));
        self.verdict_answer(identity, &routed, asked, base_ms, committed_ms)
            .unwrap_or_else(|| {
                self.keyed_error(
                    &routed.key,
                    asked,
                    committed_ms.map_or(failed_at, AnswerTime::Account),
                    &ApiError::unavailable("7.6: the account changed; repeat the request"),
                )
            })
    }

    /// The answer of step 2 or of the judgement under the lock that replaces every other:
    /// the not-hosted `404`, the `503` of an unknown verdict, or the notice, each signed with
    /// the verdict's key, without a head (Dispatch wire 7.1, 7.3); `None` for a request that
    /// goes on. The notice and the `404`, which count in no comparison of service times, are
    /// signed at the time base `base_ms`; the `503`, which commits nothing, at the last time
    /// the service committed for the identity, `committed_ms`, or at the time base for an
    /// identity without an account, since it counts in no comparison either (Dispatch wire 7.1
    /// Timestamp).
    pub(super) fn verdict_answer(
        &self,
        identity: &str,
        answer: &verdict::Answer,
        asked: Asked<'_>,
        base_ms: u64,
        committed_ms: Option<u64>,
    ) -> Option<DispatchResponse> {
        let (error, at) = match answer.route {
            Route::NotHosted => (
                not_hosted(),
                AnswerTime::TimeBase(base_ms, Uncompared::NotHosted),
            ),
            Route::Unavailable => (
                ApiError::unavailable("7.3: the mark store can't be read"),
                committed_ms.map_or(
                    AnswerTime::TimeBase(base_ms, Uncompared::Unavailable),
                    AnswerTime::Account,
                ),
            ),
            Route::Notice(notice) => (
                self.notice(identity, notice),
                AnswerTime::TimeBase(base_ms, Uncompared::Notice),
            ),
            Route::CreateAccount
            | Route::TakeOverMark
            | Route::Proceed { .. }
            | Route::StartAfresh
            | Route::Conflict
            | Route::JudgeActivation
            | Route::Erase { .. }
            | Route::EraseLost => return None,
        };
        Some(self.keyed_error(&answer.key, asked, at, &error))
    }

    /// The notice `503 recovery_required` (Dispatch wire 7.6), counted and logged at its one
    /// place: each means that state the service signed for was lost, or the account is
    /// bounded by its mark (Dispatch spec 6.5).
    pub(super) fn notice(&self, identity: &str, notice: RecoveryNotice) -> ApiError {
        self.note_mark_refusal(identity, notice.reason);
        ApiError::new(
            ErrorCode::RecoveryRequired,
            "7.3: the account awaits the start of a new generation",
        )
        .with_current(notice.to_current())
    }

    /// Note a notice to `account`, by its reason: counted for an alert, and logged with the
    /// account, once for each account while the process runs; `pubky-dispatch check-marks`
    /// lists them all.
    fn note_mark_refusal(&self, account: &str, reason: NoticeReason) {
        let reason = reason_label(reason);
        metrics::counter!("pubky_dispatch_mark_refusals_total", "reason" => reason).increment(1);
        self.mark_refusals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut logged = self.mark_refused_accounts.lock();
        if logged.contains(account) {
            return;
        }
        if logged.len() >= MARK_REFUSALS_LOGGED {
            if !self
                .mark_refusals_overflowed
                .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::error!(
                    alert = "behind_mark",
                    "more accounts answer the recovery notice than this process logs: \
                     check-marks lists them all"
                );
            }
            return;
        }
        logged.insert(account.to_string());
        tracing::error!(
            alert = "behind_mark",
            account,
            reason,
            "the account answers the recovery notice: state signed for it was lost, or its \
             mark bounds it, until its signer starts a new generation"
        );
    }

    /// Move the mark of `identity`'s account created at `created_at_ms` to `target`, its
    /// head and count, answered with `key`, once the commit that holds it is durable (Dispatch
    /// wire 7.3, "Moving it").
    /// A mark a later move overtook stays. Where the mark is lost, a delivery that starts a
    /// generation (`starts_generation`) writes it anew with the account's creation time
    /// (Table 3); any other move finds no mark and fails.
    ///
    /// The move runs after the commit, outside the identity's lock: the account may have
    /// been erased, and another enrolled, meanwhile. A mark of another creation time is the
    /// other account's and stays, and a mark is written anew only under the identity's lock
    /// while the account is still there; either way the move answers
    /// [`MarkMove::AccountGone`], and nothing signed for the commit is released.
    pub(super) async fn move_mark(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
        starts_generation: bool,
    ) -> MarkMove {
        self.move_mark_with_source(
            identity,
            target,
            key,
            created_at_ms,
            starts_generation,
            None,
        )
        .await
    }

    pub(super) async fn move_mark_with_source(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
        starts_generation: bool,
        source: Option<std::sync::Arc<crate::marks::coverage::RecoveryUpdate>>,
    ) -> MarkMove {
        #[cfg(any(test, feature = "test-util"))]
        self.wait_before_mark_move().await;
        for _ in 0..2 {
            match self
                .marks
                .advance_with_source(identity, target, key, created_at_ms, source.clone())
                .await
            {
                Ok(Advance::Moved(_) | Advance::Unchanged(_) | Advance::Overtaken(_)) => {
                    return MarkMove::Done;
                }
                Ok(Advance::Fork(_)) => {
                    tracing::error!("a mark the committed head and count don't follow on from");
                    return MarkMove::Failed;
                }
                Ok(Advance::OtherAccount(_)) => return account_gone(),
                Ok(Advance::NoMark(_)) => {
                    if !starts_generation {
                        let same_account = match self.store.lock_identity(identity).await {
                            Ok(mut lock) => lock
                                .account_created_at()
                                .await
                                .map(|created| created == Some(created_at_ms)),
                            Err(error) => Err(error),
                        };
                        return match same_account {
                            Ok(false) => account_gone(),
                            Ok(true) | Err(_) => MarkMove::Failed,
                        };
                    }
                    match self.write_anew(identity, target, key, created_at_ms).await {
                        Some(MarkWrite::Written(_)) => return MarkMove::Done,
                        // Written meanwhile: moved, or told another account's, by the next
                        // turn.
                        Some(MarkWrite::Unchanged(MarkRead::Mark(_))) => {}
                        Some(MarkWrite::Unchanged(_)) => return account_gone(),
                        None => return MarkMove::Failed,
                    }
                }
                Err(failure) => {
                    tracing::error!(%failure, "moving a mark");
                    return MarkMove::Failed;
                }
            }
        }
        MarkMove::Failed
    }

    /// Bind the committed recovery to the same SQL lifetime, store and exact older mark
    /// read before it committed (Dispatch account binding 3.2).
    pub(super) async fn recover_older_mark(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
        old: AccountMark,
        store_id: [u8; 16],
    ) -> MarkMove {
        #[cfg(any(test, feature = "test-util"))]
        self.wait_before_mark_move().await;
        let Ok(mut lock) = self.store.lock_identity(identity).await else {
            return MarkMove::Failed;
        };
        match lock.account_created_at().await {
            Ok(Some(created)) if created == created_at_ms => {}
            Ok(_) => return account_gone(),
            Err(_) => return MarkMove::Failed,
        }
        match self
            .marks
            .recover_older(identity, old, store_id, target, key, created_at_ms)
            .await
        {
            Ok(MarkWrite::Written(_)) => MarkMove::Done,
            Ok(MarkWrite::Unchanged(_)) | Err(_) => MarkMove::Failed,
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(super) async fn wait_before_mark_move(&self) {
        let pause = self.mark_move_pause.lock().take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
    }

    /// Write `identity`'s lost mark anew at `target` under the identity's lock, only while its
    /// account is the one created at `created_at_ms`: an account erased meanwhile gets no
    /// mark, which would be a leftover, nor does a later one get this account's
    /// (Dispatch wire 7.3, Table 3). `Unchanged(Missing)` for an account gone; `None` when the
    /// lock, the account or the store can't be read, or the write failed.
    async fn write_anew(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
    ) -> Option<MarkWrite> {
        let mut lock = match self.store.lock_identity(identity).await {
            Ok(lock) => lock,
            Err(failure) => {
                let _ = super::store_error(&failure);
                return None;
            }
        };
        match lock.account_created_at().await {
            Ok(Some(at_ms)) if at_ms == created_at_ms => {}
            Ok(_) => return Some(MarkWrite::Unchanged(MarkRead::Missing)),
            Err(failure) => {
                let _ = super::store_error(&failure);
                return None;
            }
        }
        let written = self
            .marks
            .write_anew(identity, target, key, created_at_ms)
            .await;
        drop(lock);
        match written {
            Ok(written) => Some(written),
            Err(failure) => {
                tracing::error!(%failure, "writing a mark anew");
                None
            }
        }
    }

    /// Step 3 under the account's lock (Dispatch wire 7.3, "Trusted time"): the time base, or
    /// the last time the service committed for the identity where that is later, under
    /// `mark`, the identity's mark as read under the lock; so service time never goes back,
    /// also across a restore of the state. Where that time passes the time floor of the
    /// account's own mark, the floor rises durably to it plus [`TIME_FLOOR_STEP_MS`] first,
    /// before the commit. A state another run of the service stamped, as a restored one, is
    /// stamped at the floor, after it rose: at or above every time an answer before the lock
    /// showed for it. The stamp records this run. Without a mark of the account's creation
    /// time there is no floor. The time stamped.
    ///
    /// # Errors
    ///
    /// `503` where the floor doesn't rise: nothing stamped past it is committed or shown.
    pub(super) async fn stamp_under_lock(
        &self,
        txn: &mut AccountTxn,
        base_ms: u64,
        mark: Option<&AccountMark>,
    ) -> Result<u64, ApiError> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        let head = txn.head();
        let time_ms = base_ms.max(head.committed_ms(self.run, mark.map(|mark| mark.time_floor_ms)));
        let own = self.run.stamped(&head.stamped_by);
        let created_at_ms = head.created_at_ms;
        let Some(mark) = mark.filter(|mark| mark.created_at_ms == created_at_ms) else {
            return Ok(txn.stamp(time_ms, self.run));
        };
        let mut floor_ms = mark.time_floor_ms;
        if time_ms > floor_ms {
            let raised = time_ms
                .saturating_add(TIME_FLOOR_STEP_MS)
                .min(pubky_dispatch_core::time::MAX_TIME_MS);
            if raised < time_ms {
                return Err(unavailable());
            }
            let identity = txn.head().id.clone();
            floor_ms = match self
                .marks
                .raise_floor(&identity, created_at_ms, raised)
                .await
            {
                Ok(MarkWrite::Written(raised)) => raised.time_floor_ms,
                // Raised meanwhile, as far or further.
                Ok(MarkWrite::Unchanged(MarkRead::Mark(held)))
                    if held.created_at_ms == created_at_ms && held.time_floor_ms >= raised =>
                {
                    held.time_floor_ms
                }
                Ok(MarkWrite::Unchanged(_)) => {
                    tracing::error!("a mark changed under the account's lock");
                    return Err(unavailable());
                }
                Err(failure) => {
                    tracing::error!(%failure, "raising a mark's time floor");
                    return Err(unavailable());
                }
            };
        }
        Ok(txn.stamp(if own { time_ms } else { floor_ms }, self.run))
    }

    /// Whether the instance lock was confirmed recently enough for a commit that gives out a
    /// `seq`, signs a head or moves a mark: always, where the service holds no lock.
    pub(super) fn lock_is_fresh(&self) -> bool {
        self.store
            .lock_freshness
            .as_ref()
            .is_none_or(crate::store::LockFreshness::is_fresh)
    }
}

/// A request pause for tests of a concurrent account transition.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Debug, Default)]
pub struct RequestPause {
    reached: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(any(test, feature = "test-util"))]
impl RequestPause {
    pub(super) async fn wait(&self) {
        self.reached.notify_one();
        self.release.notified().await;
    }

    /// Wait until the request reaches the pause.
    pub async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Let the paused request go on.
    pub fn release(&self) {
        self.release.notify_one();
    }
}

/// The outcome of [`Service::move_mark`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MarkMove {
    /// The mark is at the head, or past it, durably.
    Done,
    /// The mark didn't move: the request answers `503`, and its retry is answered as a
    /// retry.
    Failed,
    /// The account the move is for is gone: erased since its commit, perhaps with another
    /// enrolled, whose mark stays. The request answers `503`, and nothing signed for the
    /// commit is released.
    AccountGone,
}

/// A move for an account erased since its commit, logged.
fn account_gone() -> MarkMove {
    tracing::warn!("an account erased before its mark moved: its answer is withheld");
    MarkMove::AccountGone
}

/// The service's current key, as the verdict takes it.
fn verdict_key(service: &Service) -> [u8; 32] {
    use pubky_dispatch_core::signing::Signs;
    service.keys.current().public_key()
}

/// The label a notice's reason is counted under.
pub(super) fn reason_label(reason: NoticeReason) -> &'static str {
    match reason {
        NoticeReason::Behind => "behind",
        NoticeReason::Fork => "fork",
        NoticeReason::MarkLost => "mark_lost",
    }
}

#[cfg(test)]
mod settlement_tests {
    use super::*;

    #[test]
    fn test_erasure_settlement_runs_once_per_pending_state() {
        let tracker = ErasureSettlement::default();
        let attempt_a = PendingErasureState::Attempt([1; 32]);
        let attempt_b = PendingErasureState::Attempt([2; 32]);

        // First claim for attempt_a runs once and records unresolved.
        match tracker.claim("alice", attempt_a.clone()) {
            SettlementClaim::Run(guard) => guard.finish_unresolved(),
            _ => panic!("expected Run for first claim"),
        }
        assert_eq!(tracker.runs(), 1);

        // Repeated claims for the same pending state do not run again.
        assert!(matches!(
            tracker.claim("alice", attempt_a.clone()),
            SettlementClaim::AlreadyTried
        ));
        assert!(matches!(
            tracker.claim("alice", attempt_a.clone()),
            SettlementClaim::AlreadyTried
        ));
        assert_eq!(tracker.runs(), 1);

        // A new pending state (different attempt token) claims a fresh run.
        match tracker.claim("alice", attempt_b.clone()) {
            SettlementClaim::Run(guard) => guard.finish_resolved(),
            _ => panic!("expected Run for new pending state"),
        }
        assert_eq!(tracker.runs(), 2);

        // Clearing an unresolved state lets a later state change retry it.
        match tracker.claim("alice", attempt_a.clone()) {
            SettlementClaim::Run(guard) => guard.finish_unresolved(),
            _ => panic!("expected Run after resolved"),
        }
        assert_eq!(tracker.runs(), 3);
        tracker.clear("alice");
        match tracker.claim("alice", attempt_a) {
            SettlementClaim::Run(guard) => drop(guard),
            _ => panic!("expected Run after clear"),
        }
        assert_eq!(tracker.runs(), 4);

        // `clear_attempt` must not wipe out an unresolved LeftoverMark state.
        let leftover = PendingErasureState::LeftoverMark { erased_at_ms: 99 };
        match tracker.claim("alice", leftover.clone()) {
            SettlementClaim::Run(guard) => guard.finish_unresolved(),
            _ => panic!("expected Run for leftover mark"),
        }
        tracker.clear_attempt("alice");
        assert!(matches!(
            tracker.claim("alice", leftover),
            SettlementClaim::AlreadyTried
        ));
        assert_eq!(tracker.runs(), 5);
    }

    #[tokio::test]
    async fn test_erasure_settlement_coalesces_concurrent_waiters() {
        let tracker = ErasureSettlement::default();
        let state = PendingErasureState::LeftoverMark { erased_at_ms: 42 };
        let SettlementClaim::Run(guard) = tracker.claim("bob", state.clone()) else {
            panic!("expected initial Run");
        };
        let SettlementClaim::Wait(mut done) = tracker.claim("bob", state.clone()) else {
            panic!("expected Wait while settlement is in flight");
        };
        assert_eq!(tracker.runs(), 1);
        let waiter = tokio::spawn(async move {
            let _ = done.wait_for(|finished| *finished).await;
        });
        guard.finish_unresolved();
        waiter.await.expect("waiter completed");
        assert!(matches!(
            tracker.claim("bob", state),
            SettlementClaim::AlreadyTried
        ));
        assert_eq!(tracker.runs(), 1);
    }

    #[test]
    fn test_erasure_settlement_retries_erase_again_and_leftover_after_cooldown() {
        let tracker = ErasureSettlement::default();
        let start = Instant::now();
        let cooldown = Duration::from_millis(DEFAULT_RETRY_COOLDOWN_MS);

        for state in [
            PendingErasureState::EraseAgain {
                account_created_at_ms: 10,
                erased_at_ms: 20,
            },
            PendingErasureState::LeftoverMark { erased_at_ms: 30 },
        ] {
            let runs_before = tracker.runs();
            match tracker.claim_at("carol", state.clone(), start) {
                SettlementClaim::Run(guard) => guard.finish_unresolved_at(start),
                _ => panic!("expected initial Run"),
            }
            assert_eq!(tracker.runs(), runs_before + 1);

            // Within the cooldown, repeated requests hit AlreadyTried (anti-DoS bound).
            assert!(matches!(
                tracker.claim_at("carol", state.clone(), start + Duration::from_millis(1)),
                SettlementClaim::AlreadyTried
            ));
            assert_eq!(tracker.runs(), runs_before + 1);

            // Once the cooldown elapses, a later request retries and resolves cleanly.
            match tracker.claim_at("carol", state.clone(), start + cooldown) {
                SettlementClaim::Run(guard) => guard.finish_resolved(),
                _ => panic!("expected retry Run after cooldown"),
            }
            assert_eq!(tracker.runs(), runs_before + 2);
        }
    }
}
