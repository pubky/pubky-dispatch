//! Pure recovery upload pacing, error classification, list preflight, and reply-peer batch
//! planning (Dispatch spec 12.6, Dispatch wire 7.4.14, 7.6).

use std::collections::BTreeSet;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::enc::pubky_key;
use pubky_dispatch_core::http::{ErrorCode, Retry};
use pubky_dispatch_core::ops::{Condition, MAX_BATCH_ENTRIES, OpKind, SignedOp};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::sig::SignedDoc;

use super::{Evidence, lists};
use crate::app::KeptOp;
use crate::app::error::{AppError, Refusal};
use crate::client::Batch;
use crate::error::ClientError;

/// Default backoff when a rate-limit refusal names no `retry_after` duration.
const DEFAULT_RATE_LIMIT_WAIT_MS: u64 = 60_000;

/// Device-clock backoff deadline for recovery uploads (Dispatch wire 7.6). In memory only.
#[derive(Default)]
pub(crate) struct UploadWait {
    until_ms: Option<u64>,
}

impl UploadWait {
    /// Refuse sending a recovery upload while an earlier wait deadline is still in the future.
    pub(crate) fn check_due(&self, now_ms: u64) -> Result<(), AppError> {
        if let Some(until) = self.until_ms.filter(|until| now_ms < *until) {
            return Err(AppError::Refused(Refusal::NotNow(format!(
                "Dispatch wire 7.6: a recovery upload waits {} s more",
                (until - now_ms).div_ceil(1000)
            ))));
        }
        Ok(())
    }

    /// Record an explicit wait deadline from an answer's `retry_after`.
    pub(crate) fn note_until(&mut self, end_ms: u64) {
        self.until_ms = Some(end_ms);
    }

    /// Record the default 60-second backoff from `now_ms`.
    pub(crate) fn note_default(&mut self, now_ms: u64) {
        self.until_ms = Some(now_ms.saturating_add(DEFAULT_RATE_LIMIT_WAIT_MS));
    }

    /// Clear any active backoff deadline (for example when keys are destroyed on leave).
    pub(crate) fn clear(&mut self) {
        self.until_ms = None;
    }
}

/// Validated evidence item ready to stage into the store under its document hash.
pub(super) enum ValidatedEvidence {
    Op { hash: [u8; 32], kept: KeptOp },
    Proof { hash: [u8; 32], proof: SignedDoc },
}

/// Validate one host-supplied [`Evidence`] item for `identity` without touching `App` or the
/// store (Dispatch spec 12.5 step 3, 12.6 step 3).
pub(super) fn validate_evidence_item(
    identity: &[u8; 32],
    item: Evidence,
) -> Result<ValidatedEvidence, AppError> {
    match item {
        Evidence::Op { op, cert, proof } => {
            let usage = |why: &str| AppError::Refused(Refusal::Usage(why.into()));
            let signed =
                SignedOp::peek(&op).map_err(|_| usage("evidence: the operation doesn't read"))?;
            let body = signed.body();
            if !matches!(body.kind, OpKind::RecordPut(_) | OpKind::Claim(_))
                || body.identity != *identity
            {
                return Err(usage(
                    "evidence: only this identity's record.put and claim entries",
                ));
            }
            let writer = AppCert::verify(&cert, identity)
                .map_err(|_| usage("evidence: the certificate doesn't verify"))?;
            if body.app_id != Some(writer.app_id()) {
                return Err(usage("evidence: the certificate isn't the writer's"));
            }
            if let Some(proof) = &proof {
                TransitionProof::peek(proof)
                    .map_err(|_| usage("evidence: the proof doesn't read"))?;
            }
            let hash = op.doc_hash()?;
            Ok(ValidatedEvidence::Op {
                hash,
                kept: KeptOp { op, cert, proof },
            })
        }
        Evidence::Proof(proof) => {
            TransitionProof::peek(&proof).map_err(|_| {
                AppError::Refused(Refusal::Usage("evidence: the proof doesn't read".into()))
            })?;
            Ok(ValidatedEvidence::Proof {
                hash: proof.doc_hash()?,
                proof,
            })
        }
    }
}

/// Verify that `followed_generation` is at least `loss_generation` (Dispatch wire 7.4.14).
pub(super) fn recovery_generation(
    followed_generation: u64,
    loss_generation: u64,
) -> Result<u64, AppError> {
    if followed_generation < loss_generation {
        return Err(super::corrupt());
    }
    Ok(followed_generation)
}

/// Whether an error from a post-read recovery list step should be deferred rather than
/// failing the surrounding feed read (Dispatch spec 12.6 step 2, wire 7.4.14).
pub(super) fn should_defer_list_step_error(error: &AppError) -> bool {
    match error.unkept() {
        AppError::Refused(refusal) => match refusal {
            Refusal::DenyListFull { .. } | Refusal::NotNow(_) => true,
            Refusal::Stopped
            | Refusal::Paused
            | Refusal::Left
            | Refusal::Gone
            | Refusal::RecoveryRequired { .. }
            | Refusal::Approval(_)
            | Refusal::NotJoined
            | Refusal::BackupNamingKey
            | Refusal::Usage(_)
            | Refusal::Certificate { .. }
            | Refusal::CarriedTooLarge { .. }
            | Refusal::DutiesTooLarge { .. }
            | Refusal::WontDeliver(_)
            | Refusal::KeptBatchesAhead(_) => false,
        },
        AppError::Dispatch(_) => true,
        AppError::Transport(_) => error.unkept().failed_on_the_way(),
        AppError::ExpiredUnsent
        | AppError::PushRelay(_)
        | AppError::Store(_)
        | AppError::Protocol(_)
        | AppError::InvalidData(_)
        | AppError::Alarm(_)
        | AppError::NotAnsweringAsAccount { .. }
        | AppError::Kept { .. }
        | AppError::Ahead { .. } => false,
    }
}

/// How [`super::App::upload_here`] handles a `ClientError` from `POST /recovery/upload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UploadErrorDisposition {
    /// Retryable refusal (503 / 429 / unknown retryable code): propagate error and optionally
    /// arm the default 60-second wait when no `retry_after` was supplied.
    Retryable { default_wait: bool },
    /// Service reported the deny list is full by `over` entries.
    DenyListFull(u64),
    /// Terminal Dispatch error code reported via `AppEvent::RecoveryUploaded`.
    Refused(ErrorCode),
    /// Request body exceeded the cap; reported via `AppEvent::RecoveryUploaded`.
    TooLarge,
    /// Non-terminal or unexpected client error: propagate directly.
    Propagate,
}

/// Classify a `ClientError` returned by `POST /recovery/upload` (Dispatch wire 7.6, 7.4.14).
pub(super) fn classify_upload_dispatch_error(error: &ClientError) -> UploadErrorDisposition {
    match error {
        ClientError::Dispatch { retry_after, .. }
        | ClientError::UnknownCode { retry_after, .. }
            if matches!(error.retry(), Some(Retry::Yes | Retry::AfterRetryAfter)) =>
        {
            let default_wait =
                error.retry() == Some(Retry::AfterRetryAfter) && retry_after.is_none();
            UploadErrorDisposition::Retryable { default_wait }
        }
        ClientError::BodyUnread {
            code: ErrorCode::RateLimited,
            retry_after: None,
            ..
        } => UploadErrorDisposition::Retryable { default_wait: true },
        ClientError::Dispatch {
            code: ErrorCode::QuotaExceeded,
            current,
            ..
        } => match pubky_dispatch_core::recovery::deny_over(current) {
            Some(over) => UploadErrorDisposition::DenyListFull(over),
            None => UploadErrorDisposition::Refused(ErrorCode::QuotaExceeded),
        },
        ClientError::Dispatch { code, .. } => UploadErrorDisposition::Refused(*code),
        ClientError::BodyOverCap { .. } => UploadErrorDisposition::TooLarge,
        ClientError::OwnRecoveryRequired { .. }
        | ClientError::DisplayReadPending
        | ClientError::UnknownCode { .. }
        | ClientError::Transport(_)
        | ClientError::BadServiceSignature { .. }
        | ClientError::StaleAnswer { .. }
        | ClientError::BodyUnread { .. }
        | ClientError::Unpinned
        | ClientError::InvalidResponse(_)
        | ClientError::Chain(_)
        | ClientError::Core(_)
        | ClientError::Usage(_) => UploadErrorDisposition::Propagate,
    }
}

/// Whether any outstanding batch contains an unanswered kept-peer or deny removal that must
/// settle before submitting recovery lists (Dispatch spec 12.6 step 3).
pub(super) fn has_blocking_list_removal(batches: &[Batch]) -> bool {
    batches.iter().any(|batch| {
        batch.ops().iter().any(|op| {
            matches!(
                op.body().kind,
                OpKind::AllowDelete {
                    reason: PeerReason::Kept,
                    ..
                } | OpKind::DenyDelete { .. }
            )
        })
    })
}

/// Selection of the recovery list upload cursor from permissions and stored state.
pub(super) enum ListCursorSelection {
    Nothing,
    NotNow(&'static str),
    Cursor(lists::ListCursor),
}

/// Select the recovery list cursor from current permissions, any stored cursor, and whether
/// deny entries are present (Dispatch spec 12.6 step 2, Dispatch wire 7.4.14).
pub(super) fn select_list_cursor(
    manage: bool,
    read: bool,
    pending: Option<lists::ListCursor>,
    has_denies: bool,
) -> ListCursorSelection {
    if pending.is_none() && !manage && !(read && has_denies) {
        return ListCursorSelection::Nothing;
    }
    let cursor = pending.unwrap_or_else(|| lists::ListCursor::new(manage));
    if (cursor.owes_kept_peers() && !manage) || !(manage || read) {
        return ListCursorSelection::NotNow(
            "the current certificate cannot submit the pending recovery lists",
        );
    }
    ListCursorSelection::Cursor(cursor)
}

/// Result of pre-checking deny-list capacity and serializing the next list upload page.
pub(super) enum ListPagePlan {
    DenyListFull {
        over: u64,
    },
    Page {
        body: Vec<u8>,
        step: lists::ListStep,
        cap: usize,
    },
}

/// Pre-check deny-list capacity against [`pubky_dispatch_core::ops::MAX_DENY`] and, only when
/// within capacity, query `cap` and serialize the next list upload page (Dispatch wire 7.4.14).
pub(super) fn plan_list_page(
    cursor: &lists::ListCursor,
    input: &lists::ListInput,
    left: &lists::LeftOut,
    cap: impl FnOnce() -> Result<usize, AppError>,
) -> Result<ListPagePlan, AppError> {
    let denies = input
        .denied()?
        .into_iter()
        .filter(|peer| !left.deny.contains(peer))
        .count();
    let over = u64::try_from(denies)
        .unwrap_or(u64::MAX)
        .saturating_sub(pubky_dispatch_core::ops::MAX_DENY);
    if over > 0 {
        return Ok(ListPagePlan::DenyListFull { over });
    }
    let cap = cap()?;
    let (body, step) = cursor.page(input, cap, left)?;
    Ok(ListPagePlan::Page { body, step, cap })
}

/// Whether the waiting backoff window after a refused recovery list upload is still active.
pub(super) fn list_wait_active(wait_since: Option<u64>, now_ms: u64) -> bool {
    wait_since
        .is_some_and(|since| since <= now_ms && now_ms < since.saturating_add(lists::WAIT_RETRY_MS))
}

/// Filter denied peers out of `reply_peers` and build the next bounded chunk of `AllowPut(Reply)`
/// operations (at most [`MAX_BATCH_ENTRIES`]).
pub(super) fn plan_reply_peer_chunk(
    reply_peers: &mut Vec<String>,
    denied: &BTreeSet<String>,
) -> Result<Vec<(Vec<Condition>, OpKind)>, AppError> {
    reply_peers.retain(|who| !denied.contains(who));
    if reply_peers.is_empty() {
        return Ok(Vec::new());
    }
    let take = reply_peers.len().min(MAX_BATCH_ENTRIES);
    reply_peers
        .iter()
        .take(take)
        .map(|who| {
            pubky_key(who).map(|pubky| {
                (
                    Vec::<Condition>::new(),
                    OpKind::AllowPut {
                        pubky,
                        reason: PeerReason::Reply,
                    },
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| super::corrupt())
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::enc::pubky_id;
    use serde_json::json;

    use super::*;
    use crate::error::StoreError;

    #[test]
    fn test_upload_wait_deadline_and_default_backoff() {
        let mut wait = UploadWait::default();
        assert!(wait.check_due(1_000).is_ok());

        wait.note_until(2_500);
        // Ceiling seconds: 1,500 ms -> 2 s; 1 ms -> 1 s; exact deadline -> due.
        let err = wait.check_due(1_000).unwrap_err();
        assert!(err.to_string().contains("2 s more"), "{err}");
        let err = wait.check_due(2_499).unwrap_err();
        assert!(err.to_string().contains("1 s more"), "{err}");
        assert!(wait.check_due(2_500).is_ok());

        wait.note_default(10_000);
        assert!(
            wait.check_due(10_000 + DEFAULT_RATE_LIMIT_WAIT_MS - 1)
                .is_err()
        );
        assert!(wait.check_due(10_000 + DEFAULT_RATE_LIMIT_WAIT_MS).is_ok());

        wait.note_default(20_000);
        assert!(wait.check_due(20_001).is_err());
        wait.clear();
        assert!(wait.check_due(20_001).is_ok());
    }

    #[test]
    fn test_recovery_generation_evidence_validation_and_list_error_deferral() {
        use crate::error::TransportError;

        assert_eq!(recovery_generation(3, 2).unwrap(), 3);
        assert_eq!(recovery_generation(2, 2).unwrap(), 2);
        assert!(matches!(
            recovery_generation(1, 2),
            Err(AppError::Store(StoreError::Corrupt))
        ));

        // Corrupt evidence proof or op is refused as Refusal::Usage without App.
        let bogus = SignedDoc::from_parts(b"not-json", &[1; 64]);
        let Err(err) = validate_evidence_item(&[1; 32], Evidence::Proof(bogus.clone())) else {
            panic!("expected usage refusal for invalid proof");
        };
        assert!(matches!(err, AppError::Refused(Refusal::Usage(_))), "{err}");
        let Err(err) = validate_evidence_item(
            &[1; 32],
            Evidence::Op {
                op: bogus.clone(),
                cert: bogus,
                proof: None,
            },
        ) else {
            panic!("expected usage refusal for invalid op");
        };
        assert!(matches!(err, AppError::Refused(Refusal::Usage(_))), "{err}");

        // List step error deferral: DenyListFull, NotNow, Dispatch, and network failures defer;
        // GaveWay, Store, Alarm, and other Refusal variants do not.
        assert!(should_defer_list_step_error(&AppError::Refused(
            Refusal::DenyListFull { over: 1 }
        )));
        assert!(should_defer_list_step_error(&AppError::Refused(
            Refusal::NotNow("later".into())
        )));
        assert!(should_defer_list_step_error(&AppError::Transport(
            TransportError::Timeout
        )));
        assert!(!should_defer_list_step_error(&AppError::Transport(
            TransportError::GaveWay
        )));
        assert!(!should_defer_list_step_error(&AppError::Store(
            StoreError::Unavailable
        )));
        assert!(!should_defer_list_step_error(&AppError::Refused(
            Refusal::Stopped
        )));
    }

    #[test]
    fn test_classify_upload_dispatch_error_variants() {
        let rate_limited_no_retry = ClientError::Dispatch {
            status: 429,
            code: ErrorCode::RateLimited,
            message: "slow".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        };
        assert_eq!(
            classify_upload_dispatch_error(&rate_limited_no_retry),
            UploadErrorDisposition::Retryable { default_wait: true }
        );

        let rate_limited_with_retry = ClientError::Dispatch {
            status: 429,
            code: ErrorCode::RateLimited,
            message: "slow".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: Some(5),
            head_present: false,
        };
        assert_eq!(
            classify_upload_dispatch_error(&rate_limited_with_retry),
            UploadErrorDisposition::Retryable {
                default_wait: false
            }
        );

        let unread_rate_limit = ClientError::BodyUnread {
            status: 429,
            code: ErrorCode::RateLimited,
            retry_after: None,
        };
        assert_eq!(
            classify_upload_dispatch_error(&unread_rate_limit),
            UploadErrorDisposition::Retryable { default_wait: true }
        );

        let deny_full = ClientError::Dispatch {
            status: 403,
            code: ErrorCode::QuotaExceeded,
            message: "full".into(),
            current: json!({ "limit": "deny", "over": 2 }),
            known_version: None,
            retry_after: None,
            head_present: false,
        };
        assert_eq!(
            classify_upload_dispatch_error(&deny_full),
            UploadErrorDisposition::DenyListFull(2)
        );

        let quota_other = ClientError::Dispatch {
            status: 403,
            code: ErrorCode::QuotaExceeded,
            message: "full".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        };
        assert_eq!(
            classify_upload_dispatch_error(&quota_other),
            UploadErrorDisposition::Refused(ErrorCode::QuotaExceeded)
        );

        let over_cap = ClientError::BodyOverCap { cap: 1_000 };
        assert_eq!(
            classify_upload_dispatch_error(&over_cap),
            UploadErrorDisposition::TooLarge
        );

        let invalid = ClientError::InvalidResponse("bad".into());
        assert_eq!(
            classify_upload_dispatch_error(&invalid),
            UploadErrorDisposition::Propagate
        );
    }

    #[test]
    fn test_list_cursor_selection_and_wait_window() {
        assert!(matches!(
            select_list_cursor(false, false, None, true),
            ListCursorSelection::Nothing
        ));
        assert!(matches!(
            select_list_cursor(false, true, None, false),
            ListCursorSelection::Nothing
        ));
        assert!(matches!(
            select_list_cursor(false, true, None, true),
            ListCursorSelection::Cursor(_)
        ));
        assert!(matches!(
            select_list_cursor(false, true, Some(lists::ListCursor::new(true)), true),
            ListCursorSelection::NotNow(_)
        ));

        assert!(!list_wait_active(None, 5_000));
        assert!(list_wait_active(Some(5_000), 5_000));
        assert!(list_wait_active(
            Some(5_000),
            5_000 + lists::WAIT_RETRY_MS - 1
        ));
        assert!(!list_wait_active(Some(5_000), 5_000 + lists::WAIT_RETRY_MS));
        // Clock moved backward does not hold wait active.
        assert!(!list_wait_active(Some(5_000), 4_999));
    }

    #[test]
    fn test_plan_reply_peer_chunk_filters_denied_and_bounds_chunk() {
        let total = u8::try_from(MAX_BATCH_ENTRIES + 4).unwrap();
        let mut peers: Vec<String> = (0..total).map(|i| pubky_id(&[i; 32])).collect();
        let denied = BTreeSet::from([pubky_id(&[0; 32]), pubky_id(&[2; 32])]);
        let ops = plan_reply_peer_chunk(&mut peers, &denied).unwrap();
        assert_eq!(peers.len(), MAX_BATCH_ENTRIES + 2);
        assert_eq!(ops.len(), MAX_BATCH_ENTRIES);
        assert_eq!(
            ops[0].1,
            OpKind::AllowPut {
                pubky: [1; 32],
                reason: PeerReason::Reply,
            }
        );
        assert_eq!(
            ops[1].1,
            OpKind::AllowPut {
                pubky: [3; 32],
                reason: PeerReason::Reply,
            }
        );

        // Corrupt key string returns StoreError::Corrupt.
        let mut bad = vec!["not-a-valid-pubky".to_owned()];
        assert!(matches!(
            plan_reply_peer_chunk(&mut bad, &BTreeSet::new()),
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }
}
