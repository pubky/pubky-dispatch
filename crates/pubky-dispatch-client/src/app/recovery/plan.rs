//! Pure recovery upload pacing, error classification, list preflight, and reply-peer batch
//! planning (Dispatch spec 12.6, Dispatch wire 7.4.14, 7.6).

use std::collections::BTreeSet;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::enc::pubky_key;
use pubky_dispatch_core::http::{ErrorCode, Retry};
use pubky_dispatch_core::ops::{Condition, MAX_BATCH_ENTRIES, OpKind};

use super::lists;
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
    pub(super) fn check_due(&self, now_ms: u64) -> Result<(), AppError> {
        if let Some(until) = self.until_ms.filter(|until| now_ms < *until) {
            return Err(AppError::Refused(Refusal::NotNow(format!(
                "Dispatch wire 7.6: a recovery upload waits {} s more",
                (until - now_ms).div_ceil(1000)
            ))));
        }
        Ok(())
    }

    /// Record an explicit wait deadline from an answer's `retry_after`.
    pub(super) fn note_until(&mut self, end_ms: u64) {
        self.until_ms = Some(end_ms);
    }

    /// Record the default 60-second backoff from `now_ms`.
    pub(super) fn note_default(&mut self, now_ms: u64) {
        self.until_ms = Some(now_ms.saturating_add(DEFAULT_RATE_LIMIT_WAIT_MS));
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
        _ => UploadErrorDisposition::Propagate,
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
