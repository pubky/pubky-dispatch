//! Pure provider-move, kept-batch carry, list-diff, and account-erasure transition logic
//! (Dispatch spec 12.2, 12.5, 12.6, 12.7).
//!
//! Functions in this module depend only on core protocol types and snapshots; they never
//! touch `App`, `Tx`, `Reader`, or `StateStore` so every branch can be tested synchronously.

use std::collections::BTreeSet;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{Condition, OpKind};
use pubky_dispatch_core::records::{Freeze, IdentityDoc, Inbox, VersionOrder};
use pubky_dispatch_core::sig::SignedDoc;

use super::{
    Carry, ERASURE_TRIES, ERASURE_TRY_SPACING_MS, ERASURE_WAIT_MS, ErasingRecord, GoneReason,
    ListsCopy, MoveRecord, MoveStep, NotCurrent, ProviderStatus, ops_of,
};
use crate::app::error::AppError;
use crate::app::events::AppEvent;
use crate::app::health::RecoveryNotice;
use crate::app::push::PushRecord;
use crate::app::state::Meta;
use crate::client::Batch;
use crate::client::answers::AllowList;
use crate::error::ClientError;

/// Map a `RecoveryRequired` error to [`ProviderStatus::RecoveryRequired`] when the current
/// provider has not been superseded and a recovery notice is held.
pub(super) fn recovery_refusal_status(
    error: &AppError,
    superseded: bool,
    recovery_required: Option<RecoveryNotice>,
) -> Option<ProviderStatus> {
    if error.unkept().code() != Some(ErrorCode::RecoveryRequired) || superseded {
        return None;
    }
    recovery_required.map(|notice| ProviderStatus::RecoveryRequired {
        generation: notice.generation,
        permanent: notice.permanent,
    })
}

/// Verify the signed freeze carried inside a `410 moved` response's `current` object
/// (Dispatch wire 3.6, 7.6).
pub(super) fn verify_moved_freeze(
    current: &serde_json::Value,
    identity: &[u8; 32],
) -> Result<Freeze, AppError> {
    current
        .get("freeze")
        .and_then(|value| SignedDoc::from_strict_value(value).ok())
        .and_then(|signed| Freeze::verify(&signed, identity).ok())
        .ok_or_else(|| {
            AppError::InvalidData(
                "Dispatch wire 3.6: a 410 moved whose freeze doesn't verify with the identity key"
                    .into(),
            )
        })
}

/// Compare `doc` against `newest` during a leave without taking `doc` as the own copy.
/// Updates `newest` when `doc` is a valid successor; returns `false` on equivocation or an
/// invalid successor so the caller knows no single newest document was established.
pub(super) fn compare_own_doc_during_leave(newest: &mut IdentityDoc, doc: IdentityDoc) -> bool {
    match newest.compare(&doc) {
        VersionOrder::Newer if newest.check_successor(&doc).is_ok() => {
            *newest = doc;
            true
        }
        VersionOrder::Newer | VersionOrder::Equivocation => false,
        VersionOrder::Older | VersionOrder::Same | VersionOrder::SameBody => true,
    }
}

/// How to follow a later generation announced by `own_doc` when no move is in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum GenerationFollow {
    /// The document declares a provider loss covering the followed generation.
    Loss,
    /// Follow the later generation as an unseen move or key change from the switch step.
    Move(MoveRecord),
}

/// Classify a later generation in `doc` as either a provider loss or an unseen move/key change
/// (Dispatch spec 8.1, 12.5, 12.6).
pub(super) fn classify_generation_follow(
    doc: &IdentityDoc,
    followed_generation: u64,
) -> GenerationFollow {
    if doc
        .body()
        .recovery_from
        .is_some_and(|lost| lost >= followed_generation)
    {
        GenerationFollow::Loss
    } else {
        GenerationFollow::Move(MoveRecord {
            freeze: None,
            from_generation: followed_generation,
            step: MoveStep::Uploaded,
            batch: Vec::new(),
        })
    }
}

/// Classify the answer of a recovery evidence upload into its host event or retryable error.
pub(super) fn classify_upload_outcome(
    answer: Result<(Option<u64>, Option<u64>), ClientError>,
) -> Result<AppEvent, AppError> {
    let code = match answer {
        Ok((heads, proofs)) => {
            return Ok(AppEvent::EvidenceUploaded {
                heads: heads.unwrap_or(0),
                proofs: proofs.unwrap_or(0),
            });
        }
        Err(ClientError::Dispatch { code, .. }) => code,
        // The same bytes can never be sent; report the refusal and keep the evidence
        // as after an authenticated too_large answer (Dispatch wire 7.1, 7.4.14).
        Err(ClientError::BodyOverCap { .. }) => ErrorCode::TooLarge,
        Err(
            error @ (ClientError::OwnRecoveryRequired { .. }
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
            | ClientError::Usage(_)),
        ) => return Err(error.into()),
    };
    Ok(AppEvent::EvidenceRefused {
        code: code.as_str().to_owned(),
    })
}

/// If `kept` carries an `app.put` whose record differs from `held_record`, return updated
/// operations replacing every `app.put` record with `held_record`; otherwise return `None`.
pub(super) fn refresh_registration_ops(
    kept: &Batch,
    held_record: &SignedDoc,
) -> Option<Vec<(Vec<Condition>, OpKind)>> {
    let ops = ops_of(kept);
    let carries_held = ops.iter().all(|(_, op)| {
        if let OpKind::AppPut { record } = op {
            record == held_record
        } else {
            true
        }
    });
    if carries_held {
        return None;
    }
    Some(
        ops.into_iter()
            .map(|(conditions, op)| {
                if matches!(op, OpKind::AppPut { .. }) {
                    (
                        conditions,
                        OpKind::AppPut {
                            record: held_record.clone(),
                        },
                    )
                } else {
                    (conditions, op)
                }
            })
            .collect(),
    )
}

/// Result of validating an incoming signed freeze against the followed generation and any
/// stored move record (Dispatch wire 3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FreezeAction {
    /// Already followed, identical to the held freeze, or past switching.
    Ignore,
    /// Valid new freeze to persist as the active move record.
    Accept(MoveRecord),
}

/// Stateless pre-check of a signed freeze before any store read (Dispatch wire 3.6):
/// returns `Ok(false)` when already followed, `Ok(true)` when eligible to check against
/// stored move state, or `Err(InvalidData)` for another identity or a skipped generation.
pub(super) fn check_freeze_eligibility(
    freeze: &Freeze,
    identity: &[u8; 32],
    followed_generation: u64,
) -> Result<bool, AppError> {
    if freeze.body().identity != *identity {
        return Err(AppError::InvalidData(
            "Dispatch wire 3.6: a freeze of another identity".into(),
        ));
    }
    let next = freeze.body().next_generation;
    if next <= followed_generation {
        return Ok(false);
    }
    if followed_generation.checked_add(1) != Some(next) {
        return Err(AppError::InvalidData(
            "Dispatch wire 3.6: a freeze whose next_generation isn't the followed one plus one"
                .into(),
        ));
    }
    Ok(true)
}

/// Decide whether an eligible freeze starts or updates the active [`MoveRecord`] given the
/// stored move record `held`, if any (Dispatch wire 3.6).
pub(super) fn accept_freeze(
    freeze: &Freeze,
    followed_generation: u64,
    held: Option<&MoveRecord>,
) -> FreezeAction {
    if let Some(held) = held {
        let same = held.freeze.as_ref() == Some(freeze.signed());
        if same || held.step >= MoveStep::Switched {
            return FreezeAction::Ignore;
        }
    }
    FreezeAction::Accept(MoveRecord {
        freeze: Some(freeze.signed().clone()),
        from_generation: followed_generation,
        step: MoveStep::Seen,
        batch: Vec::new(),
    })
}

/// The generation a move targets: the followed generation once switched, else the freeze's
/// `next_generation` or the generation after the one followed.
pub(super) fn move_target(
    mv: &MoveRecord,
    freeze: Option<&Freeze>,
    followed_generation: u64,
) -> u64 {
    if mv.step >= MoveStep::Switched {
        return followed_generation;
    }
    freeze.map_or_else(
        || followed_generation.saturating_add(1),
        |f| f.body().next_generation,
    )
}

/// Whether `own_doc` supersedes `mv`: a declared loss of the source generation, a different
/// target service at the freeze's generation, or a later generation than the move targets
/// (Dispatch spec 12.5 "Abort"). Evaluates `provider_superseded` lazily only once switched.
pub(super) fn move_superseded(
    mv: &MoveRecord,
    freeze: Option<&Freeze>,
    own_doc: &IdentityDoc,
    provider_superseded: impl FnOnce() -> bool,
) -> bool {
    if mv.step >= MoveStep::Switched {
        return provider_superseded();
    }
    let lost = own_doc
        .body()
        .recovery_from
        .is_some_and(|lost| lost >= mv.from_generation);
    let Some(freeze) = freeze else {
        return lost;
    };
    let next = freeze.body().next_generation;
    let generation = own_doc.generation();
    generation > next || (generation == next && (lost || own_doc.inbox() != freeze.next()))
}

/// Whether `doc` names a later generation or another service than `meta` follows.
pub(super) fn identity_elsewhere(doc: &IdentityDoc, meta: &Meta) -> bool {
    doc.generation() > meta.generation || doc.inbox() != &Inbox::new(&meta.origin, meta.service_key)
}

/// Interpret a `403 not_current` answer against `doc`, the newest own `identity.json`.
pub(super) fn classify_not_current(
    doc: &IdentityDoc,
    cert_hash: [u8; 32],
    meta: &Meta,
    headed: bool,
) -> NotCurrent {
    let app_id = &meta.app_id;
    if identity_elsewhere(doc, meta) {
        NotCurrent::Elsewhere
    } else if crate::app::App::own_unlisted_in(doc, app_id) {
        NotCurrent::Out
    } else if doc.listed_cert(app_id) != Some(cert_hash) {
        NotCurrent::Renewed
    } else if headed {
        NotCurrent::Out
    } else {
        NotCurrent::Unexplained
    }
}

/// How an in-flight `pending_effect` is handled when following a provider change or loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PendingEffectAction {
    Keep,
    Drop { report_attempts: bool },
}

/// Decide whether an in-flight `pending_effect` is kept or dropped for `carry`
/// (Dispatch spec 12.5, 12.6).
pub(super) fn decide_pending_effect(carry: Carry) -> PendingEffectAction {
    match carry {
        Carry::ResendFirst => PendingEffectAction::Keep,
        Carry::ReadToEnd => PendingEffectAction::Drop {
            report_attempts: false,
        },
        Carry::AfterLoss => PendingEffectAction::Drop {
            report_attempts: true,
        },
    }
}

/// Inputs to deciding what happens to one kept batch during a provider change or loss.
#[derive(Clone, Copy, Debug)]
pub(super) struct KeptBatchInputs {
    pub(super) carry: Carry,
    pub(super) applied_by_old_service: bool,
    pub(super) never_sent: bool,
    pub(super) has_record_deletion: bool,
}

/// Disposition of one kept batch during [`super::App::carry_kept_writes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KeptBatchDecision {
    SettleApplied,
    KeepAsIs,
    Drop,
    ReSign,
}

/// Decide how to carry one kept batch across a provider change or loss (Dispatch spec 12.5
/// "Kept batches", 12.6 step 5, 10.4 "After a provider loss"):
///
/// - The chain holds the batch ID its bytes carry, which re-signing changed, while the batch
///   stays kept under the ID it was first kept under (`kept.rs`); if the old service applied
///   it, settle it directly.
/// - A batch never sent has no answer to wait for: re-sign it for the new generation so it
///   sends as a first send, never resending its old bytes.
/// - A displaced record replacement only needs its original answer; a lost provider's missing
///   proof cannot establish that it refused the write, so drop it after a loss or once the
///   replay window expires (`answer_decides`).
/// - After a provider loss, drop batches carrying claim attempts or history records, because
///   the root a history record would name knows nothing of those the lost service alone knew
///   of (Dispatch spec 10.4).
pub(super) fn decide_kept_batch(
    inputs: KeptBatchInputs,
    answer_decides: impl FnOnce() -> bool,
    has_loss_drop_ops: impl FnOnce() -> bool,
) -> KeptBatchDecision {
    if inputs.applied_by_old_service {
        return KeptBatchDecision::SettleApplied;
    }
    let resend_first = inputs.carry == Carry::ResendFirst;
    if (resend_first || inputs.has_record_deletion) && !inputs.never_sent {
        if (inputs.has_record_deletion && inputs.carry == Carry::AfterLoss) || !answer_decides() {
            return KeptBatchDecision::Drop;
        }
        return KeptBatchDecision::KeepAsIs;
    }
    if inputs.carry == Carry::AfterLoss && has_loss_drop_ops() {
        return KeptBatchDecision::Drop;
    }
    KeptBatchDecision::ReSign
}

/// Inputs to comparing the new service's admission lists against the app's local copy.
pub(super) struct ListDiffInputs<'a> {
    pub(super) manage: bool,
    pub(super) add_back: bool,
    pub(super) codes: bool,
    pub(super) app_id: [u8; 16],
    pub(super) own_doc: &'a IdentityDoc,
    pub(super) held: &'a AllowList,
    pub(super) copy: &'a ListsCopy,
    pub(super) restored_kept: &'a BTreeSet<[u8; 32]>,
    pub(super) owed_contributed_kept: &'a BTreeSet<[u8; 32]>,
}

/// Planned reconciliation ops and event counts for [`super::App::compare_lists`].
#[derive(Debug, PartialEq)]
pub(super) struct ListDiffPlan {
    pub(super) ops: Vec<OpKind>,
    pub(super) added: u64,
    pub(super) unverified_kept_peers: u64,
    pub(super) withdrawn_codes: u64,
}

impl ListDiffPlan {
    pub(super) fn is_empty(&self) -> bool {
        self.ops.is_empty() && self.unverified_kept_peers == 0
    }
}

/// Compute the deny-before-kept reconciliation ops, unverified kept peer count, and invite
/// code withdrawals (Dispatch spec 12.4, 12.5 step 4, 12.6 step 2).
pub(super) fn plan_list_diff(inputs: ListDiffInputs<'_>) -> ListDiffPlan {
    let mut ops = Vec::new();
    let mut added = 0u64;
    let mut unverified_kept_peers = 0u64;
    if inputs.manage {
        // Deny entries go first: the batches stop at the first refusal, so a kept peer
        // the copy also denies never lands before its deny entry (Dispatch spec 12.5 step 4).
        for pubky in inputs
            .copy
            .deny
            .iter()
            .filter(|p| inputs.add_back && !inputs.held.deny.contains(p))
        {
            ops.push(OpKind::DenyPut { pubky: *pubky });
            added = added.saturating_add(1);
        }
        let mut kept: BTreeSet<_> = inputs.held.kept_peers().collect();
        for pubky in &inputs.copy.kept {
            if kept.remove(pubky) || inputs.restored_kept.contains(pubky) || !inputs.add_back {
                continue;
            }
            ops.push(OpKind::AllowPut {
                pubky: *pubky,
                reason: PeerReason::Kept,
            });
            added = added.saturating_add(1);
        }
        if !inputs.add_back {
            for pubky in inputs.owed_contributed_kept {
                kept.remove(pubky);
            }
        }
        unverified_kept_peers = u64::try_from(kept.len()).unwrap_or(u64::MAX);
    }
    let mut withdrawn_codes = 0u64;
    if inputs.codes {
        for code in &inputs.held.invite_codes {
            let planted =
                code.written_by == inputs.app_id && !inputs.copy.codes.contains(&code.code_hash);
            let stale = inputs.own_doc.listed_cert(&code.written_by).is_none();
            if planted || stale {
                ops.push(OpKind::InviteCodeDelete {
                    code_hash: code.code_hash,
                });
                withdrawn_codes = withdrawn_codes.saturating_add(1);
            }
        }
    }
    ListDiffPlan {
        ops,
        added,
        unverified_kept_peers,
        withdrawn_codes,
    }
}

/// Result of advancing the unsigned-404 erasure wait counter at `now_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ErasureStep {
    pub(super) record: ErasingRecord,
    pub(super) reached_threshold: bool,
}

/// Advance the erasure-wait record for an unsigned `404` with no published `identity.json`
/// (Dispatch spec 12.7). A try sooner than [`ERASURE_TRY_SPACING_MS`] adds nothing; a clock
/// moving backward restarts the wait.
pub(super) fn erasure_step(current: Option<ErasingRecord>, now_ms: u64) -> ErasureStep {
    let first = ErasingRecord {
        since_ms: now_ms,
        last_ms: now_ms,
        tries: 1,
    };
    let record = match current {
        Some(seen) if now_ms >= seen.last_ms && now_ms >= seen.since_ms => {
            if now_ms.saturating_sub(seen.last_ms) >= ERASURE_TRY_SPACING_MS {
                ErasingRecord {
                    last_ms: now_ms,
                    tries: seen.tries.saturating_add(1),
                    ..seen
                }
            } else {
                seen
            }
        }
        Some(_) | None => first,
    };
    let reached_threshold =
        record.tries >= ERASURE_TRIES && now_ms.saturating_sub(record.since_ms) >= ERASURE_WAIT_MS;
    ErasureStep {
        record,
        reached_threshold,
    }
}

/// Whether `candidate` revives an erased account for `app_id`: no older than `held` in
/// version or generation, lists `app_id`, and does not list it in `removed` (Dispatch spec 12.7).
pub(super) fn can_revive_erased(
    held: &IdentityDoc,
    candidate: &IdentityDoc,
    app_id: &[u8; 16],
) -> bool {
    candidate.version() >= held.version()
        && candidate.generation() >= held.generation()
        && candidate.listed_cert(app_id).is_some()
        && !candidate.lists_removed(app_id)
}

/// How stored push state is updated when an app marks itself gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PushOnGone {
    KeepUnchanged,
    ClearSession(PushRecord),
    DeleteAll,
}

/// Decide how stored push state is updated when an app marks itself gone
/// (Dispatch spec 12.7).
pub(super) fn push_on_gone(reason: GoneReason, held: Option<PushRecord>) -> PushOnGone {
    match (reason, held) {
        (GoneReason::Erased, Some(mut record)) => {
            record.push_key = None;
            record.handle = None;
            record.set = false;
            record.handles = 0;
            record.replacing = None;
            PushOnGone::ClearSession(record)
        }
        (GoneReason::Erased, None) => PushOnGone::KeepUnchanged,
        (GoneReason::NotCurrent, Some(_) | None) => PushOnGone::DeleteAll,
    }
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::admission::PeerEntry;
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{
        FreezeBody, IdentityBody, IdentityPolicy, ListedApp, RemovedApp,
    };

    use super::*;
    use crate::client::answers::InviteCodeStatus;

    fn make_doc(
        key: &IdentityKey,
        generation: u64,
        version: u64,
        inbox: Inbox,
        change: impl FnOnce(&mut IdentityBody),
    ) -> IdentityDoc {
        let mut body = IdentityBody::first(key.public(), [1; 16], inbox, IdentityPolicy::default());
        body.generation = generation;
        body.version = version;
        change(&mut body);
        IdentityDoc::sign(key, body).unwrap()
    }

    fn make_freeze(key: &IdentityKey, next_generation: u64, next: Inbox) -> Freeze {
        let body = FreezeBody {
            identity: key.public(),
            inbox: next,
            next_generation,
            issued_at: 1_000,
            nonce: [10; 16],
        };
        Freeze::sign(key, body).unwrap()
    }

    #[test]
    fn test_validate_freeze_target_and_supersession() {
        let id = IdentityKey::from_secret([1; 32]);
        let other = IdentityKey::from_secret([2; 32]);
        let next_inbox = Inbox::new("https://next.example", [5; 32]);
        let alt_inbox = Inbox::new("https://alt.example", [6; 32]);
        let freeze_g2 = make_freeze(&id, 2, next_inbox.clone());
        let freeze_g3 = make_freeze(&id, 3, next_inbox.clone());
        let freeze_other = make_freeze(&other, 2, next_inbox.clone());

        // Wrong identity and skipped generation are rejected before any store read.
        assert!(check_freeze_eligibility(&freeze_other, &id.public(), 1).is_err());
        assert!(check_freeze_eligibility(&freeze_g3, &id.public(), 1).is_err());

        // Already-followed generation is ignored without any store read.
        assert!(!check_freeze_eligibility(&freeze_g2, &id.public(), 2).unwrap());
        assert!(check_freeze_eligibility(&freeze_g2, &id.public(), 1).unwrap());

        // Fresh valid freeze is accepted at MoveStep::Seen.
        let FreezeAction::Accept(mv) = accept_freeze(&freeze_g2, 1, None) else {
            panic!("expected FreezeAction::Accept");
        };
        assert_eq!(mv.from_generation, 1);
        assert_eq!(mv.step, MoveStep::Seen);
        assert_eq!(move_target(&mv, Some(&freeze_g2), 1), 2);

        // Same freeze is ignored while pre-switch; once switched, even a different eligible
        // freeze is ignored and `move_target` stays at the followed generation without a freeze.
        assert_eq!(
            accept_freeze(&freeze_g2, 1, Some(&mv)),
            FreezeAction::Ignore
        );
        assert_eq!(move_target(&mv, None, 1), 2);
        let mut switched = mv.clone();
        switched.step = MoveStep::Switched;
        assert_eq!(
            accept_freeze(&freeze_g3, 2, Some(&switched)),
            FreezeAction::Ignore
        );
        let switched_without_freeze = MoveRecord {
            freeze: None,
            ..switched.clone()
        };
        assert_eq!(move_target(&switched_without_freeze, None, 2), 2);

        // Matching doc at next generation does not supersede (and does not call provider_superseded);
        // alt inbox, loss, or gen 3 does.
        let matching = make_doc(&id, 2, 2, next_inbox.clone(), |_| {});
        assert!(!move_superseded(&mv, Some(&freeze_g2), &matching, || {
            panic!("provider_superseded should not run before switching")
        }));
        assert!(move_superseded(
            &switched,
            Some(&freeze_g2),
            &matching,
            || true
        ));
        let different_service = make_doc(&id, 2, 2, alt_inbox, |_| {});
        assert!(move_superseded(
            &mv,
            Some(&freeze_g2),
            &different_service,
            || false
        ));
        let declared_loss = make_doc(&id, 2, 2, next_inbox.clone(), |b| {
            b.recovery_from = Some(1);
        });
        assert!(move_superseded(
            &mv,
            Some(&freeze_g2),
            &declared_loss,
            || false
        ));
        let later_gen = make_doc(&id, 3, 3, next_inbox, |_| {});
        assert!(move_superseded(&mv, Some(&freeze_g2), &later_gen, || false));
    }

    #[test]
    fn test_classify_not_current_covers_every_outcome() {
        let id = IdentityKey::from_secret([1; 32]);
        let app_id = [4; 16];
        let cert_a = [10; 32];
        let cert_b = [11; 32];
        let inbox = Inbox::new("https://dispatch.example", [9; 32]);
        let meta = Meta {
            identity: id.public(),
            app_id,
            origin: "https://dispatch.example".to_owned(),
            service_key: [9; 32],
            generation: 1,
        };

        let elsewhere = make_doc(&id, 2, 2, inbox.clone(), |_| {});
        assert_eq!(
            classify_not_current(&elsewhere, cert_a, &meta, true),
            NotCurrent::Elsewhere
        );

        let unlisted = make_doc(&id, 1, 2, inbox.clone(), |_| {});
        assert_eq!(
            classify_not_current(&unlisted, cert_a, &meta, false),
            NotCurrent::Out
        );

        let removed = make_doc(&id, 1, 2, inbox.clone(), |b| {
            b.removed.push(RemovedApp {
                app_id,
                distrust_from: 100,
            });
        });
        assert_eq!(
            classify_not_current(&removed, cert_a, &meta, false),
            NotCurrent::Out
        );

        let renewed = make_doc(&id, 1, 2, inbox.clone(), |b| {
            b.apps.push(ListedApp {
                app_id,
                cert: cert_b,
            });
        });
        assert_eq!(
            classify_not_current(&renewed, cert_a, &meta, true),
            NotCurrent::Renewed
        );

        let listed = make_doc(&id, 1, 2, inbox, |b| {
            b.apps.push(ListedApp {
                app_id,
                cert: cert_a,
            });
        });
        assert_eq!(
            classify_not_current(&listed, cert_a, &meta, true),
            NotCurrent::Out
        );
        assert_eq!(
            classify_not_current(&listed, cert_a, &meta, false),
            NotCurrent::Unexplained
        );
    }

    #[test]
    fn test_carry_kept_batch_and_pending_effect_decisions() {
        assert_eq!(
            decide_pending_effect(Carry::ResendFirst),
            PendingEffectAction::Keep
        );
        assert_eq!(
            decide_pending_effect(Carry::ReadToEnd),
            PendingEffectAction::Drop {
                report_attempts: false
            }
        );
        assert_eq!(
            decide_pending_effect(Carry::AfterLoss),
            PendingEffectAction::Drop {
                report_attempts: true
            }
        );

        // Already applied at old service always settles without inspecting ops or window.
        let mut ops_checked = false;
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::AfterLoss,
                    applied_by_old_service: true,
                    never_sent: false,
                    has_record_deletion: true,
                },
                || panic!("answer_decides should not run when already applied"),
                || {
                    ops_checked = true;
                    true
                }
            ),
            KeptBatchDecision::SettleApplied
        );
        assert!(!ops_checked);

        // ResendFirst keeps fresh sent batches as-is and drops expired ones; never-sent re-signs.
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::ResendFirst,
                    applied_by_old_service: false,
                    never_sent: false,
                    has_record_deletion: false,
                },
                || true,
                || false
            ),
            KeptBatchDecision::KeepAsIs
        );
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::ResendFirst,
                    applied_by_old_service: false,
                    never_sent: false,
                    has_record_deletion: false,
                },
                || false,
                || false
            ),
            KeptBatchDecision::Drop
        );
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::ResendFirst,
                    applied_by_old_service: false,
                    never_sent: true,
                    has_record_deletion: false,
                },
                || panic!("answer_decides should not run for never-sent batches"),
                || false
            ),
            KeptBatchDecision::ReSign
        );

        // AfterLoss drops sent record deletions even within window, and drops batches with
        // attempts or history records; ordinary batches re-sign.
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::AfterLoss,
                    applied_by_old_service: false,
                    never_sent: false,
                    has_record_deletion: true,
                },
                || true,
                || false
            ),
            KeptBatchDecision::Drop
        );
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::AfterLoss,
                    applied_by_old_service: false,
                    never_sent: false,
                    has_record_deletion: false,
                },
                || true,
                || true
            ),
            KeptBatchDecision::Drop
        );
        assert_eq!(
            decide_kept_batch(
                KeptBatchInputs {
                    carry: Carry::AfterLoss,
                    applied_by_old_service: false,
                    never_sent: false,
                    has_record_deletion: false,
                },
                || true,
                || false
            ),
            KeptBatchDecision::ReSign
        );
    }

    #[test]
    fn test_plan_list_diff_orders_denies_before_kept_and_withdraws_stale_codes() {
        let id = IdentityKey::from_secret([1; 32]);
        let me = [1; 16];
        let removed_app = [2; 16];
        let doc = make_doc(
            &id,
            2,
            2,
            Inbox::new("https://dispatch.example", [9; 32]),
            |b| {
                b.apps.push(ListedApp {
                    app_id: me,
                    cert: [8; 32],
                });
            },
        );
        let peer_a = [10; 32];
        let peer_restored = [11; 32];
        let peer_unfamiliar = [12; 32];
        let peer_denied = [13; 32];
        let code_kept = [20; 32];
        let code_planted = [21; 32];
        let code_stale = [22; 32];

        let held = AllowList {
            peers: vec![PeerEntry {
                pubky: peer_unfamiliar,
                kept: true,
                reply: None,
            }],
            deny: Vec::new(),
            flagged: Vec::new(),
            invite_codes: vec![
                InviteCodeStatus {
                    code_hash: code_kept,
                    written_by: me,
                    uses: 0,
                    max_uses: 1,
                    expires_at: 10_000,
                },
                InviteCodeStatus {
                    code_hash: code_planted,
                    written_by: me,
                    uses: 0,
                    max_uses: 1,
                    expires_at: 10_000,
                },
                InviteCodeStatus {
                    code_hash: code_stale,
                    written_by: removed_app,
                    uses: 0,
                    max_uses: 1,
                    expires_at: 10_000,
                },
            ],
        };
        let copy = ListsCopy {
            kept: vec![peer_a, peer_restored],
            deny: vec![peer_denied],
            codes: vec![code_kept],
        };
        let restored = BTreeSet::from([peer_restored]);

        let diff = plan_list_diff(ListDiffInputs {
            manage: true,
            add_back: true,
            codes: true,
            app_id: me,
            own_doc: &doc,
            held: &held,
            copy: &copy,
            restored_kept: &restored,
            owed_contributed_kept: &BTreeSet::new(),
        });
        assert_eq!(diff.added, 2);
        assert_eq!(diff.unverified_kept_peers, 1);
        assert_eq!(diff.withdrawn_codes, 2);
        assert_eq!(
            diff.ops,
            vec![
                OpKind::DenyPut { pubky: peer_denied },
                OpKind::AllowPut {
                    pubky: peer_a,
                    reason: PeerReason::Kept,
                },
                OpKind::InviteCodeDelete {
                    code_hash: code_planted,
                },
                OpKind::InviteCodeDelete {
                    code_hash: code_stale,
                },
            ]
        );

        // Without add_back, owed contributed kept peers are subtracted from unverified count.
        let owed = BTreeSet::from([peer_unfamiliar]);
        let count_only = plan_list_diff(ListDiffInputs {
            manage: true,
            add_back: false,
            codes: false,
            app_id: me,
            own_doc: &doc,
            held: &held,
            copy: &copy,
            restored_kept: &restored,
            owed_contributed_kept: &owed,
        });
        assert!(count_only.is_empty());
    }

    #[test]
    fn test_erasure_step_revive_and_push_on_gone() {
        // Erasure wait requires ERASURE_TRIES spaced by ERASURE_TRY_SPACING_MS over ERASURE_WAIT_MS.
        let mut step = erasure_step(None, 1_000);
        assert_eq!(step.record.tries, 1);
        assert!(!step.reached_threshold);

        // Too-soon try does not advance.
        let soon = erasure_step(Some(step.record), 1_000 + ERASURE_TRY_SPACING_MS - 1);
        assert_eq!(soon.record, step.record);
        assert!(!soon.reached_threshold);

        // Backward clock resets the wait.
        let back = erasure_step(Some(step.record), 999);
        assert_eq!(back.record.tries, 1);
        assert_eq!(back.record.since_ms, 999);

        // Spaced tries reach threshold once both ERASURE_TRIES and ERASURE_WAIT_MS are met.
        let mut now = 1_000;
        for expected_tries in 2..=ERASURE_TRIES {
            now += ERASURE_TRY_SPACING_MS;
            step = erasure_step(Some(step.record), now);
            assert_eq!(step.record.tries, expected_tries);
            assert_eq!(
                step.reached_threshold,
                expected_tries >= ERASURE_TRIES && now.saturating_sub(1_000) >= ERASURE_WAIT_MS
            );
        }
        if !step.reached_threshold {
            now = 1_000 + ERASURE_WAIT_MS.max(step.record.last_ms - 1_000 + ERASURE_TRY_SPACING_MS);
            step = erasure_step(Some(step.record), now);
        }
        assert!(step.reached_threshold);

        // Revival check.
        let id = IdentityKey::from_secret([1; 32]);
        let app_id = [4; 16];
        let inbox = Inbox::new("https://dispatch.example", [9; 32]);
        let held = make_doc(&id, 2, 5, inbox.clone(), |b| {
            b.apps.push(ListedApp {
                app_id,
                cert: [8; 32],
            });
        });
        let older = make_doc(&id, 2, 4, inbox.clone(), |b| {
            b.apps.push(ListedApp {
                app_id,
                cert: [8; 32],
            });
        });
        let removed = make_doc(&id, 2, 6, inbox.clone(), |b| {
            b.removed.push(RemovedApp {
                app_id,
                distrust_from: 100,
            });
        });
        let alive = make_doc(&id, 2, 6, inbox, |b| {
            b.apps.push(ListedApp {
                app_id,
                cert: [8; 32],
            });
        });
        assert!(!can_revive_erased(&held, &older, &app_id));
        assert!(!can_revive_erased(&held, &removed, &app_id));
        assert!(can_revive_erased(&held, &alive, &app_id));

        // Push state transitions on Gone.
        let record = PushRecord {
            relay_url: "https://relay.example".to_owned(),
            device_token: "tok".to_owned(),
            service_key: [9; 32],
            push_key: Some([1; 32]),
            handle: Some("h".to_owned()),
            set: true,
            handles: 3,
            replacing: None,
        };
        assert_eq!(
            push_on_gone(GoneReason::Erased, None),
            PushOnGone::KeepUnchanged
        );
        let PushOnGone::ClearSession(cleared) =
            push_on_gone(GoneReason::Erased, Some(record.clone()))
        else {
            panic!("expected ClearSession");
        };
        assert!(cleared.push_key.is_none());
        assert!(cleared.handle.is_none());
        assert!(!cleared.set);
        assert_eq!(cleared.handles, 0);
        assert_eq!(
            push_on_gone(GoneReason::NotCurrent, Some(record)),
            PushOnGone::DeleteAll
        );
    }

    #[test]
    fn test_recovery_refusal_moved_freeze_generation_follow_and_upload_outcomes() {
        use pubky_dispatch_core::http::NoticeReason;

        let notice = RecoveryNotice {
            generation: 2,
            reason: Some(NoticeReason::Behind),
            permanent: true,
            first_seen_ms: 100,
            service_time_ms: 200,
        };
        let recovery_err = AppError::Dispatch(ClientError::Dispatch {
            status: 503,
            code: ErrorCode::RecoveryRequired,
            message: "recover".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        assert_eq!(
            recovery_refusal_status(&recovery_err, false, Some(notice)),
            Some(ProviderStatus::RecoveryRequired {
                generation: 2,
                permanent: true,
            })
        );
        assert_eq!(
            recovery_refusal_status(&recovery_err, true, Some(notice)),
            None
        );
        assert_eq!(recovery_refusal_status(&recovery_err, false, None), None);

        // 410 moved freeze verification.
        let id = IdentityKey::from_secret([3; 32]);
        let other = IdentityKey::from_secret([4; 32]);
        let inbox = Inbox::new("https://next.example", [5; 32]);
        let freeze = make_freeze(&id, 2, inbox.clone());
        let valid_current = serde_json::json!({ "freeze": freeze.signed() });
        assert_eq!(
            verify_moved_freeze(&valid_current, &id.public()).unwrap(),
            freeze
        );
        assert!(verify_moved_freeze(&valid_current, &other.public()).is_err());
        assert!(verify_moved_freeze(&serde_json::json!({}), &id.public()).is_err());

        // Generation follow classification.
        let loss_doc = make_doc(&id, 3, 3, inbox.clone(), |b| {
            b.recovery_from = Some(2);
        });
        assert_eq!(
            classify_generation_follow(&loss_doc, 2),
            GenerationFollow::Loss
        );
        let move_doc = make_doc(&id, 3, 3, inbox, |_| {});
        let GenerationFollow::Move(unseen) = classify_generation_follow(&move_doc, 2) else {
            panic!("expected GenerationFollow::Move");
        };
        assert_eq!(unseen.from_generation, 2);
        assert_eq!(unseen.step, MoveStep::Uploaded);

        // Upload outcome classification.
        assert_eq!(
            classify_upload_outcome(Ok((Some(1), None))).unwrap(),
            AppEvent::EvidenceUploaded {
                heads: 1,
                proofs: 0,
            }
        );
        assert_eq!(
            classify_upload_outcome(Err(ClientError::BodyOverCap { cap: 10 })).unwrap(),
            AppEvent::EvidenceRefused {
                code: ErrorCode::TooLarge.as_str().to_owned(),
            }
        );
        assert!(classify_upload_outcome(Err(ClientError::Unpinned)).is_err());

        // Registration batch op refresh replaces outdated AppPut while keeping other ops intact.
        let old_record = SignedDoc::from_parts(b"old-record", &[1; 64]);
        let new_record = SignedDoc::from_parts(b"new-record", &[2; 64]);
        let key_record = SignedDoc::from_parts(b"receive-key", &[3; 64]);
        let ops = pubky_dispatch_core::ops::sign_batch(
            &id,
            &id.public(),
            None,
            2,
            [9; 16],
            vec![
                (
                    Vec::new(),
                    OpKind::AppPut {
                        record: old_record.clone(),
                    },
                ),
                (
                    Vec::new(),
                    OpKind::ReceiveKeyPut {
                        record: key_record.clone(),
                    },
                ),
            ],
        )
        .unwrap();
        let batch = Batch::new(ops, None).unwrap();
        assert!(refresh_registration_ops(&batch, &old_record).is_none());
        let refreshed = refresh_registration_ops(&batch, &new_record).unwrap();
        assert_eq!(
            refreshed,
            vec![
                (Vec::new(), OpKind::AppPut { record: new_record },),
                (Vec::new(), OpKind::ReceiveKeyPut { record: key_record },),
            ]
        );
    }

    #[test]
    fn test_compare_own_doc_during_leave_handles_successor_older_and_equivocation() {
        let id = IdentityKey::from_secret([4; 32]);
        let app_a = [1; 16];
        let inbox = Inbox::new("https://dispatch.example", [9; 32]);
        let v2 = make_doc(&id, 1, 2, inbox.clone(), |b| {
            b.removed.push(RemovedApp {
                app_id: app_a,
                distrust_from: 100,
            });
        });
        let v1_older = make_doc(&id, 1, 1, inbox.clone(), |b| {
            b.apps.push(ListedApp {
                app_id: app_a,
                cert: [7; 32],
            });
        });
        let v2_equiv = make_doc(&id, 1, 2, inbox.clone(), |b| {
            b.record_max_age = Some(3_600);
        });
        let v3_invalid = make_doc(&id, 1, 3, inbox.clone(), |b| {
            b.apps.push(ListedApp {
                app_id: app_a,
                cert: [7; 32],
            });
        });
        let v3_valid = make_doc(&id, 1, 3, inbox, |b| {
            b.removed.push(RemovedApp {
                app_id: app_a,
                distrust_from: 100,
            });
        });

        // Older and identical documents are ignored and keep newest intact.
        let mut newest = v2.clone();
        assert!(compare_own_doc_during_leave(&mut newest, v1_older));
        assert_eq!(newest, v2);
        assert!(compare_own_doc_during_leave(&mut newest, v2.clone()));
        assert_eq!(newest, v2);

        // Equivocation at same version and invalid successor (re-adding removed app) return false.
        assert!(!compare_own_doc_during_leave(&mut newest, v2_equiv));
        assert_eq!(newest, v2);
        assert!(!compare_own_doc_during_leave(&mut newest, v3_invalid));
        assert_eq!(newest, v2);

        // Valid successor advances newest.
        assert!(compare_own_doc_during_leave(&mut newest, v3_valid.clone()));
        assert_eq!(newest, v3_valid);
    }
}
