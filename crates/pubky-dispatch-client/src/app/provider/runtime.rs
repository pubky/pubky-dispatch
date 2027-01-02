//! Owned provider runtime and durable account-liveness state (Dispatch spec 12.2, 12.6, 12.7).
//!
//! Types in this module are decoupled from `App`, `AppState`, `feed`, `send`, `history`,
//! and `records` so their reload, provider-switch, leave, and erasure-wait invariants can be
//! verified directly without constructing `App`.

use pubky_dispatch_core::enc::{pubky_key, unb64_array};
use pubky_dispatch_core::records::{Freeze, IdentityDoc};
use pubky_dispatch_core::sig::SignedDoc;

use super::{
    ErasingRecord, GenerationRecord, GoneReason, GoneRecord, ListsCopy, MoveRecord, MoveStep,
    attempts_in, corrupt, keys, transitions,
};
use crate::app::App;
use crate::app::error::AppError;
use crate::app::events::{AppEvent, Duty};
use crate::app::push;
use crate::app::recovery::{LossRecord, lists as recovery_lists};
use crate::app::state::{DutyEpoch, Meta, Reader, Tx};
use crate::client::Batch;
use transitions::{FreezeAction, PushOnGone};

/// Prepared store update for advancing the unsigned-404 erasure wait counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ErasureStepPlan {
    record: ErasingRecord,
    changed: bool,
    reached_threshold: bool,
}

impl ErasureStepPlan {
    /// Whether the erasure-wait record changed and must be persisted to the store.
    pub(super) fn changed(self) -> bool {
        self.changed
    }

    /// Whether the erasure wait has met both the try count and total duration thresholds.
    pub(super) fn reached_threshold(self) -> bool {
        self.reached_threshold
    }
}

/// Narrow inputs for staging a `mark_gone` commit without borrowing `App`.
pub(super) struct MarkGoneInput<'a> {
    pub(super) reason: GoneReason,
    pub(super) now_ms: u64,
    pub(super) next_duty: u64,
    pub(super) duty_epoch: DutyEpoch,
    pub(super) protocol_names: &'a [String],
}

/// Durable account-liveness and erasure-wait state owned by the provider layer on `AppState`
/// (Dispatch spec 12.2, 12.7).
///
/// Invariant: marking an account gone stages deleting `erasing` in the same commit and
/// clears `erasing` in memory when applied, so transitions never leave both active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProviderState {
    gone: Option<GoneRecord>,
    erasing: Option<ErasingRecord>,
}

impl ProviderState {
    /// Load durable `gone` and `erasing` records from the store.
    pub(crate) async fn load(reader: &Reader) -> Result<Self, AppError> {
        Ok(Self {
            gone: reader.get(keys::GONE).await?,
            erasing: reader.get(keys::ERASING).await?,
        })
    }

    /// The stored gone record, if the app is no longer current or its account is erased.
    pub(crate) fn gone(&self) -> Option<GoneRecord> {
        self.gone
    }

    /// Whether the app has stopped for good because it is not current or its account is gone.
    pub(crate) fn is_gone(&self) -> bool {
        self.gone().is_some()
    }

    /// Whether the account is known erased (as opposed to revoked or departed).
    pub(crate) fn is_erased(&self) -> bool {
        self.gone()
            .is_some_and(|gone| gone.reason == GoneReason::Erased)
    }

    /// The active unsigned-404 erasure wait record, if any.
    pub(crate) fn erasing(&self) -> Option<ErasingRecord> {
        self.erasing
    }

    /// Whether an unsigned-404 erasure wait is currently running.
    pub(crate) fn is_erasing(&self) -> bool {
        self.erasing().is_some()
    }

    /// Start timestamp of the active erasure wait, or `fallback_ms` when none is held.
    pub(crate) fn erasing_since_or(&self, fallback_ms: u64) -> u64 {
        self.erasing().map_or(fallback_ms, |wait| wait.since_ms)
    }

    /// Stage persisting `gone`, clearing `erasing`, staging `Duty::AccountGone` on erasure,
    /// and updating or removing push records in `tx`. Returns the staged `GoneRecord` and
    /// whether a push registration existed prior to marking gone.
    pub(super) async fn stage_mark_gone_commit(
        &self,
        reader: &Reader,
        input: MarkGoneInput<'_>,
        tx: &mut Tx,
    ) -> Result<(GoneRecord, bool), AppError> {
        let gone = self.stage_mark_gone(input.reason, input.now_ms, tx)?;
        // An erasure is told to the protocol as a duty event, in this commit; a removal is
        // told at every call (`provider_step`).
        if input.reason == GoneReason::Erased {
            tx.stage_duty(
                input.next_duty,
                input.duty_epoch,
                input.protocol_names.to_vec(),
                Duty::AccountGone,
            )?;
        }
        let held = reader.get::<push::PushRecord>(push::KEY).await?;
        let had_push = held.is_some();
        match transitions::push_on_gone(input.reason, held) {
            PushOnGone::ClearSession(record) => tx.put(push::KEY, &record)?,
            PushOnGone::KeepUnchanged => {}
            PushOnGone::DeleteAll => {
                tx.delete(push::KEY)?;
                tx.delete(push::DEVICES_KEY)?;
            }
        }
        Ok((gone, had_push))
    }

    /// Stage persisting `gone` and clearing any active `erasing` wait in `tx`.
    fn stage_mark_gone(
        &self,
        reason: GoneReason,
        now_ms: u64,
        tx: &mut Tx,
    ) -> Result<GoneRecord, AppError> {
        let gone = GoneRecord {
            reason,
            at_ms: now_ms,
        };
        tx.put(keys::GONE, &gone)?;
        tx.delete(keys::ERASING)?;
        Ok(gone)
    }

    /// Apply a committed `gone` transition to memory, clearing any erasure wait.
    pub(super) fn apply_marked_gone(&mut self, gone: GoneRecord) {
        self.gone = Some(gone);
        self.erasing = None;
    }

    /// Apply a committed revival of an erased account to memory.
    pub(super) fn apply_revived(&mut self) {
        self.gone = None;
    }

    /// Compute the erasure-wait update at `now_ms` without touching the store or mutating self.
    pub(super) fn plan_erasure_step(&self, now_ms: u64) -> ErasureStepPlan {
        let step = transitions::erasure_step(self.erasing, now_ms);
        ErasureStepPlan {
            record: step.record,
            changed: self.erasing != Some(step.record),
            reached_threshold: step.reached_threshold,
        }
    }

    /// Stage the updated erasure-wait record from `step` into `tx`.
    pub(super) fn stage_erasure_step(
        &self,
        step: ErasureStepPlan,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if step.changed {
            tx.put(keys::ERASING, &step.record)?;
        }
        Ok(())
    }

    /// Apply a committed erasure-wait update from `step` to memory.
    pub(super) fn apply_erasure_step(&mut self, step: ErasureStepPlan) {
        if step.changed {
            self.erasing = Some(step.record);
        }
    }

    /// Stage deleting an active erasure wait in `tx`, returning `true` if one was present.
    pub(super) fn stage_clear_erasing(&self, tx: &mut Tx) -> Result<bool, AppError> {
        if !self.is_erasing() {
            return Ok(false);
        }
        tx.delete(keys::ERASING)?;
        Ok(true)
    }

    /// Clear the in-memory erasure wait after its store deletion commits.
    pub(super) fn apply_cleared_erasing(&mut self) {
        self.erasing = None;
    }
}

/// Whether a stopped read has a provider change, removal, move step, or unfinished loss due now.
pub(super) async fn provider_change_due(
    reader: &Reader,
    meta: &Meta,
    own_doc: &IdentityDoc,
    halted: bool,
) -> Result<bool, AppError> {
    if halted {
        return Ok(false);
    }
    if App::own_unlisted_in(own_doc, &meta.app_id) {
        return Ok(!reader.exists(keys::GONE).await?);
    }
    if own_doc.generation() > meta.generation {
        return Ok(true);
    }
    if let Some(mv) = reader.get::<MoveRecord>(keys::MOVE).await? {
        return Ok(mv.step.change_due());
    }
    Ok(LossRecord::load(reader)
        .await?
        .is_some_and(|loss| !loss.done()))
}

/// Stage persisting the service and last own copy of `doc`'s generation.
pub(super) fn stage_keep_generation(doc: &IdentityDoc, tx: &mut Tx) -> Result<(), AppError> {
    tx.put(
        &keys::generation(doc.generation()),
        &GenerationRecord {
            origin: doc.inbox().url.clone(),
            service_key: doc.inbox().service_key,
            doc: Some(doc.signed().clone()),
        },
    )
}

/// Validate `freeze` against `meta` and any stored move, staging the move record and leaving
/// generation into `tx`. Returns `true` when the freeze was accepted and staged.
pub(super) async fn stage_note_freeze(
    reader: &Reader,
    meta: &Meta,
    own_doc: &IdentityDoc,
    freeze: &Freeze,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    if !transitions::check_freeze_eligibility(freeze, &meta.identity, meta.generation)? {
        return Ok(false);
    }
    let held = reader.get::<MoveRecord>(keys::MOVE).await?;
    let mv = match transitions::accept_freeze(freeze, meta.generation, held.as_ref()) {
        FreezeAction::Ignore => return Ok(false),
        FreezeAction::Accept(mv) => mv,
    };
    tx.put(keys::MOVE, &mv)?;
    stage_keep_generation(own_doc, tx)?;
    Ok(true)
}

/// Stage forgetting a move that has not yet switched to the next service (Dispatch spec 10.1).
/// Returns `true` when an unfollowed move record was deleted.
pub(super) async fn stage_forget_unfollowed_move(
    reader: &Reader,
    tx: &mut Tx,
) -> Result<bool, AppError> {
    let held = reader.get::<MoveRecord>(keys::MOVE).await?;
    if held.is_some_and(|mv| mv.step < MoveStep::Switched) {
        tx.delete(keys::MOVE)?;
        return Ok(true);
    }
    Ok(false)
}

/// Stage deleting a superseded move record and return the supersession event when
/// `own_doc_generation` is strictly ahead of the move's target generation.
pub(super) fn stage_give_up_move(
    mv: &MoveRecord,
    freeze: Option<&Freeze>,
    followed_generation: u64,
    own_doc_generation: u64,
    tx: &mut Tx,
) -> Result<Option<AppEvent>, AppError> {
    let generation = transitions::move_target(mv, freeze, followed_generation);
    tx.delete(keys::MOVE)?;
    Ok(
        (own_doc_generation > generation).then_some(AppEvent::ProviderChangeSuperseded {
            generation,
            newer: own_doc_generation,
        }),
    )
}

/// Stage a `Duty::AttemptDropped` for each claim attempt in `batch`.
pub(in crate::app) fn stage_attempts_dropped(
    batch: &Batch,
    next_duty: u64,
    duty_epoch: DutyEpoch,
    to: &[String],
    tx: &mut Tx,
) -> Result<(), AppError> {
    for attempt in attempts_in(batch) {
        tx.stage_duty(
            next_duty,
            duty_epoch,
            to.to_vec(),
            Duty::AttemptDropped {
                claim_key: attempt.claim_key,
                attempt_id: attempt.attempt_id,
            },
        )?;
    }
    Ok(())
}

/// The last own `identity.json` the app took at `generation`.
pub(crate) async fn generation_doc(
    reader: &Reader,
    generation: u64,
) -> Result<Option<SignedDoc>, AppError> {
    Ok(reader
        .get::<GenerationRecord>(&keys::generation(generation))
        .await?
        .and_then(|record| record.doc))
}

/// Read the app's copy of the admission lists and registered invite codes from `reader`.
pub(crate) async fn read_lists_copy(reader: &Reader) -> Result<ListsCopy, AppError> {
    let pubkys = |rows: Vec<(String, Vec<u8>)>| {
        rows.into_iter()
            .map(|(rest, _)| pubky_key(&rest).map_err(|_| corrupt()))
            .collect::<Result<Vec<_>, _>>()
    };
    let codes = reader
        .scan_raw("lc/code/")
        .await?
        .into_iter()
        .map(|(rest, _)| unb64_array::<32>(&rest).map_err(|_| corrupt()))
        .collect::<Result<Vec<_>, _>>()?;
    // A provider loss's own deny entries deny too, before the new service's list is read
    // again after their upload: a read of it from before the upload lacks them.
    let mut deny = pubkys(reader.scan_raw("lc/deny/").await?)?;
    deny.extend(recovery_lists::read_owed_contributed_denies(reader).await?);
    deny.sort_unstable();
    deny.dedup();
    Ok(ListsCopy {
        kept: pubkys(reader.scan_raw("lc/kept/").await?)?,
        deny,
        codes,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::app::provider::{ERASURE_TRIES, ERASURE_TRY_SPACING_MS};
    use crate::store::{MemoryStore, StoreHandle};

    fn assert_send_sync<T: Send + Sync>() {}

    #[tokio::test]
    async fn test_provider_state_erasure_mark_gone_clear_and_revive_roundtrip() {
        assert_send_sync::<ProviderState>();
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/provider-state", store.clone());

        let mut state = ProviderState::load(&reader).await.unwrap();
        assert!(!state.is_gone());
        assert!(!state.is_erased());
        assert!(!state.is_erasing());
        assert_eq!(state.erasing_since_or(42), 42);

        // Advance erasure wait through all spaced tries without App.
        let mut now = 1_000;
        let first = state.plan_erasure_step(now);
        assert!(first.changed());
        assert!(!first.reached_threshold());
        let mut tx = Tx::new("client/provider-state");
        state.stage_erasure_step(first, &mut tx).unwrap();
        tx.commit(&store).await.unwrap();
        state.apply_erasure_step(first);
        assert_eq!(state.erasing_since_or(9_999), 1_000);
        assert_eq!(state.erasing().map(|e| e.tries), Some(1));

        // Too-soon try produces no store write.
        let too_soon = state.plan_erasure_step(now + ERASURE_TRY_SPACING_MS - 1);
        assert!(!too_soon.changed());
        assert!(!too_soon.reached_threshold());

        // Clearing erasing removes it durably and in memory.
        let mut tx = Tx::new("client/provider-state");
        assert!(state.stage_clear_erasing(&mut tx).unwrap());
        tx.commit(&store).await.unwrap();
        state.apply_cleared_erasing();
        assert!(!state.is_erasing());
        let mut tx = Tx::new("client/provider-state");
        assert!(!state.stage_clear_erasing(&mut tx).unwrap());
        assert_eq!(ProviderState::load(&reader).await.unwrap(), state);

        // Run spaced tries until threshold is met.
        let mut reached = false;
        for _ in 0..ERASURE_TRIES {
            let plan = state.plan_erasure_step(now);
            if plan.changed() {
                let mut tx = Tx::new("client/provider-state");
                state.stage_erasure_step(plan, &mut tx).unwrap();
                tx.commit(&store).await.unwrap();
                state.apply_erasure_step(plan);
            }
            reached = plan.reached_threshold();
            now += ERASURE_TRY_SPACING_MS;
        }
        assert!(reached);
        assert!(state.is_erasing());

        // Marking gone persists GONE, deletes ERASING in the same commit, and clears memory.
        let mut tx = Tx::new("client/provider-state");
        let gone = state
            .stage_mark_gone(GoneReason::Erased, now, &mut tx)
            .unwrap();
        tx.commit(&store).await.unwrap();
        state.apply_marked_gone(gone);
        assert!(state.is_gone());
        assert!(state.is_erased());
        assert!(!state.is_erasing());
        assert_eq!(ProviderState::load(&reader).await.unwrap(), state);

        // Reviving clears gone cleanly.
        let mut tx = Tx::new("client/provider-state");
        tx.delete(keys::GONE).unwrap();
        tx.commit(&store).await.unwrap();
        state.apply_revived();
        assert!(!state.is_gone());
        assert!(!state.is_erased());
        assert_eq!(ProviderState::load(&reader).await.unwrap(), state);

        // NotCurrent is gone but not erased.
        let mut tx = Tx::new("client/provider-state");
        let gone = state
            .stage_mark_gone(GoneReason::NotCurrent, now + 1, &mut tx)
            .unwrap();
        tx.commit(&store).await.unwrap();
        state.apply_marked_gone(gone);
        assert!(state.is_gone());
        assert!(!state.is_erased());
        assert_eq!(ProviderState::load(&reader).await.unwrap(), state);
    }

    #[tokio::test]
    async fn test_provider_store_staging_freeze_move_due_and_lists_copy_without_app() {
        use pubky_dispatch_core::enc::{b64, pubky_id};
        use pubky_dispatch_core::keys::IdentityKey;
        use pubky_dispatch_core::records::{
            FreezeBody, IdentityBody, IdentityPolicy, Inbox, ListedApp,
        };

        use crate::app::recovery::RecoveryStep;
        use crate::error::StoreError;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/provider-ops", store.clone());
        let id = IdentityKey::from_secret([7; 32]);
        let app_id = [4; 16];
        let meta = Meta {
            identity: id.public(),
            app_id,
            origin: "https://old.example".into(),
            service_key: [1; 32],
            generation: 1,
        };
        let mut body = IdentityBody::first(
            id.public(),
            app_id,
            Inbox::new("https://old.example", [1; 32]),
            IdentityPolicy::default(),
        );
        body.apps.push(ListedApp {
            app_id,
            cert: [2; 32],
        });
        let doc_g1 = IdentityDoc::sign(&id, body.clone()).unwrap();

        // Nothing due when up-to-date, and halted always suppresses provider_change_due.
        assert!(
            !provider_change_due(&reader, &meta, &doc_g1, false)
                .await
                .unwrap()
        );
        assert!(
            !provider_change_due(&reader, &meta, &doc_g1, true)
                .await
                .unwrap()
        );

        // Freeze skipping a generation is refused with InvalidData.
        let skipped = Freeze::sign(
            &id,
            FreezeBody {
                identity: id.public(),
                inbox: Inbox::new("https://next.example", [9; 32]),
                next_generation: 3,
                issued_at: 100,
                nonce: [1; 16],
            },
        )
        .unwrap();
        let mut tx = Tx::new("client/provider-ops");
        assert!(matches!(
            stage_note_freeze(&reader, &meta, &doc_g1, &skipped, &mut tx).await,
            Err(AppError::InvalidData(_))
        ));

        // Valid freeze for generation 2 stages MoveRecord and keeps gen 1 doc.
        let freeze = Freeze::sign(
            &id,
            FreezeBody {
                identity: id.public(),
                inbox: Inbox::new("https://next.example", [9; 32]),
                next_generation: 2,
                issued_at: 200,
                nonce: [2; 16],
            },
        )
        .unwrap();
        let mut tx = Tx::new("client/provider-ops");
        assert!(
            stage_note_freeze(&reader, &meta, &doc_g1, &freeze, &mut tx)
                .await
                .unwrap()
        );
        tx.commit(&store).await.unwrap();
        assert_eq!(
            generation_doc(&reader, 1).await.unwrap(),
            Some(doc_g1.signed().clone())
        );
        assert!(
            provider_change_due(&reader, &meta, &doc_g1, false)
                .await
                .unwrap()
        );

        // Duplicate freeze is idempotently ignored.
        let mut tx = Tx::new("client/provider-ops");
        assert!(
            !stage_note_freeze(&reader, &meta, &doc_g1, &freeze, &mut tx)
                .await
                .unwrap()
        );

        // Unfollowed move (MoveStep::Seen) is forgotten cleanly; Switched move is preserved.
        let mut tx = Tx::new("client/provider-ops");
        assert!(
            stage_forget_unfollowed_move(&reader, &mut tx)
                .await
                .unwrap()
        );
        tx.commit(&store).await.unwrap();
        assert!(
            reader
                .get::<MoveRecord>(keys::MOVE)
                .await
                .unwrap()
                .is_none()
        );

        let switched_mv = MoveRecord {
            freeze: Some(freeze.signed().clone()),
            from_generation: 1,
            step: MoveStep::Switched,
            batch: Vec::new(),
        };
        let mut tx = Tx::new("client/provider-ops");
        tx.put(keys::MOVE, &switched_mv).unwrap();
        tx.commit(&store).await.unwrap();
        let mut tx = Tx::new("client/provider-ops");
        assert!(
            !stage_forget_unfollowed_move(&reader, &mut tx)
                .await
                .unwrap()
        );

        // stage_give_up_move deletes MOVE and emits supersession only when own_doc > target.
        let mut tx = Tx::new("client/provider-ops");
        let event = stage_give_up_move(&switched_mv, Some(&freeze), 2, 3, &mut tx).unwrap();
        assert_eq!(
            event,
            Some(AppEvent::ProviderChangeSuperseded {
                generation: 2,
                newer: 3,
            })
        );
        tx.commit(&store).await.unwrap();
        assert!(
            reader
                .get::<MoveRecord>(keys::MOVE)
                .await
                .unwrap()
                .is_none()
        );

        let mut tx = Tx::new("client/provider-ops");
        assert_eq!(
            stage_give_up_move(&switched_mv, Some(&freeze), 2, 2, &mut tx).unwrap(),
            None
        );

        let read_mv = MoveRecord {
            step: MoveStep::Read,
            ..switched_mv
        };
        let mut tx = Tx::new("client/provider-ops");
        assert_eq!(
            stage_give_up_move(&read_mv, Some(&freeze), 1, 2, &mut tx).unwrap(),
            None
        );
        let mut tx = Tx::new("client/provider-ops");
        assert_eq!(
            stage_give_up_move(&read_mv, Some(&freeze), 1, 4, &mut tx).unwrap(),
            Some(AppEvent::ProviderChangeSuperseded {
                generation: 2,
                newer: 4,
            })
        );

        // Unfinished loss makes provider_change_due return true; Done returns false.
        let mut loss = LossRecord {
            lost_generation: 1,
            generation: 2,
            step: RecoveryStep::Upload,
            newest_head: None,
            cursor_time_ms: 1,
            declared_at_ms: Some(2),
            key_n: 1,
            batch: Vec::new(),
            reply_peers: Vec::new(),
            reply_peers_left_out: 0,
            claim_entries_left_out: 0,
            unverified: 0,
            evidence_sent: None,
            callback_owners: Vec::new(),
            answered: 0,
        };
        let mut tx = Tx::new("client/provider-ops");
        tx.put(crate::app::recovery::keys::LOSS, &loss).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            provider_change_due(&reader, &meta, &doc_g1, false)
                .await
                .unwrap()
        );
        loss.step = RecoveryStep::Done;
        let mut tx = Tx::new("client/provider-ops");
        tx.put(crate::app::recovery::keys::LOSS, &loss).unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !provider_change_due(&reader, &meta, &doc_g1, false)
                .await
                .unwrap()
        );

        // Unlisted app is due until GONE is stored.
        let mut unlisted_body = body;
        unlisted_body.version = 2;
        unlisted_body.apps.clear();
        let unlisted = IdentityDoc::sign(&id, unlisted_body).unwrap();
        assert!(
            provider_change_due(&reader, &meta, &unlisted, false)
                .await
                .unwrap()
        );
        let mut tx = Tx::new("client/provider-ops");
        tx.put(
            keys::GONE,
            &GoneRecord {
                reason: GoneReason::NotCurrent,
                at_ms: 500,
            },
        )
        .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(
            !provider_change_due(&reader, &meta, &unlisted, false)
                .await
                .unwrap()
        );

        // read_lists_copy reads kept/deny/codes and fails closed on corrupt code key.
        let peer_a = [10; 32];
        let peer_b = [11; 32];
        let code_hash = [12; 32];
        let mut tx = Tx::new("client/provider-ops");
        tx.put_raw(&format!("lc/kept/{}", pubky_id(&peer_a)), Vec::new())
            .unwrap();
        tx.put_raw(&format!("lc/deny/{}", pubky_id(&peer_b)), Vec::new())
            .unwrap();
        tx.put_raw(&format!("lc/code/{}", b64(&code_hash)), Vec::new())
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert_eq!(
            read_lists_copy(&reader).await.unwrap(),
            ListsCopy {
                kept: vec![peer_a],
                deny: vec![peer_b],
                codes: vec![code_hash],
            }
        );

        let mut bad = Tx::new("client/provider-ops");
        bad.put_raw("lc/code/bad-base64", Vec::new()).unwrap();
        bad.commit(&store).await.unwrap();
        assert!(matches!(
            read_lists_copy(&reader).await,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }

    #[tokio::test]
    async fn test_provider_state_stage_mark_gone_commit_push_and_duty_without_app() {
        use crate::app::events::KeptDuty;
        use crate::app::push::PushRecord;
        use crate::app::state::key;
        use crate::error::StoreError;

        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/provider-gone", store.clone());
        let epoch = DutyEpoch { epoch: [6; 16] };
        let protocols = vec!["chat".to_owned()];
        let push_rec = PushRecord {
            relay_url: "https://relay.example".into(),
            device_token: "tok".into(),
            service_key: [2; 32],
            push_key: Some([3; 32]),
            handle: Some("h".into()),
            set: true,
            handles: 2,
            replacing: None,
        };

        // Seed erasing wait, push record, and devices list.
        let mut seed = Tx::new("client/provider-gone");
        seed.put(
            keys::ERASING,
            &ErasingRecord {
                since_ms: 10,
                last_ms: 20,
                tries: 5,
            },
        )
        .unwrap();
        seed.put(push::KEY, &push_rec).unwrap();
        seed.put_raw(push::DEVICES_KEY, b"[]".to_vec()).unwrap();
        seed.commit(&store).await.unwrap();
        let mut state = ProviderState::load(&reader).await.unwrap();
        assert!(state.is_erasing());

        // Overflowing next_duty on Erased fails closed without mutating state.
        let mut overflow_tx = Tx::new("client/provider-gone");
        assert!(matches!(
            state
                .stage_mark_gone_commit(
                    &reader,
                    MarkGoneInput {
                        reason: GoneReason::Erased,
                        now_ms: 500,
                        next_duty: u64::MAX,
                        duty_epoch: epoch,
                        protocol_names: &protocols,
                    },
                    &mut overflow_tx,
                )
                .await,
            Err(AppError::Store(StoreError::Corrupt))
        ));
        assert!(!state.is_gone());

        // Erased stages GONE, deletes ERASING, stages Duty::AccountGone, clears push session only.
        let mut tx = Tx::new("client/provider-gone");
        let (gone, had_push) = state
            .stage_mark_gone_commit(
                &reader,
                MarkGoneInput {
                    reason: GoneReason::Erased,
                    now_ms: 500,
                    next_duty: 1,
                    duty_epoch: epoch,
                    protocol_names: &protocols,
                },
                &mut tx,
            )
            .await
            .unwrap();
        assert!(had_push);
        tx.commit(&store).await.unwrap();
        state.apply_marked_gone(gone);
        assert!(state.is_erased());
        assert!(!state.is_erasing());
        assert!(!reader.exists(keys::ERASING).await.unwrap());
        assert_eq!(
            reader.get::<KeptDuty>(&key::duty(1)).await.unwrap(),
            Some(KeptDuty {
                to: protocols.clone(),
                duty: Duty::AccountGone,
            })
        );
        let cleared_push = reader.get::<PushRecord>(push::KEY).await.unwrap().unwrap();
        assert!(!cleared_push.set);
        assert!(cleared_push.push_key.is_none());
        assert!(reader.exists(push::DEVICES_KEY).await.unwrap());

        // NotCurrent deletes push::KEY and push::DEVICES_KEY and stages no duty.
        let mut tx = Tx::new("client/provider-gone");
        let (gone, had_push) = state
            .stage_mark_gone_commit(
                &reader,
                MarkGoneInput {
                    reason: GoneReason::NotCurrent,
                    now_ms: 600,
                    next_duty: 2,
                    duty_epoch: epoch,
                    protocol_names: &protocols,
                },
                &mut tx,
            )
            .await
            .unwrap();
        assert!(had_push);
        tx.commit(&store).await.unwrap();
        state.apply_marked_gone(gone);
        assert!(state.is_gone());
        assert!(!state.is_erased());
        assert!(!reader.exists(push::KEY).await.unwrap());
        assert!(!reader.exists(push::DEVICES_KEY).await.unwrap());
        assert_eq!(reader.get::<KeptDuty>(&key::duty(2)).await.unwrap(), None);
    }
}
