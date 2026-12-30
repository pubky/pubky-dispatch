//! What this installation learned from its own signed requests (Dispatch spec 12.6).

use serde::{Deserialize, Serialize};

use super::App;
use super::display::{self, DisplayRead};
use super::error::{Alarm, AppError, Refusal};
use super::events::Duty;
use super::state::{JoinStep, Meta, Reader, Tx};
use crate::client::{Absence, OwnAnswer};

pub use crate::client::own::RecoveryNotice;

/// How the followed service answers this installation (Dispatch spec 12.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderHealth {
    /// No recovery notice or established outage.
    Ok,
    /// The service has not answered for the configured interval and at least three tries.
    Unreachable {
        /// Device-clock time of the first failed try, in Unix milliseconds.
        since_ms: u64,
    },
    /// The app refuses own writes and attempts until verified evidence clears the notice.
    RecoveryRequired(RecoveryNotice),
}

/// Default time before three or more unanswered calls constitute a sustained outage.
pub(super) const DEFAULT_UNREACHABLE_MS: u64 = 15 * 60 * 1000;

const HEALTH: &str = "service_health";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Outage {
    since_ms: u64,
    tries: u8,
}

/// How an own answer affects the outage, independently of notice delivery
/// (Dispatch spec 12.6, Dispatch wire 7.1).
#[derive(Debug, PartialEq, Eq)]
enum OutageAction {
    CheckGeneration(u64),
    ConfirmService,
    Keep,
    Clear,
    Count,
}

fn outage_action(answer: OwnAnswer, generation: u64) -> OutageAction {
    match answer {
        OwnAnswer::Notice {
            notice: Some(notice),
            ..
        } if notice.generation > generation => OutageAction::CheckGeneration(notice.generation),
        OwnAnswer::Success(Some(seen)) if seen > generation => OutageAction::CheckGeneration(seen),
        // An older head is stale, but a recovery refusal still counts as an answer.
        OwnAnswer::Success(Some(seen)) if seen < generation => OutageAction::Keep,
        OwnAnswer::NotHosted => OutageAction::ConfirmService,
        OwnAnswer::Unavailable => OutageAction::Count,
        OwnAnswer::Notice { .. } | OwnAnswer::Success(_) | OwnAnswer::Answered => {
            OutageAction::Clear
        }
    }
}

/// Kept in this installation's store, apart from backups.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceHealth {
    pub(super) notice: Option<RecoveryNotice>,
    outage: Option<Outage>,
    pub(super) display_id: Option<[u8; 16]>,
}

impl ServiceHealth {
    /// Whether the last call to the service got no answer that counts.
    pub(super) fn unanswered(self) -> bool {
        self.outage.is_some()
    }

    /// Count the try of `absence`, once.
    fn count_failure(&mut self, absence: &mut Absence, now: u64) {
        if std::mem::replace(&mut absence.counted, true) {
            return;
        }
        let outage = self.outage.get_or_insert(Outage {
            since_ms: now,
            tries: 0,
        });
        outage.tries = outage.tries.saturating_add(1).min(3);
    }

    pub(super) async fn read(reader: &Reader, generation: u64) -> Result<Self, AppError> {
        let health: Self = reader.get(HEALTH).await?.unwrap_or_default();
        if health
            .notice
            .is_some_and(|n| n.generation != generation || (n.permanent && n.reason.is_none()))
            || health.outage.is_some_and(|o| !(1..=3).contains(&o.tries))
        {
            return Err(super::corrupt());
        }
        Ok(health)
    }

    pub(super) fn write(self, tx: &mut Tx) -> Result<(), AppError> {
        if self == Self::default() {
            tx.delete(HEALTH)
        } else {
            tx.put(HEALTH, &self)
        }
    }
}

/// A staged display-read reservation waiting for its store commit to finish.
pub(super) struct StagedDisplay {
    state: ServiceHealth,
    read: DisplayRead,
}

/// Durable service health paired with its pending display read on [`super::AppState`].
///
/// Invariant: `display_read.as_ref().map(DisplayRead::id) == state.display_id`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DurableHealth {
    state: ServiceHealth,
    display_read: Option<DisplayRead>,
}

impl DurableHealth {
    /// Load durable health and any pending display read from the store.
    pub(super) async fn load(reader: &Reader, meta: &Meta) -> Result<Self, AppError> {
        let state = ServiceHealth::read(reader, meta.generation).await?;
        let display_read = display::load(reader, meta, state.display_id).await?;
        Ok(Self {
            state,
            display_read,
        })
    }

    /// Load durable health during a restore, checking `display_read` only when `state` names one.
    pub(super) async fn load_for_restore(
        old: &Reader,
        backup_meta: &Meta,
        state: ServiceHealth,
    ) -> Result<Self, AppError> {
        let display_read = if state.display_id.is_some() {
            display::load(old, backup_meta, state.display_id).await?
        } else {
            None
        };
        Ok(Self {
            state,
            display_read,
        })
    }

    /// Stage both durable health keys into a restore commit.
    pub(super) fn stage_restore(&self, tx: &mut Tx) -> Result<(), AppError> {
        self.state.write(tx)?;
        if let Some(read) = &self.display_read {
            tx.put(display::PENDING, read)?;
        }
        Ok(())
    }

    /// The stored service-health snapshot.
    pub(crate) fn state(&self) -> ServiceHealth {
        self.state
    }

    /// The stored recovery notice, if any.
    pub(super) fn notice(&self) -> Option<RecoveryNotice> {
        self.state.notice
    }

    /// Whether the last call to the service got no answer that counts.
    pub(crate) fn unanswered(&self) -> bool {
        self.state.unanswered()
    }

    /// The reserved display read awaiting its terminal outcome, if any.
    pub(super) fn display_read(&self) -> Option<&DisplayRead> {
        self.display_read.as_ref()
    }

    /// Whether a display read is currently reserved.
    pub(super) fn display_pending(&self) -> bool {
        self.state.display_id.is_some()
    }

    /// Stage reserving `read` in `tx` alongside the updated `service_health` row.
    pub(super) fn stage_begin_display(
        &self,
        read: DisplayRead,
        tx: &mut Tx,
    ) -> Result<StagedDisplay, AppError> {
        let mut state = self.state;
        state.display_id = Some(read.id());
        state.write(tx)?;
        tx.put(display::PENDING, &read)?;
        Ok(StagedDisplay { state, read })
    }

    /// Commit a staged display-read reservation into memory after `tx` succeeds.
    pub(super) fn commit_begin_display(&mut self, staged: StagedDisplay) {
        self.state = staged.state;
        self.display_read = Some(staged.read);
    }

    /// Apply a committed `ServiceHealth` transition, clearing `display_read` whenever
    /// `display_id` is cleared.
    fn apply_committed(&mut self, next: ServiceHealth) {
        self.state = next;
        if next.display_id.is_none() {
            self.display_read = None;
        }
    }

    /// Stage clearing service health and any pending display read when following a later generation.
    fn stage_clear_followed(&self, tx: &mut Tx) -> Result<(), AppError> {
        if self.state != ServiceHealth::default() {
            ServiceHealth::default().write(tx)?;
            tx.delete(display::PENDING)?;
        }
        Ok(())
    }

    /// Reset durable health and display read in memory after following a later generation.
    fn clear(&mut self) {
        self.state = ServiceHealth::default();
        self.display_read = None;
    }
}

/// In-memory service-health state that survives state reloads across interrupted calls.
pub(crate) struct HealthRuntime {
    /// A verified health change awaiting its durable state and duty commit.
    pending: Option<ServiceHealth>,
    /// Device-clock interval for reporting a sustained outage (Dispatch spec 12.6).
    unreachable_after_ms: u64,
}

impl Default for HealthRuntime {
    fn default() -> Self {
        Self {
            pending: None,
            unreachable_after_ms: DEFAULT_UNREACHABLE_MS,
        }
    }
}

impl HealthRuntime {
    pub(super) fn set_unreachable_after_ms(&mut self, duration_ms: u64) {
        self.unreachable_after_ms = duration_ms;
    }

    pub(super) fn stage_pending(&mut self, next: ServiceHealth) {
        self.pending = Some(next);
    }

    pub(super) fn clear_pending(&mut self) {
        self.pending = None;
    }

    pub(super) fn pending(&self) -> Option<ServiceHealth> {
        self.pending
    }

    /// Effective recovery notice: detached own reads take precedence over a pending
    /// transition, which takes precedence over the committed state.
    pub(super) fn recovery_required(
        &self,
        durable: &DurableHealth,
        detached_notice: Option<RecoveryNotice>,
    ) -> Option<RecoveryNotice> {
        detached_notice
            .or_else(|| self.pending.and_then(|state| state.notice))
            .or(durable.state.notice)
    }

    /// Evaluate provider health from durable health, detached own reads, and a lazy
    /// device-clock read (invoked only after ruling out a recovery notice and confirming at
    /// least three outage attempts).
    pub(super) fn provider_health(
        &self,
        durable: &DurableHealth,
        detached_notice: Option<RecoveryNotice>,
        now_ms: impl FnOnce() -> u64,
    ) -> ProviderHealth {
        if let Some(notice) = self.recovery_required(durable, detached_notice) {
            return ProviderHealth::RecoveryRequired(notice);
        }
        if let Some(outage) = durable.state.outage
            && outage.tries >= 3
            && now_ms().saturating_sub(outage.since_ms) >= self.unreachable_after_ms
        {
            return ProviderHealth::Unreachable {
                since_ms: outage.since_ms,
            };
        }
        ProviderHealth::Ok
    }
}

/// Pure store and duty effects of committing `next` over `current`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HealthTransition {
    clear_display: bool,
    duty: Option<Duty>,
}

fn health_transition(current: ServiceHealth, next: ServiceHealth) -> Option<HealthTransition> {
    if current == next {
        return None;
    }
    let clear_display = current.display_id.is_some() && next.display_id.is_none();
    let duty = match (current.notice, next.notice) {
        (None, Some(notice)) => Some(Duty::RecoveryRequired { notice }),
        (Some(old), Some(notice)) if old.permanent != notice.permanent => {
            Some(Duty::RecoveryRequired { notice })
        }
        (Some(_), Some(_)) | (None, None) => None,
        (Some(old), None) => Some(Duty::RecoveryNoticeCleared {
            generation: old.generation,
        }),
    };
    Some(HealthTransition {
        clear_display,
        duty,
    })
}

impl App {
    fn detached_recovery_notice(&self) -> Option<RecoveryNotice> {
        self.client
            .own_reads
            .as_ref()
            .and_then(|reads| reads.notice())
    }

    /// This installation's verified notice, held across a restart (Dispatch spec 12.6).
    pub fn recovery_required(&self) -> Option<RecoveryNotice> {
        self.health_runtime
            .recovery_required(&self.state.health, self.detached_recovery_notice())
    }

    /// Set how long three or more unsuccessful calls to this installation's service
    /// must span before the host sees it as unreachable. Defaults to 15 minutes on
    /// join, reopen and restore (Dispatch spec 12.6).
    pub fn set_unreachable_after_ms(&mut self, duration_ms: u64) {
        self.health_runtime.set_unreachable_after_ms(duration_ms);
    }

    /// Whether the followed service answered, is unreachable, or requires recovery.
    pub fn provider_health(&self) -> ProviderHealth {
        self.health_runtime.provider_health(
            &self.state.health,
            self.detached_recovery_notice(),
            || self.now(),
        )
    }

    pub(super) fn refuse_on_observed_rollback(&self) -> Result<(), Refusal> {
        if self.client.own_reads.as_ref().is_some_and(|r| r.rollback()) {
            return Err(Refusal::Stopped);
        }
        Ok(())
    }

    pub(super) fn may_write_own(&self) -> Result<(), Refusal> {
        self.refuse_on_observed_rollback()?;
        if let Some(notice) = self.recovery_required() {
            return Err(Refusal::RecoveryRequired {
                generation: notice.generation,
            });
        }
        if self.state.health.display_pending()
            || self
                .client
                .own_reads
                .as_ref()
                .is_some_and(|r| r.display_pending())
        {
            return Err(Refusal::NotNow(
                "the display read is awaiting its original response".into(),
            ));
        }
        Ok(())
    }

    /// The durable notice and its host duty share a commit. On an unknown result a
    /// reload compares the desired state with what actually committed before retrying.
    pub(super) async fn keep_health(&mut self) -> Result<(), AppError> {
        let Some(next) = self.health_runtime.pending() else {
            return Ok(());
        };
        if let Some(transition) = health_transition(self.state.health.state(), next) {
            let mut tx = self.tx()?;
            next.write(&mut tx)?;
            if transition.clear_display {
                tx.delete(display::PENDING)?;
            }
            if let Some(duty) = transition.duty {
                self.keep_duty(&mut tx, duty)?;
            }
            self.commit(tx).await?;
            self.state.health.apply_committed(next);
        }
        self.client
            .hold_own_writes(next.notice.map(|notice| notice.generation));
        if let Some(reads) = &self.client.own_reads {
            reads.stored_display(next.display_id.is_some(), next.notice);
        }
        self.health_runtime.clear_pending();
        Ok(())
    }

    /// Persist verified decisions from the app and its detached reads before other effects.
    pub(super) async fn keep_read_decisions(&mut self) -> Result<(), AppError> {
        self.keep_health().await?;
        let Some(reads) = self.client.own_reads.clone() else {
            return Ok(());
        };
        while let Some(decision) = reads.first() {
            if !self.provider_superseded() {
                match decision {
                    crate::client::own::Decision::Notice(notice) => {
                        self.health_runtime.stage_pending(ServiceHealth {
                            notice,
                            outage: None,
                            ..self.state.health.state()
                        });
                        self.keep_health().await?;
                    }
                    crate::client::own::Decision::Rollback => {
                        if self.state.alarm.is_none() || self.alarm_dirty {
                            let error = self.recovery_rollback().await;
                            if !self.alarm_dirty {
                                reads.committed();
                            }
                            return Err(error);
                        }
                    }
                }
            }
            reads.committed();
        }
        Ok(())
    }

    pub(super) async fn recovery_rollback(&mut self) -> AppError {
        self.raise(Alarm::Rollback {
            reason: "Dispatch spec 12.6: a retired generation answered with a current head".into(),
        })
        .await
    }

    /// A later head requires a verified identity change before the caller can use its answer
    /// (Dispatch wire 7.1). The own directory can supply that identity itself.
    pub(super) async fn observe_own_answer(&mut self) -> Result<Option<u64>, AppError> {
        let Some(answer) = self.client.take_own_answer() else {
            return Ok(None);
        };
        let together = self.client.answered_together();
        self.keep_read_decisions().await?;
        let mut absence = together.as_ref().map(|shared| shared.absence());
        let next = self
            .health_after(answer, absence.get_or_insert_default(), self.now())
            .await;
        if let (Some(shared), Some(absence)) = (together, absence) {
            shared.keep_absence(absence);
        }
        let next = next?;
        if let OwnAnswer::Success(Some(generation)) = answer
            && generation > self.state.meta.generation
        {
            return Ok(Some(generation));
        }
        self.health_runtime.stage_pending(next);
        self.keep_health().await?;
        Ok(None)
    }

    /// The health after `answer`, one of those to the try of `absence`.
    pub(super) async fn health_after(
        &mut self,
        answer: OwnAnswer,
        absence: &mut Absence,
        now: u64,
    ) -> Result<ServiceHealth, AppError> {
        // A document read may change the app. The answer belongs to the original state.
        let mut next = self.state.health.state();
        match outage_action(answer, self.state.meta.generation) {
            OutageAction::CheckGeneration(seen) => {
                Box::pin(self.read_provider_document(Some(seen))).await?;
            }
            OutageAction::ConfirmService => {
                let named = match absence.named {
                    Some(named) => named,
                    None => {
                        // A look that fails confirms nothing, and the try makes no other.
                        absence.named = Some(false);
                        Box::pin(self.read_provider_document(None)).await?
                    }
                };
                absence.named = Some(named);
                if named {
                    next.count_failure(absence, now);
                }
            }
            OutageAction::Keep => {}
            OutageAction::Clear => {
                next.outage = None;
                absence.counted = false;
            }
            OutageAction::Count => next.count_failure(absence, now),
        }
        Ok(next)
    }

    /// Commit the step in which the app follows a later generation. It ends what held the
    /// app at the generation left: a recovery notice (Dispatch spec 12.6) and an alarm
    /// (Dispatch spec 10.1), each told in the same commit, and a first registration never
    /// answered there, which the registration at the generation followed replaces (Dispatch
    /// spec 12.5 step 4, 12.6 step 1).
    pub(super) async fn commit_followed_generation(&mut self, mut tx: Tx) -> Result<(), AppError> {
        if let Some(alarm) = self.state.alarm.clone() {
            tx.delete(super::key::ALARM)?;
            self.keep_duty(
                &mut tx,
                Duty::AlarmEnded {
                    alarm,
                    generation: self.state.meta.generation,
                },
            )?;
        }
        let unanswered = matches!(self.state.join, JoinStep::Registering { .. });
        if unanswered {
            tx.put(super::key::JOIN, &JoinStep::Done)?;
        }
        if let Some(old) = self.state.health.notice() {
            self.keep_duty(
                &mut tx,
                Duty::RecoveryNoticeCleared {
                    generation: old.generation,
                },
            )?;
        }
        self.state.health.stage_clear_followed(&mut tx)?;
        self.commit(tx).await?;
        self.state.alarm = None;
        if unanswered {
            self.state.join = JoinStep::Done;
        }
        self.state.health.clear();
        self.health_runtime.clear_pending();
        self.client
            .follow_own_reads(self.state.meta.generation, None, None);
        self.client.hold_own_writes(None);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{World, providers};
    use crate::testing::Fault;
    use pubky_dispatch_core::http::{self, NoticeReason};

    #[test]
    fn test_outage_action_distinguishes_heads_from_recovery_notices() {
        use OutageAction::*;
        let notice = |seen: Option<u64>| OwnAnswer::Notice {
            notice: seen.map(|generation| http::RecoveryNotice {
                generation,
                reason: NoticeReason::Behind,
                permanent: false,
            }),
            time_ms: 1,
        };
        for (answer, expected) in [
            (OwnAnswer::Success(Some(3)), CheckGeneration(3)),
            (notice(Some(3)), CheckGeneration(3)),
            (OwnAnswer::Success(Some(2)), Clear),
            (notice(Some(2)), Clear),
            (OwnAnswer::Success(Some(1)), Keep),
            (notice(Some(1)), Clear),
            (OwnAnswer::Success(None), Clear),
            (notice(None), Clear),
            (OwnAnswer::Answered, Clear),
            (OwnAnswer::NotHosted, ConfirmService),
            (OwnAnswer::Unavailable, Count),
        ] {
            assert_eq!(outage_action(answer, 2), expected, "{answer:?}");
        }
    }

    async fn not_hosted_at_new_epoch() -> (World, providers::Router, App, u64) {
        let w = World::new();
        let router = providers::Router::of(&w);
        let app = providers::join(&w, &router).await;
        let newer = w.next_doc(|body| body.data_epoch += 1);
        w.dispatch.fail_next(Fault::Error {
            path: "/feed".into(),
            code: http::ErrorCode::NotFound,
            current: http::not_hosted_current(),
        });
        (w, router, app, newer.version())
    }

    #[tokio::test]
    async fn test_outage_not_hosted_keeps_the_new_epoch_when_fetching_its_keys_fails() {
        let (w, router, mut app, version) = not_hosted_at_new_epoch().await;
        let me = app.app_id();
        let before = router.log().len();
        let reads = w.homeserver.identity_reads(&app.identity());
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/keys".into(),
            after: 0,
        });

        // The signed refusal prompts a document read. The caller sees the
        // failure to fetch keys for the new epoch (Dispatch spec 3.5, 12.6).
        let error = app.check_for_move().await.unwrap_err();
        assert!(matches!(error, AppError::Transport(_)), "{error:?}");
        let mut calls = router.log().split_off(before);
        calls.retain(|call| call.contains("/feed") || call.ends_with("/keys"));
        assert!(
            matches!(&calls[..], [feed, keys] if feed.contains("/feed") && keys.ends_with("/keys")),
            "{calls:?}"
        );
        assert_eq!(w.homeserver.identity_reads(&app.identity()), reads + 1);
        let outage = app.state.health.state().outage;
        assert_eq!(outage.map(|o| o.since_ms), Some(app.now()));
        assert_eq!(app.own_identity().version(), version);
        drop(app);

        let loaded = w.load(me).await;
        assert_eq!(loaded.own_identity().version(), version);
        assert_eq!(loaded.state.health.state().outage, outage);
        assert!(loaded.recovery_required().is_none());
    }

    #[tokio::test]
    async fn test_outage_not_hosted_keeps_the_new_epoch_when_key_fetch_is_cancelled() {
        use crate::error::TransportError;
        use crate::testing::{DISPATCH_ORIGIN, ScriptedDispatch};
        use crate::transport::{BoxFuture, Request, Response, Transport};
        use futures_util::FutureExt;
        use std::sync::Arc;

        struct HoldKeys(Arc<ScriptedDispatch>);

        impl Transport for HoldKeys {
            fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
                if request.path_and_query.ends_with("/keys") {
                    return Box::pin(std::future::pending());
                }
                Box::pin(std::future::ready(self.0.handle(&request)))
            }

            fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
                Box::pin(std::future::pending())
            }
        }

        let (w, router, mut app, version) = not_hosted_at_new_epoch().await;
        let me = app.app_id();
        let prior_health = app.state.health.clone();
        router.add_transport(DISPATCH_ORIGIN, Arc::new(HoldKeys(w.dispatch.clone())));
        // The store commits inline and the router logs before sending. Drop
        // the caller at the key request, when the document must be durable.
        assert!(app.check_for_move().now_or_never().is_none());
        assert!(
            router
                .log()
                .last()
                .is_some_and(|call| call.ends_with("/keys"))
        );
        assert_eq!(app.own_identity().version(), version);
        let health = app.state.health.clone();
        assert_eq!(health, prior_health);
        // Check the store before a subsequent call can repair anything.
        let saved = App::read_state(&app.reader()).await.unwrap();
        assert_eq!(saved.own_doc.version(), version);
        assert_eq!(saved.health, health);
        app.ready_local().await.unwrap();
        assert_eq!(app.own_identity().version(), version);
        assert_eq!(app.state.health, health);
        drop(app);

        let loaded = w.load(me).await;
        assert_eq!(loaded.own_identity().version(), version);
        assert_eq!(loaded.state.health, health);
    }

    #[tokio::test]
    async fn test_outage_counts_not_hosted_only_for_the_confirmed_service() {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let identity = app.identity();
        let reads = || w.homeserver.identity_reads(&identity);
        let now = app.now();
        let before = reads();
        let mut absence = Absence::default();
        let failed = app
            .health_after(OwnAnswer::Unavailable, &mut absence, now)
            .await
            .unwrap();
        assert_eq!(reads(), before);
        let first = Outage {
            since_ms: now,
            tries: 1,
        };
        assert_eq!(failed.outage, Some(first));
        app.health_runtime.stage_pending(failed);
        app.keep_health().await.unwrap();

        let second = Outage { tries: 2, ..first };
        for (answer, down, lookups, expected) in [
            (OwnAnswer::NotHosted, true, 1, Some(first)),
            (OwnAnswer::NotHosted, false, 1, Some(second)),
            (OwnAnswer::Success(Some(2)), false, 1, Some(first)),
            (OwnAnswer::Success(Some(0)), false, 0, Some(first)),
            (OwnAnswer::Success(Some(1)), false, 0, None),
            (OwnAnswer::Unavailable, false, 0, Some(second)),
        ] {
            w.homeserver.set_down(down);
            let before = reads();
            let mut absence = Absence::default();
            let next = app
                .health_after(answer, &mut absence, now + 1)
                .await
                .unwrap();
            assert_eq!(reads() - before, lookups, "{answer:?}");
            assert_eq!(next.outage, expected, "{answer:?}");
            assert_eq!(app.state.health.state(), failed);
        }
    }

    /// The answers of one try, after a try that failed: each is judged as it is taken, and the own
    /// `identity.json` is read for one refusal at most.
    #[tokio::test]
    async fn test_outage_counts_one_try_once_whatever_its_answers() {
        use OwnAnswer::{NotHosted, Success, Unavailable};

        let w = World::new();
        let mut app = w.join("wallet").await;
        let identity = app.identity();
        let now = app.now();
        let before = ServiceHealth {
            outage: Some(Outage {
                since_ms: now,
                tries: 1,
            }),
            ..ServiceHealth::default()
        };
        let (here, later) = (Success(Some(1)), Success(Some(2)));
        for (answers, down, lookups) in [
            (vec![(NotHosted, 2), (Unavailable, 2)], false, 1),
            (vec![(Unavailable, 2), (NotHosted, 2)], false, 1),
            (
                vec![(NotHosted, 1), (NotHosted, 1), (Unavailable, 2)],
                true,
                1,
            ),
            // A head of a later generation the `identity.json` doesn't name is no answer.
            (vec![(Unavailable, 2), (later, 2), (NotHosted, 2)], false, 2),
            // One that shows the service there ends the outage, also the part this try had in it.
            (
                vec![
                    (Unavailable, 2),
                    (here, 0),
                    (NotHosted, 1),
                    (Unavailable, 1),
                ],
                false,
                1,
            ),
        ] {
            app.health_runtime.stage_pending(before);
            app.keep_health().await.unwrap();
            w.homeserver.set_down(down);
            let reads = w.homeserver.identity_reads(&identity);
            let mut absence = Absence::default();
            for (answer, tries) in &answers {
                let next = app.health_after(*answer, &mut absence, now + 1).await;
                app.health_runtime.stage_pending(next.unwrap());
                app.keep_health().await.unwrap();
                let counted = app
                    .state
                    .health
                    .state()
                    .outage
                    .map_or(0, |outage| outage.tries);
                assert_eq!(counted, *tries, "{answer:?} of {answers:?}");
            }
            let read = w.homeserver.identity_reads(&identity) - reads;
            assert_eq!(read, lookups, "{answers:?}");
        }
    }

    #[test]
    fn test_health_transition_and_duty_rules() {
        let base = ServiceHealth::default();
        assert_eq!(health_transition(base, base), None);

        let notice_temp = RecoveryNotice {
            generation: 2,
            reason: Some(NoticeReason::Behind),
            permanent: false,
            first_seen_ms: 100,
            service_time_ms: 200,
        };
        let notice_perm = RecoveryNotice {
            permanent: true,
            ..notice_temp
        };

        // Notice added emits RecoveryRequired.
        let with_temp = ServiceHealth {
            notice: Some(notice_temp),
            ..base
        };
        assert_eq!(
            health_transition(base, with_temp),
            Some(HealthTransition {
                clear_display: false,
                duty: Some(Duty::RecoveryRequired {
                    notice: notice_temp
                }),
            })
        );

        // Same permanence does not re-emit duty even if outage changes.
        let with_temp_outage = ServiceHealth {
            outage: Some(Outage {
                since_ms: 100,
                tries: 1,
            }),
            ..with_temp
        };
        assert_eq!(
            health_transition(with_temp, with_temp_outage),
            Some(HealthTransition {
                clear_display: false,
                duty: None,
            })
        );

        // Upgrading permanence emits RecoveryRequired again.
        let with_perm = ServiceHealth {
            notice: Some(notice_perm),
            ..with_temp
        };
        assert_eq!(
            health_transition(with_temp, with_perm),
            Some(HealthTransition {
                clear_display: false,
                duty: Some(Duty::RecoveryRequired {
                    notice: notice_perm
                }),
            })
        );

        // Downgrading permanence also emits RecoveryRequired.
        assert_eq!(
            health_transition(with_perm, with_temp),
            Some(HealthTransition {
                clear_display: false,
                duty: Some(Duty::RecoveryRequired {
                    notice: notice_temp
                }),
            })
        );

        // Changing generation with the same permanence emits no new duty.
        let next_gen_same_perm = ServiceHealth {
            notice: Some(RecoveryNotice {
                generation: 3,
                ..notice_perm
            }),
            ..with_perm
        };
        assert_eq!(
            health_transition(with_perm, next_gen_same_perm),
            Some(HealthTransition {
                clear_display: false,
                duty: None,
            })
        );

        // Adding or replacing display_id never sets clear_display.
        let with_display = ServiceHealth {
            display_id: Some([7; 16]),
            ..with_perm
        };
        let with_other_display = ServiceHealth {
            display_id: Some([8; 16]),
            ..with_perm
        };
        assert_eq!(
            health_transition(with_perm, with_display),
            Some(HealthTransition {
                clear_display: false,
                duty: None,
            })
        );
        assert_eq!(
            health_transition(with_display, with_other_display),
            Some(HealthTransition {
                clear_display: false,
                duty: None,
            })
        );

        // Clearing notice and display_id emits RecoveryNoticeCleared and marks clear_display.
        assert_eq!(
            health_transition(with_display, base),
            Some(HealthTransition {
                clear_display: true,
                duty: Some(Duty::RecoveryNoticeCleared { generation: 2 }),
            })
        );
    }

    #[test]
    fn test_health_runtime_precedence_lazy_clock_and_unreachable_threshold() {
        let mut runtime = HealthRuntime::default();
        runtime.set_unreachable_after_ms(5_000);

        let clock_calls = std::cell::Cell::new(0usize);
        let clock = |now: u64| {
            let calls = &clock_calls;
            move || {
                calls.set(calls.get() + 1);
                now
            }
        };

        let durable_notice = RecoveryNotice {
            generation: 1,
            reason: Some(NoticeReason::Behind),
            permanent: false,
            first_seen_ms: 100,
            service_time_ms: 200,
        };
        let pending_notice = RecoveryNotice {
            generation: 2,
            reason: Some(NoticeReason::Behind),
            permanent: false,
            first_seen_ms: 100,
            service_time_ms: 200,
        };
        let detached_notice = RecoveryNotice {
            generation: 3,
            reason: Some(NoticeReason::Behind),
            permanent: true,
            first_seen_ms: 100,
            service_time_ms: 200,
        };

        let mut durable = DurableHealth::default();
        // Healthy path does not read the host clock.
        assert_eq!(
            runtime.provider_health(&durable, None, clock(100_000)),
            ProviderHealth::Ok
        );
        assert_eq!(clock_calls.get(), 0);

        // Fewer than 3 tries is never Unreachable and does not read the host clock.
        durable.state.outage = Some(Outage {
            since_ms: 1_000,
            tries: 2,
        });
        assert_eq!(
            runtime.provider_health(&durable, None, clock(100_000)),
            ProviderHealth::Ok
        );
        assert_eq!(clock_calls.get(), 0);

        // Once 3+ tries exist with no recovery notice, the clock is read lazily.
        durable.state.outage = Some(Outage {
            since_ms: 1_000,
            tries: 3,
        });
        assert_eq!(
            runtime.provider_health(&durable, None, clock(5_999)),
            ProviderHealth::Ok
        );
        assert_eq!(clock_calls.get(), 1);
        assert_eq!(
            runtime.provider_health(&durable, None, clock(6_000)),
            ProviderHealth::Unreachable { since_ms: 1_000 }
        );
        assert_eq!(clock_calls.get(), 2);

        // Precedence: detached > pending > durable; none reads the host clock.
        durable.state.notice = Some(durable_notice);
        assert_eq!(
            runtime.recovery_required(&durable, None),
            Some(durable_notice)
        );
        assert_eq!(
            runtime.provider_health(&durable, None, clock(6_000)),
            ProviderHealth::RecoveryRequired(durable_notice)
        );
        assert_eq!(clock_calls.get(), 2);

        runtime.stage_pending(ServiceHealth {
            notice: Some(pending_notice),
            ..ServiceHealth::default()
        });
        assert_eq!(
            runtime.recovery_required(&durable, None),
            Some(pending_notice)
        );
        assert_eq!(
            runtime.provider_health(&durable, None, clock(6_000)),
            ProviderHealth::RecoveryRequired(pending_notice)
        );
        assert_eq!(clock_calls.get(), 2);

        assert_eq!(
            runtime.recovery_required(&durable, Some(detached_notice)),
            Some(detached_notice)
        );
        assert_eq!(
            runtime.provider_health(&durable, Some(detached_notice), clock(6_000)),
            ProviderHealth::RecoveryRequired(detached_notice)
        );
        assert_eq!(clock_calls.get(), 2);
    }

    #[tokio::test]
    async fn test_provider_health_reads_host_clock_only_for_sustained_outage_check() {
        use crate::clock::Clock;
        use crate::store::StateStore;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingClock {
            inner: Arc<crate::clock::TestClock>,
            calls: Arc<AtomicUsize>,
        }

        impl Clock for CountingClock {
            fn now_ms(&self) -> u64 {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.inner.now_ms()
            }
        }

        let w = World::new();
        let router = providers::Router::of(&w);
        let calls = Arc::new(AtomicUsize::new(0));
        let mut env = router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>);
        env.clock = Arc::new(CountingClock {
            inner: Arc::clone(&w.clock),
            calls: Arc::clone(&calls),
        });
        let mut app = App::join(
            env,
            w.protocol.clone(),
            World::config(),
            providers::approve_with(&w, &[]),
        )
        .await
        .unwrap();
        app.set_unreachable_after_ms(5_000);
        let now = w.clock.now_ms();

        // Healthy: no clock read.
        let before = calls.load(Ordering::Relaxed);
        assert_eq!(app.provider_health(), ProviderHealth::Ok);
        assert_eq!(calls.load(Ordering::Relaxed), before);

        // Fewer than 3 tries: no clock read.
        app.health_runtime.stage_pending(ServiceHealth {
            outage: Some(Outage {
                since_ms: now,
                tries: 2,
            }),
            ..ServiceHealth::default()
        });
        app.keep_health().await.unwrap();
        let before = calls.load(Ordering::Relaxed);
        assert_eq!(app.provider_health(), ProviderHealth::Ok);
        assert_eq!(calls.load(Ordering::Relaxed), before);

        // Recovery notice overrides outage: no clock read even with 3 tries.
        let notice = RecoveryNotice {
            generation: app.state.meta.generation,
            reason: Some(NoticeReason::Behind),
            permanent: false,
            first_seen_ms: now,
            service_time_ms: now,
        };
        app.health_runtime.stage_pending(ServiceHealth {
            notice: Some(notice),
            outage: Some(Outage {
                since_ms: now,
                tries: 3,
            }),
            ..ServiceHealth::default()
        });
        app.keep_health().await.unwrap();
        let before = calls.load(Ordering::Relaxed);
        assert_eq!(
            app.provider_health(),
            ProviderHealth::RecoveryRequired(notice)
        );
        assert_eq!(calls.load(Ordering::Relaxed), before);

        // Without a recovery notice and with 3 tries, the clock is read lazily once.
        app.health_runtime.stage_pending(ServiceHealth {
            notice: None,
            outage: Some(Outage {
                since_ms: now,
                tries: 3,
            }),
            ..ServiceHealth::default()
        });
        app.keep_health().await.unwrap();
        w.clock.advance_ms(5_000);
        let before = calls.load(Ordering::Relaxed);
        assert_eq!(
            app.provider_health(),
            ProviderHealth::Unreachable { since_ms: now }
        );
        assert_eq!(calls.load(Ordering::Relaxed), before + 1);
    }

    #[tokio::test]
    async fn test_commit_followed_generation_stages_duty_before_health_reset() {
        use std::sync::{Arc, Mutex};

        use crate::clock::Clock;
        use crate::error::StoreError;
        use crate::store::{
            AcquireOutcome, CommitOutcome, KeyValue, StateStore, StoreOwner, Write, WriteBatch,
        };

        type RecordedBatch = Vec<(bool, Vec<u8>)>;

        struct RecordingStore {
            inner: Arc<dyn StateStore>,
            batches: Mutex<Vec<RecordedBatch>>,
        }

        impl RecordingStore {
            fn record(&self, batch: &WriteBatch) {
                let ops: RecordedBatch = batch
                    .writes()
                    .iter()
                    .filter_map(|write| match write {
                        Write::Put { key, .. } => Some((true, key.clone())),
                        Write::Delete { key, .. } => Some((false, key.clone())),
                        Write::DeletePrefix { .. } => None,
                    })
                    .collect();
                self.batches.lock().unwrap().push(ops);
            }

            fn take_batches(&self) -> Vec<RecordedBatch> {
                std::mem::take(&mut *self.batches.lock().unwrap())
            }
        }

        impl StateStore for RecordingStore {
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
                self.inner.scan(ns, prefix, after, limit)
            }

            fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
                self.record(&batch);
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
                self.record(&batch);
                self.inner.commit_if(ns, owner, batch)
            }
        }

        let w = World::new();
        let router = providers::Router::of(&w);
        let store = Arc::new(RecordingStore {
            inner: Arc::clone(&w.store) as Arc<dyn StateStore>,
            batches: Mutex::new(Vec::new()),
        });
        let env = router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>);
        let mut app = App::join(
            env,
            w.protocol.clone(),
            World::config(),
            providers::approve_with(&w, &[]),
        )
        .await
        .unwrap();
        let display_read = app.begin_display_read().await.unwrap();
        assert_eq!(
            app.pending_display_read().map(DisplayRead::id),
            Some(display_read.id())
        );

        let now = w.clock.now_ms();
        let notice = RecoveryNotice {
            generation: app.state.meta.generation,
            reason: Some(NoticeReason::Behind),
            permanent: false,
            first_seen_ms: now,
            service_time_ms: now,
        };
        app.health_runtime.stage_pending(ServiceHealth {
            notice: Some(notice),
            outage: Some(Outage {
                since_ms: now,
                tries: 3,
            }),
            ..app.state.health.state()
        });
        app.keep_health().await.unwrap();
        assert_eq!(app.recovery_required(), Some(notice));
        assert!(
            app.reader()
                .get::<DisplayRead>(display::PENDING)
                .await
                .unwrap()
                .is_some()
        );

        // Duty staging failure returns Corrupt without committing or mutating health/display.
        store.take_batches();
        let saved_next_duty = app.state.next_duty;
        app.state.next_duty = u64::MAX;
        let tx = app.tx().unwrap();
        let err = app.commit_followed_generation(tx).await.unwrap_err();
        assert!(
            matches!(err, AppError::Store(StoreError::Corrupt)),
            "{err:?}"
        );
        assert!(store.take_batches().is_empty());
        assert_eq!(app.recovery_required(), Some(notice));
        assert_eq!(
            app.pending_display_read().map(DisplayRead::id),
            Some(display_read.id())
        );
        assert_eq!(
            ServiceHealth::read(&app.reader(), app.state.meta.generation)
                .await
                .unwrap()
                .notice,
            Some(notice)
        );
        assert!(
            app.reader()
                .get::<DisplayRead>(display::PENDING)
                .await
                .unwrap()
                .is_some()
        );

        // Normal followed generation stages RecoveryNoticeCleared duty strictly before
        // resetting HEALTH and deleting display::PENDING in the same committed batch.
        app.state.next_duty = saved_next_duty;
        store.take_batches();
        let tx = app.tx().unwrap();
        app.commit_followed_generation(tx).await.unwrap();
        let committed = store.take_batches();
        assert_eq!(committed.len(), 1);
        let ops = &committed[0];
        let duty_pos = ops
            .iter()
            .position(|(is_put, key)| *is_put && key.starts_with(b"duty/"))
            .unwrap();
        let health_pos = ops
            .iter()
            .position(|(is_put, key)| !*is_put && key.as_slice() == HEALTH.as_bytes())
            .unwrap();
        let pending_delete_pos = ops
            .iter()
            .position(|(is_put, key)| !*is_put && key.as_slice() == display::PENDING.as_bytes())
            .unwrap();
        assert!(
            duty_pos < health_pos,
            "expected duty before health: {ops:?}"
        );
        assert!(
            health_pos < pending_delete_pos,
            "expected health before pending delete: {ops:?}"
        );
        assert_eq!(app.recovery_required(), None);
        assert_eq!(app.pending_display_read(), None);
        assert_eq!(app.provider_health(), ProviderHealth::Ok);
        assert_eq!(
            ServiceHealth::read(&app.reader(), app.state.meta.generation)
                .await
                .unwrap(),
            ServiceHealth::default()
        );
        assert!(
            app.reader()
                .get::<DisplayRead>(display::PENDING)
                .await
                .unwrap()
                .is_none()
        );
        assert!(app.take_events().iter().any(|e| matches!(
            e,
            crate::app::AppEvent::RecoveryNoticeCleared { generation, .. }
                if *generation == notice.generation
        )));
    }
}
