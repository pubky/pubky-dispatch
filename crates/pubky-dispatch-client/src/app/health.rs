//! What this installation learned from its own signed requests (Dispatch spec 12.6).

use serde::{Deserialize, Serialize};

use super::App;
use super::error::{Alarm, AppError, Refusal};
use super::events::Duty;
use super::state::{JoinStep, Reader, Tx};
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

impl App {
    /// This installation's verified notice, held across a restart (Dispatch spec 12.6).
    pub fn recovery_required(&self) -> Option<RecoveryNotice> {
        self.client
            .own_reads
            .as_ref()
            .and_then(|reads| reads.notice())
            .or_else(|| self.pending_health.and_then(|state| state.notice))
            .or(self.state.health.notice)
    }

    /// Set how long three or more unsuccessful calls to this installation's service
    /// must span before the host sees it as unreachable. Defaults to 15 minutes on
    /// join, reopen and restore (Dispatch spec 12.6).
    pub fn set_unreachable_after_ms(&mut self, duration_ms: u64) {
        self.unreachable_after_ms = duration_ms;
    }

    /// Whether the followed service answered, is unreachable, or requires recovery.
    pub fn provider_health(&self) -> ProviderHealth {
        if let Some(notice) = self.recovery_required() {
            return ProviderHealth::RecoveryRequired(notice);
        }
        if let Some(outage) = self.state.health.outage
            && outage.tries >= 3
            && self.now().saturating_sub(outage.since_ms) >= self.unreachable_after_ms
        {
            return ProviderHealth::Unreachable {
                since_ms: outage.since_ms,
            };
        }
        ProviderHealth::Ok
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
        if self.state.health.display_id.is_some()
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
        let Some(next) = self.pending_health else {
            return Ok(());
        };
        if self.state.health != next {
            let mut tx = self.tx()?;
            next.write(&mut tx)?;
            if self.state.health.display_id.is_some() && next.display_id.is_none() {
                tx.delete(super::display::PENDING)?;
            }
            match (self.state.health.notice, next.notice) {
                (before, Some(notice))
                    if before.is_none_or(|old| old.permanent != notice.permanent) =>
                {
                    self.keep_duty(&mut tx, Duty::RecoveryRequired { notice })?;
                }
                (Some(old), None) => {
                    self.keep_duty(
                        &mut tx,
                        Duty::RecoveryNoticeCleared {
                            generation: old.generation,
                        },
                    )?;
                }
                _ => {}
            }
            self.commit(tx).await?;
            self.state.health = next;
            if next.display_id.is_none() {
                self.state.display_read = None;
            }
        }
        self.client
            .hold_own_writes(next.notice.map(|notice| notice.generation));
        if let Some(reads) = &self.client.own_reads {
            reads.stored_display(next.display_id.is_some(), next.notice);
        }
        self.pending_health = None;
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
                        self.pending_health = Some(ServiceHealth {
                            notice,
                            outage: None,
                            ..self.state.health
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
        self.pending_health = Some(next);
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
        let mut next = self.state.health;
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
        if let Some(old) = self.state.health.notice {
            self.keep_duty(
                &mut tx,
                Duty::RecoveryNoticeCleared {
                    generation: old.generation,
                },
            )?;
        }
        if self.state.health != ServiceHealth::default() {
            ServiceHealth::default().write(&mut tx)?;
            tx.delete(super::display::PENDING)?;
        }
        self.commit(tx).await?;
        self.state.alarm = None;
        if unanswered {
            self.state.join = JoinStep::Done;
        }
        self.state.health = ServiceHealth::default();
        self.state.display_read = None;
        self.pending_health = None;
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
        let outage = app.state.health.outage;
        assert_eq!(outage.map(|o| o.since_ms), Some(app.now()));
        assert_eq!(app.own_identity().version(), version);
        drop(app);

        let loaded = w.load(me).await;
        assert_eq!(loaded.own_identity().version(), version);
        assert_eq!(loaded.state.health.outage, outage);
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
        let prior_health = app.state.health;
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
        let health = app.state.health;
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
        app.pending_health = Some(failed);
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
            assert_eq!(app.state.health, failed);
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
            app.pending_health = Some(before);
            app.keep_health().await.unwrap();
            w.homeserver.set_down(down);
            let reads = w.homeserver.identity_reads(&identity);
            let mut absence = Absence::default();
            for (answer, tries) in &answers {
                let next = app.health_after(*answer, &mut absence, now + 1).await;
                app.pending_health = Some(next.unwrap());
                app.keep_health().await.unwrap();
                let counted = app.state.health.outage.map_or(0, |outage| outage.tries);
                assert_eq!(counted, *tries, "{answer:?} of {answers:?}");
            }
            let read = w.homeserver.identity_reads(&identity) - reads;
            assert_eq!(read, lookups, "{answers:?}");
        }
    }
}
