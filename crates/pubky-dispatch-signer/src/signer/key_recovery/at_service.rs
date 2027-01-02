//! At-service key-only recovery surveys and execution (Dispatch spec 12.8; wire 3.13).

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::store::OwnedStoreHandle;
use pubky_dispatch_core::enc::{hash, random_bytes};
use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, AppCert, AppRecord, Enrollment, EnrollmentAnswer,
    EnrollmentBody, IdentityDoc, Limits, SIGNER_BACKUP_PATH, app_record_path,
};
use pubky_dispatch_core::sig::SignedDoc;

use super::reconcile::{
    OtherCopies, account_key, copies_of, fresh_records, known_clients, marks_of, revoked_for_good,
    served_cert, take_earliest_ends,
};
use super::survey::{
    AppFate, BackupFound, Fates, Found, Held, KeyPlan, KeyRecoveryConfirmed, KeyRecoveryKind,
    KeyRecoverySurvey, PublishedCopies, backup_matches, digest_of, no_answer_for_now, stop,
    unavailable,
};
use crate::error::{KeyRecoveryStop, RecordsFault, Refusal, Result, SignerError};
use crate::key::{BackupView, IdentityKeyring};
use crate::signer::clients::{RequestClient, Target};
use crate::signer::restore::{
    RestoreLocal, SavedTakeOver, backup_unknown, check_local_restore, local_damage,
};
use crate::signer::role::check_own;
use crate::signer::{Signer, SignerEnv, gate};
use crate::state::{
    self, DeliverStep, Flow, KeyEnrollmentStep, Newest, RecoveryEnrollment, Service, SignerState,
};

impl Signer {
    /// Survey a recovery with the identity key alone, in place (Dispatch spec 12.8): when the
    /// restore from the backup refuses ([`Refusal::NoBackup`], [`Refusal::UnreadableBackup`],
    /// [`Refusal::StaleBackup`]). It reads, and writes nothing. The user confirms it
    /// ([`KeyRecoveryConfirmed`]) and [`Signer::restore`] carries it out. Beside it, and
    /// wherever it is refused, a provider loss with the key alone is offered
    /// ([`Signer::survey_provider_loss_with_key`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::KeyRecovery`] with the reason it can't go ahead; what [`Signer::restore`]
    /// refuses first (an erased account, a flow in progress, a hand-over or a take-over);
    /// [`SignerError::Alarm`] while an alarm is held; the Dispatch's or the Homeserver's error.
    pub async fn survey_key_recovery(&mut self) -> Result<KeyRecoverySurvey> {
        self.refresh().await?;
        // Over a first setup overtaken elsewhere, as [`Signer::restore`] goes.
        let goes_over = matches!(self.flow, Some(Flow::KeyRecover { .. }))
            || self.first_setup_overtaken().await;
        check_local_restore(&self.state, !goes_over && self.flow_blocks_restore())?;
        self.survey_held_records().await
    }

    /// [`Signer::survey_key_recovery`] of the records held, once the caller checked what they
    /// have in progress.
    pub(in crate::signer) async fn survey_held_records(&self) -> Result<KeyRecoverySurvey> {
        let marks = marks_of(&self.state)?;
        let first = self.first_enrollment_origin()?;
        let selected = self.first_key_selection()?;
        let origin = selected
            .as_ref()
            .map(|observation| observation.body().origin.as_str());
        Ok(self
            .key_plan(&self.state, &marks, origin, first, selected.as_ref())
            .await?
            .survey)
    }

    /// Until an in-place first restore holds a document, its selected existing enrollment
    /// supplies the original account for a fresh survey (Dispatch account binding 3).
    fn first_key_selection(&self) -> Result<Option<AccountObservation>> {
        if self.state.before_first_version()
            && let Some(Flow::KeyRecover {
                origin,
                enrollment: RecoveryEnrollment::Ready { observation, .. },
                fresh: false,
                ..
            }) = &self.flow
        {
            return observation
                .verify(&self.state.identity, origin)
                .map(Some)
                .map_err(SignerError::StoredData);
        }
        Ok(None)
    }

    /// Survey a recovery with the identity key alone for a store that holds no records for
    /// the identity, or unusable ones, or such a recovery a crash left (Dispatch spec 12.8), as
    /// on a new device. It reads, and writes nothing; [`Signer::restore_new`] or
    /// [`Signer::restore_over_unusable`] carries it out.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`.
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadySetUp`] for usable records, which [`Signer::survey_key_recovery`]
    /// surveys in place; [`RecordsFault::InvalidHeader`] for those of another version of the
    /// signer, which the updated app opens; otherwise as [`Signer::survey_key_recovery`].
    pub async fn survey_key_recovery_new(
        env: SignerEnv,
        keyring: IdentityKeyring,
    ) -> Result<KeyRecoverySurvey> {
        Self::survey_new(env, keyring, None).await
    }

    /// [`Signer::survey_key_recovery_new`] at the `origin` the user supplies (Dispatch spec
    /// 12.8). Offer this when no signed copy is found ([`KeyRecoveryStop::NoCopy`]) or
    /// the service named by the newest copy no longer serves the account
    /// ([`KeyRecoveryStop::NotServing`]).
    ///
    /// If the service named by the copy can't be reached, or answers `503 unavailable`, or its
    /// account discovery with a server error that can't be checked, the survey returns that
    /// error in [`SignerError::Dispatch`]. A temporary outage and an unreachable former
    /// service give the same error. Offer to retry there, or let the user supply the current
    /// origin if they know the account moved.
    ///
    /// The supplied service's copy must verify and name `origin` and the key that signed
    /// its answers. No copy the install reads may be newer. The survey identifies the
    /// origin as the user's ([`KeyRecoverySurvey::origin_supplied`]).
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`.
    ///
    /// # Errors
    ///
    /// As [`Signer::survey_key_recovery_new`].
    pub async fn survey_key_recovery_new_at(
        env: SignerEnv,
        keyring: IdentityKeyring,
        origin: &str,
    ) -> Result<KeyRecoverySurvey> {
        let mut survey = Self::survey_new(env, keyring, Some(origin)).await?;
        survey.origin_supplied = true;
        Ok(survey)
    }

    /// [`Signer::survey_key_recovery_new`], at `asked` when the user gave an origin.
    async fn survey_new(
        env: SignerEnv,
        keyring: IdentityKeyring,
        asked: Option<&str>,
    ) -> Result<KeyRecoverySurvey> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let mut first = None;
        let (kept, marks, origin) = match state::load(&store, &identity).await {
            Ok(None) => (None, Vec::new(), None),
            Ok(Some((
                state,
                Some(Flow::KeyRecover {
                    fresh: true,
                    origin,
                    ..
                }),
            ))) => (Some(state), Vec::new(), Some(origin)),
            Ok(Some(_)) => return Err(Refusal::AlreadySetUp.into()),
            Err(error) => {
                local_damage(error)?;
                let records = state::read(&store, &identity).await?;
                let mut local = RestoreLocal::unusable(records, &identity, SavedTakeOver::Binds)?;
                first = local.first_account_origin.take();
                let fresh = state::fresh(&store, identity, [0; 16]).await?;
                (Some(fresh_records(fresh, &local)), copies_of(&local), None)
            }
        };
        let signer = Self::restore_target(env, keyring, store).await?;
        let kept = kept.unwrap_or_else(|| signer.state.clone());
        Ok(signer
            .key_plan(
                &kept,
                &marks,
                asked.or(origin.as_deref()),
                first.as_deref(),
                None,
            )
            .await?
            .survey)
    }

    /// The survey the recovery pending on this store goes on under, read as
    /// [`Signer::restore_or_key_recovery`] reads it: at the service and the account its
    /// enrollment selected, also when no other copy names them any more.
    pub(in crate::signer) async fn survey_pending(&mut self) -> Result<KeyRecoverySurvey> {
        self.refresh().await?;
        let Some(Flow::KeyRecover {
            origin, enrollment, ..
        }) = &self.flow
        else {
            return Err(Refusal::NoPendingKeyRecovery.into());
        };
        let (observed, _) = enrollment.existing(&self.state.identity, origin)?;
        let marks = marks_of(&self.state)?;
        Ok(self
            .key_plan(&self.state, &marks, Some(origin), None, Some(&observed))
            .await?
            .survey)
    }

    /// New records for this signer's install ([`state::fresh`]).
    async fn new_records(&self) -> Result<SignerState> {
        state::fresh(&self.store, self.state.identity, self.state.install).await
    }

    /// The survey over the unusable records `local` was read from.
    pub(in crate::signer) async fn survey_over(
        &self,
        local: &RestoreLocal,
    ) -> Result<KeyRecoverySurvey> {
        let kept = fresh_records(self.new_records().await?, local);
        let first = local.first_account_origin.as_deref();
        let plan = self
            .key_plan(&kept, &copies_of(local), None, first, None)
            .await?;
        Ok(plan.survey)
    }

    /// Go on with the recovery with the key alone a crash left on a store that held no
    /// records, under the user's confirmation `confirmed`.
    pub(in crate::signer) async fn continue_fresh(
        env: SignerEnv,
        keyring: IdentityKeyring,
        store: OwnedStoreHandle,
        confirmed: KeyRecoveryConfirmed,
    ) -> Result<Self> {
        let identity = keyring.public_key();
        let fresh = matches!(
            state::load(&store, &identity).await?,
            Some((_, Some(Flow::KeyRecover { fresh: true, .. })))
        );
        if !fresh {
            return Err(Refusal::AlreadySetUp.into());
        }
        let mut signer = Self::open_owned(env, keyring, store).await?;
        Box::pin(signer.restore_or_key_recovery(confirmed, None)).await?;
        Ok(signer)
    }

    /// A restore confirmed for a recovery with the key alone, `confirmed`, with one pending
    /// on this store (Dispatch spec 12.8, "Restoring the signer"). Its enrollment is settled
    /// first, as a stop settles it ([`Signer::key_recovery_may_stop`]), with nothing of
    /// `confirmed` kept. Then, once the recovery may stop and local records allow a restore,
    /// the recovery's own survey is read, as the recovery reads it. When it is the survey
    /// `confirmed` binds and shows the backup matching the service's copy, for the same
    /// account, the backup is restored from in the recovery's place, as a first enrollment
    /// takes one: losing nothing, whatever `confirmed` drops, and keeping the removals and
    /// earliest times of the sources it can verify, as any restore keeps them
    /// ([`Signer::take_backup_over_recovery`]); failing to take it is the error, and the
    /// recovery doesn't run in its place. Otherwise the recovery goes on under `confirmed` with that survey,
    /// which it doesn't read twice. A read that may pass on the same call is the error, with
    /// nothing of `confirmed` kept.
    ///
    /// With `own`, the service's copy must name one of those installs where the recovery goes
    /// on, since that copy is what it builds on, whichever install a backup names
    /// ([`check_own`]).
    pub(in crate::signer) async fn restore_or_key_recovery(
        &mut self,
        confirmed: KeyRecoveryConfirmed,
        own: Option<[[u8; 16]; 2]>,
    ) -> Result<IdentityDoc> {
        let Some(Flow::KeyRecover {
            origin,
            enrollment,
            fresh,
            ..
        }) = self.flow.clone()
        else {
            return Err(Refusal::FlowInProgress.into());
        };
        let (may_stop, answered) = Box::pin(self.key_recovery_may_stop()).await?;
        // An enrollment never sent has no answer yet: a survey read now comes before it, and
        // the recovery reads its own again after the answer ([`Signer::key_recover`]).
        let unsent = matches!(
            self.flow,
            Some(Flow::KeyRecover {
                step: KeyEnrollmentStep::Unsent,
                ..
            })
        );
        let held = if fresh { Held::Fresh } else { Held::InPlace };
        let (observed, _) = enrollment.existing(&self.state.identity, &origin)?;
        let marks = marks_of(&self.state)?;
        let planned = self
            .key_plan(&self.state, &marks, Some(&origin), None, Some(&observed))
            .await;
        match planned {
            // A read that may pass on the same call keeps the recovery as it was, its new
            // confirmation not taken, as it keeps a restore that failed so.
            Err(error) if backup_unknown(&error) => Err(error),
            Ok(plan) if plan.survey.digest == confirmed.digest => {
                if may_stop
                    && let Some(restored) =
                        Box::pin(self.take_backup_over_recovery(&plan, held)).await?
                {
                    return Ok(restored);
                }
                check_own(own, plan.copy.body().signer)?;
                let plan = (!unsent).then_some(plan);
                Box::pin(self.continue_key_recovery(confirmed, plan, answered)).await
            }
            // A survey read before the enrollment was sent that refuses, or isn't the one
            // confirmed: nothing is sent. The recovery ends as it would after the enrollment,
            // the refusal mapped as `key_recover` maps it, and an enrollment never sent leaves
            // it free to stop.
            refused if unsent => {
                let error = match refused {
                    Ok(_) | Err(SignerError::Refused(Refusal::FirstEnrollmentUnavailable)) => {
                        stop(KeyRecoveryStop::SurveyChanged)
                    }
                    Err(error) => error,
                };
                Err(match error {
                    SignerError::Refused(_) | SignerError::Alarm(_) => {
                        self.end_key_recovery(held, error).await
                    }
                    error => error,
                })
            }
            // A survey read after the enrollment's answer that refuses, or isn't the one
            // confirmed: the recovery answers it as it would, and nothing of `confirmed` is
            // written, so nothing runs under it later.
            refused => {
                Box::pin(self.key_recover(
                    &origin,
                    &enrollment,
                    confirmed.digest,
                    &[],
                    held,
                    &marks,
                    Some(refused),
                    answered,
                ))
                .await?;
                Err(RecordsFault::Invariant("a refused survey went on").into())
            }
        }
    }

    /// Restore from the backup in the recovery's place where `plan`, the survey the user
    /// confirmed, shows one matching the service's copy (Dispatch spec 12.8): before a
    /// recovery starts, and over a pending one that may stop. The revocations it carries are
    /// made at once, as the recovery makes them; the apps the user dropped are never revoked
    /// then. `None` without such a backup: the recovery goes on. In place, a refusal of the
    /// restore by the records is the error. Over unusable records, the restore that read the
    /// backup first refused it, so one that matches now came back since.
    async fn take_backup_over_recovery(
        &mut self,
        plan: &KeyPlan,
        held: Held,
    ) -> Result<Option<IdentityDoc>> {
        let Some(view) = plan.matched.clone() else {
            return Ok(None);
        };
        let local = match held {
            Held::Fresh => None,
            Held::InPlace => {
                check_local_restore(&self.state, false)?;
                Some(RestoreLocal::intact(self.state.clone())?)
            }
            Held::Unusable => {
                let identity = self.state.identity;
                let records = state::read(&self.store, &identity).await?;
                // A take-over that binds stopped the recovery before it started.
                let take_over = SavedTakeOver::GivenUp;
                Some(RestoreLocal::unusable(records, &identity, take_over)?)
            }
        };
        // How the takeover and the recovery differ: both take the removals and earliest times
        // of the verified sources by one rule, `verified_removals`, but the takeover judges
        // them against the backup's own version, through the restore's
        // `keeping_verified_removals`, the service's copy among the sources. From the service's
        // answer it takes what every restore takes (Dispatch wire 3.13): the apps the backup's
        // version lists that the service shows revoked or departed. It takes no other App ID
        // the service alone shows removed, nor a listed app whose certificate the survey didn't
        // find: those are the recovery's, sized to its enrollment, and the backup holds every
        // certificate it lists.
        // The sources the confirmed survey read, not read again: the service's answer, the
        // backup and the Homeserver's copy.
        let answer = plan.answer.clone();
        let read = Some(plan.published.clone());
        let restored =
            Box::pin(self.restore_from_copy(view, answer, local, None, read, None)).await?;
        if self.state.revocation.revoking.is_empty() {
            return Ok(Some(restored));
        }
        Box::pin(self.complete_removals()).await?;
        self.state
            .newest_doc()?
            .ok_or_else(|| RecordsFault::Invariant("the restored version is gone").into())
            .map(Some)
    }

    /// Go on with the recovery with the key alone in progress, now under `confirmed`, with
    /// `plan`, its survey, read in this call after its enrollment's answer and the one
    /// `confirmed` binds, and that answer `answered` when it was read in this call too.
    /// `plan` is `None` when the enrollment wasn't answered before it was read: the recovery
    /// reads its survey again after the answer. Nothing of `confirmed` is written here:
    /// [`Signer::key_recover`] takes it as arguments and writes it only with what it accepts,
    /// in the commit of the recovery's version. Until then the saved recovery keeps its own
    /// confirmation, whatever fails or stops.
    async fn continue_key_recovery(
        &mut self,
        confirmed: KeyRecoveryConfirmed,
        plan: Option<KeyPlan>,
        answered: Option<EnrollmentAnswer>,
    ) -> Result<IdentityDoc> {
        let Some(Flow::KeyRecover {
            origin,
            enrollment,
            fresh,
            ..
        }) = self.flow.clone()
        else {
            return Err(Refusal::FlowInProgress.into());
        };
        let held = if fresh { Held::Fresh } else { Held::InPlace };
        let marks = marks_of(&self.state)?;
        Box::pin(self.key_recover(
            &origin,
            &enrollment,
            confirmed.digest,
            &confirmed.dropped,
            held,
            &marks,
            plan.map(Ok),
            answered,
        ))
        .await?;
        self.finish_key_recovery().await
    }

    /// Start a recovery with the key alone from `found`, under `confirmed`: the survey read
    /// again must be the one confirmed. Where it shows a backup matching the service's copy,
    /// that backup is restored from and no enrollment is sent: one answered under another key
    /// can't be stopped, and what the backup holds ahead of that copy would be lost.
    /// Otherwise the `existing` enrollment is signed. On this install's records, or a store
    /// that held none, it is committed with the records it starts from before anything is
    /// sent. Over unusable records, or a take-over given up, nothing is written before the
    /// recovery's own commit: a refusal or a crash leaves them as found.
    pub(in crate::signer) async fn recover_with_key(
        &mut self,
        found: Found,
        confirmed: KeyRecoveryConfirmed,
    ) -> Result<IdentityDoc> {
        let (kept, marks, held) = match found {
            Found::InPlace => (self.state.clone(), marks_of(&self.state)?, Held::InPlace),
            Found::Fresh(None) => (self.state.clone(), Vec::new(), Held::Fresh),
            Found::Fresh(Some(local)) => (
                fresh_records(self.new_records().await?, &local),
                copies_of(&local),
                Held::Unusable,
            ),
        };
        let plan = self
            .key_plan(&kept, &marks, confirmed.asked(), None, None)
            .await?;
        self.start_key_recovery(kept, &marks, held, plan, confirmed)
            .await
    }

    pub(super) async fn start_key_recovery(
        &mut self,
        kept: SignerState,
        marks: &[IdentityDoc],
        held: Held,
        plan: KeyPlan,
        confirmed: KeyRecoveryConfirmed,
    ) -> Result<IdentityDoc> {
        if plan.survey.digest != confirmed.digest {
            return Err(stop(KeyRecoveryStop::SurveyChanged));
        }
        if let Some(restored) = Box::pin(self.take_backup_over_recovery(&plan, held)).await? {
            return Ok(restored);
        }
        let identity = self.state.identity;
        let origin = plan.survey.origin;
        let signed = {
            let key = gate::key_recovery_key(&self.keyring, &self.state, &self.store)?;
            Enrollment::sign(
                &key,
                EnrollmentBody {
                    identity,
                    origin: origin.clone(),
                    nonce: random_bytes()?,
                    intent: plan.observation.enrollment_intent()?,
                    policy: plan.copy.body().policy,
                    identity_doc: None,
                    revoked_apps: None,
                },
            )?
        };
        let enrollment = RecoveryEnrollment::Ready {
            observation: plan.observation.carried().clone(),
            enrollment: signed.signed().clone(),
        };
        if held == Held::Unusable {
            self.state = kept;
            Box::pin(self.key_recover(
                &origin,
                &enrollment,
                confirmed.digest,
                &confirmed.dropped,
                held,
                marks,
                None,
                None,
            ))
            .await?;
        } else {
            let flow = Flow::KeyRecover {
                origin,
                enrollment,
                step: KeyEnrollmentStep::Unsent,
                digest: confirmed.digest,
                dropped: confirmed.dropped,
                fresh: held == Held::Fresh,
            };
            self.commit(kept, Some(flow)).await?;
        }
        self.finish_key_recovery().await
    }

    /// Run the recovery to its version's delivery, its owed backup and publication, and the
    /// version that removes the apps it revokes, those whose certificate wasn't found among
    /// them. Returns the newest version.
    async fn finish_key_recovery(&mut self) -> Result<IdentityDoc> {
        self.resume().await?;
        Box::pin(self.complete_removals()).await?;
        self.state
            .newest_doc()?
            .ok_or_else(|| RecordsFault::Invariant("the recovery's version is gone").into())
    }

    /// Send the same signed `existing` enrollment and read the survey again using the
    /// verified local copies in `marks`, unless `planned` is that survey and `answered` that
    /// enrollment's answer, read already in the same call (Dispatch spec 12.8).
    ///
    /// The order is an invariant: the survey this decides on is read after the enrollment's
    /// answer, as `answered` or the answer the flow holds. A `planned` survey is one read
    /// after that answer; a survey read before the enrollment was sent is never passed, so a
    /// certificate or a backup that appears while the enrollment is sent changes the survey, and the confirmation no longer matches it
    /// ([`KeyRecoveryStop::SurveyChanged`]). `digest` and `dropped` are the confirmation this
    /// call runs under, which the saved flow holds only once it is accepted. If the survey
    /// still matches the confirmation, commit the version naming this install, built on the
    /// service's copy. A confirmation this runs under never binds a matching backup that may
    /// be restored from: that restore came first ([`Signer::take_backup_over_recovery`]). A
    /// definite refusal before that commit ends the recovery as [`Signer::end_key_recovery`]
    /// says.
    // `planned` and `answered` are only for the restore that read them first, so that
    // neither is read twice; grouping them with `marks` would add a type for one caller.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::signer) async fn key_recover(
        &mut self,
        origin: &str,
        enrollment: &RecoveryEnrollment,
        digest: [u8; 32],
        dropped: &[[u8; 16]],
        held: Held,
        marks: &[IdentityDoc],
        planned: Option<Result<KeyPlan>>,
        answered: Option<EnrollmentAnswer>,
    ) -> Result<()> {
        let (observed, signed) = enrollment.existing(&self.state.identity, origin)?;
        let read = match answered {
            Some(answer) => Ok(answer),
            None => self.key_enrollment_answer(&observed, &signed, held).await,
        };
        let answer = match read {
            Ok(answer) => answer,
            Err(SignerError::Dispatch(error))
                if held == Held::Unusable && !no_answer_for_now(&error) =>
            {
                return Err(stop(KeyRecoveryStop::NotServing));
            }
            Err(SignerError::Dispatch(error)) => {
                return Err(self.enrollment_refused(&observed, held, error).await);
            }
            Err(error) => return Err(error),
        };
        // A newer user survey may change the app selection. The existing enrollment
        // and its saved answer still belong to the original service, store and creation.
        let planned = match planned {
            Some(planned) => planned,
            None => {
                self.key_plan(&self.state, marks, Some(origin), None, Some(&observed))
                    .await
            }
        };
        let built = match planned {
            Ok(plan) if plan.survey.digest == digest => {
                self.recovered_records(origin, plan, &answer, dropped)
            }
            Ok(_) => Err(stop(KeyRecoveryStop::SurveyChanged)),
            Err(SignerError::Refused(Refusal::FirstEnrollmentUnavailable)) => {
                Err(stop(KeyRecoveryStop::SurveyChanged))
            }
            Err(error) => Err(error),
        };
        match built {
            Ok((state, flow)) => self.commit(state, Some(flow)).await,
            Err(error @ (SignerError::Refused(_) | SignerError::Alarm(_))) => {
                let settled = match self.enrollment_settled(&observed, &answer).await {
                    // A discovery the service fails hides no alarm. A failure of the store or
                    // the key is this install's own, and is told.
                    Err(SignerError::Dispatch(_)) if matches!(error, SignerError::Alarm(_)) => {
                        false
                    }
                    settled => settled?,
                };
                Err(if settled {
                    self.end_key_recovery(held, error).await
                } else {
                    // The enrollment's answer alone doesn't show a changed key. Until the
                    // survey succeeds or the discovery shows it, this retry is kept.
                    error
                })
            }
            Err(error) => Err(error),
        }
    }

    /// The records a recovery with the key alone rebuilt from `plan`, with the limits
    /// `answer` gave and the apps the user `dropped` revoked, and the delivery of its
    /// version: the service's copy's content, naming this install, above every version it
    /// signed, built on the copy's hash.
    fn recovered_records(
        &self,
        origin: &str,
        plan: KeyPlan,
        answer: &EnrollmentAnswer,
        dropped: &[[u8; 16]],
    ) -> Result<(SignerState, Flow)> {
        let (service_key, changed) =
            account_key(origin, plan.copy.inbox().service_key, answer.service_key);
        let service = Service {
            origin: origin.to_owned(),
            service_key,
            limits: answer.limits,
            created: plan.created,
        };
        let mut view = plan.view;
        view.limits = answer.limits;
        for app in dropped {
            if plan.copy.listed_cert(app).is_some() && !view.revoked_apps.contains(app) {
                view.revoked_apps.push(*app);
            }
        }
        let local = RestoreLocal::intact(self.state.clone())?;
        // The copy the recovery builds on is the one this service holds, verified at its
        // origin under its key, as `key_plan` checks.
        let mut state = self.rebuilt_records(
            &view,
            &plan.answer,
            service.clone(),
            Some(&local),
            Some(&plan.copy),
            true,
        )?;
        if let Some(alert) = changed {
            state.alert(alert);
        }
        state.newest = Some(Newest {
            account: Some(service.clone()),
            doc: plan.copy.signed().clone(),
            prev: None,
            published: false,
            delivered_at: None,
        });
        // No content is added, and the document still leaves a removal its room (Dispatch spec 19
        // question 26; Dispatch wire 3.3).
        state
            .revocation
            .earlier_distrust
            .clone_from(&plan.survey.earlier);
        state.epoch_through = state.epoch_through.max(plan.others.epochs);
        let body = Self::body_on(
            &state,
            &plan.copy,
            |body| take_earliest_ends(body, &plan.others.ends),
            crate::signer::SizeCheck::LeaveRemovalRoom,
        )?;
        let doc = {
            // The version naming this install that the rebuilt records owe, until its delivery
            // has won or been refused for good.
            let key = gate::own_version_key(&self.keyring, &state, &self.store)?;
            IdentityDoc::sign(&key, body)?
        };
        state.signed_through = doc.version();
        // It races any other install, so its backup is written once it has won (Dispatch wire
        // 3.13 "When it is written").
        state.backup_owed = true;
        let flow = Flow::Deliver {
            account: service,
            doc: doc.signed().clone(),
            prev: Some(plan.copy.hash()),
            backup: None,
            step: DeliverStep::BackupWritten,
        };
        Ok((state, flow))
    }

    /// Read the survey of a recovery with the key alone (the module's doc), with `kept` the
    /// records it starts from, `marks` the copies they hold, and `asked` the service a
    /// recovery in progress chose already. A verified first setup origin is a fallback only
    /// when no signed copy names a service.
    async fn key_plan(
        &self,
        kept: &SignerState,
        marks: &[IdentityDoc],
        asked: Option<&str>,
        first_account_origin: Option<&str>,
        selected: Option<&AccountObservation>,
    ) -> Result<KeyPlan> {
        if let Some(alarm) = gate::held_alarm(kept) {
            return Err(SignerError::Alarm(alarm.clone()));
        }
        let sources = self.read_published().await?;
        self.key_plan_from(kept, marks, asked, first_account_origin, &sources, selected)
            .await
    }

    pub(super) async fn key_plan_from(
        &self,
        kept: &SignerState,
        marks: &[IdentityDoc],
        asked: Option<&str>,
        first_account_origin: Option<&str>,
        sources: &PublishedCopies,
        original: Option<&AccountObservation>,
    ) -> Result<KeyPlan> {
        let identity = self.state.identity;
        let PublishedCopies {
            opened,
            published,
            backup_hash,
        } = sources;
        let backed_up = opened.as_ref().and_then(Option::as_ref);
        // Rule 1: the service the newest copy names, which must serve the account.
        let seen: Vec<&IdentityDoc> = published
            .iter()
            .chain(backed_up.map(|view| &view.identity_doc))
            .chain(marks)
            .collect();
        let newest = seen
            .iter()
            .max_by_key(|doc| (doc.generation(), doc.version()));
        let (origin, from_setup) = match (asked, newest, first_account_origin) {
            (Some(origin), _, _) => (origin.to_owned(), false),
            (None, Some(doc), _) => (doc.inbox().url.clone(), false),
            // The user gave this origin for setup. As for any supplied origin, the
            // service must show the identity's signed history before confirmation.
            (None, None, Some(origin)) => (origin.to_owned(), true),
            _ => return Err(stop(KeyRecoveryStop::NoCopy)),
        };
        let pinned = original.map(|old| old.body().service_key);
        // What the key selected first didn't sign says nothing about the account, and ends no
        // recovery (Dispatch spec 12.8).
        let unchecked = |error: &ClientError| {
            pinned.is_some() && matches!(error, ClientError::BadServiceSignature { .. })
        };
        let observation = match self.discovery(&origin, pinned).await? {
            Ok(observation) => observation,
            Err(error) if no_answer_for_now(&error) => return Err(error.into()),
            Err(error) if unchecked(&error) => {
                // Only a discovery that verifies under the key it names shows that the
                // service answers under another one now.
                return match self.discovery(&origin, None).await? {
                    Ok(now) if Some(now.body().service_key) != pinned => {
                        Err(stop(KeyRecoveryStop::DispatchCopy))
                    }
                    _ => Err(error.into()),
                };
            }
            Err(_) => return Err(stop(KeyRecoveryStop::NotServing)),
        };
        let body = observation.body();
        let (AccountAssociation::Account, Some(created)) = (body.association, body.created) else {
            return Err(stop(KeyRecoveryStop::NotServing));
        };
        if let Some(original) = original {
            let old = original.body();
            let matches = match old.association {
                AccountAssociation::Absent => old.erased_at.is_none(),
                AccountAssociation::Account => old.created == body.created,
                AccountAssociation::Mark => false,
            };
            if !matches || body.store_id != old.store_id || body.erased_at != old.erased_at {
                return Err(Refusal::FirstEnrollmentUnavailable.into());
            }
        }
        let key = body.service_key;
        let target = Target {
            origin: &origin,
            pinned: Some(key),
            created: Some(created),
            identity,
        };
        let answer = match RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .apps()
            .await
        {
            Ok(answer) => answer,
            Err(error) => {
                let error = self
                    .apps_refused(error, &target, seen.iter().copied())
                    .await?;
                return Err(match error {
                    error if unavailable(&error) || unchecked(&error) => error.into(),
                    ClientError::Dispatch { .. } | ClientError::UnknownCode { .. } => {
                        stop(KeyRecoveryStop::NotServing)
                    }
                    _ => stop(KeyRecoveryStop::DispatchCopy),
                });
            }
        };
        // Rule 2: the copy verifies, at that origin, under the key that signed the answers.
        let copy = answer
            .identity
            .as_ref()
            .and_then(|signed| IdentityDoc::verify(signed, &identity).ok())
            .filter(|copy| copy.inbox().url == origin && copy.inbox().service_key == key)
            .ok_or_else(|| stop(KeyRecoveryStop::DispatchCopy))?;
        // Refused before the enrollment, not only once the version is built on the copy.
        copy.next_base()?;
        let matched = backed_up
            .filter(|view| backup_matches(view, &copy, created))
            .cloned();
        let backup = match opened {
            None => BackupFound::Missing,
            Some(None) => BackupFound::Unreadable,
            Some(Some(_)) if matched.is_some() => BackupFound::Matches,
            Some(Some(view)) => BackupFound::Stale {
                version: view.identity_doc.version(),
            },
        };
        // Rule 3: nothing newer than the copy was seen; a backup one version ahead of it is
        // the restore's to deliver, and loses nothing.
        let behind = |seen_version: u64| {
            stop(KeyRecoveryStop::ServiceBehind {
                dispatch_version: copy.version(),
                seen_version,
            })
        };
        for seen in published.iter().chain(marks) {
            let above = seen.generation() > copy.generation()
                || seen.version() > copy.version()
                || (seen.version() == copy.version() && seen.body_hash() != copy.body_hash());
            if above {
                return Err(behind(seen.version()));
            }
        }
        if let Some(view) = backed_up.filter(|_| backup != BackupFound::Matches)
            && (view.identity_doc.version() > copy.version()
                || view.identity_doc.generation() > copy.generation())
        {
            return Err(behind(view.identity_doc.version()));
        }
        // One of an account created here later, which this service can't have had before the one
        // it serves: it went back, and nothing built on its copy could replace that backup.
        if let Some(view) = backed_up.filter(|view| {
            view.identity_doc.inbox().url == origin && view.account_created > created
        }) {
            return Err(behind(view.identity_doc.version()));
        }
        if let Some(seen) = kept.records_behind.filter(|seen| *seen > copy.version()) {
            return Err(behind(seen));
        }
        if kept.epoch_through > copy.data_epoch().saturating_add(1) {
            return Err(behind(kept.signed_through));
        }
        let docs: Vec<&IdentityDoc> = std::iter::once(&copy).chain(seen.iter().copied()).collect();
        let kind = KeyRecoveryKind::AtService;
        let fates = self
            .fates(&copy, &docs, backed_up, kept, &answer, kind)
            .await?;
        let mut survey = KeyRecoverySurvey::of(
            origin,
            &copy,
            &fates,
            backup,
            kind,
            &observation,
            copy.version(),
        );
        survey.origin_supplied = from_setup;
        // What the takeover applies from a matching backup is bound with the rest: another
        // backup there changes the digest, though the survey shows "matches" for both.
        survey.matched_backup = matched.as_ref().and(*backup_hash);
        survey.matched_published = matched
            .as_ref()
            .and(published.as_ref())
            .map(IdentityDoc::hash);
        survey.matched_signer = matched.as_ref().map(|view| view.identity_doc.body().signer);
        survey.digest = digest_of(&survey);
        let view = fates.view(&copy, created, Limits::default());
        Ok(KeyPlan {
            survey,
            observation,
            created,
            copy,
            answer,
            view,
            matched,
            published: published.clone(),
            others: fates.others,
        })
    }

    /// The signer backup on the Homeserver, `Some(None)` for one that doesn't open, and the
    /// Homeserver's `identity.json` where the identity key signed it.
    pub(super) async fn read_published(&self) -> Result<PublishedCopies> {
        let homeserver = &self.env.homeserver;
        let (opened, backup_hash) = match homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?
        {
            None => (None, None),
            Some(bytes) => {
                let view = self.open_backup(&bytes)?;
                let digest = view.as_ref().map(|_| hash(&bytes));
                (Some(view), digest)
            }
        };
        let published = self.published_identity().await?;
        Ok(PublishedCopies {
            opened,
            backup_hash,
            published,
        })
    }

    /// What becomes of each app `copy` lists, and what the recovery takes, with `docs` every
    /// copy seen, `backed_up` the backup that opened, `kept` the records it starts from and
    /// `answer` the Dispatch's `GET /apps` (the module's doc).
    pub(super) async fn fates(
        &self,
        copy: &IdentityDoc,
        docs: &[&IdentityDoc],
        backed_up: Option<&BackupView>,
        kept: &SignerState,
        answer: &AppsAnswer,
        kind: KeyRecoveryKind,
    ) -> Result<Fates> {
        let mut certs = self
            .found_certs(copy, docs, backed_up, kept, answer)
            .await?;
        let others = OtherCopies::of(copy, docs, &certs);
        // An app whose newest certificate may be another than the copy's keeps none, and goes
        // as one whose certificate wasn't found: building on the copy's could give it back
        // rights it lost, and taking the other's could undo what came after that one. The
        // earlier ones the copy names as renewed stay, and with them the times they ended at.
        let renewed = |cert: [u8; 32]| copy.body().renewed.iter().any(|entry| entry.cert == cert);
        certs.retain(|cert| !others.disputed.contains(&cert.app_id()) || renewed(cert.hash()));
        let held = |cert: &[u8; 32]| certs.iter().any(|found| &found.hash() == cert);
        let (revoked, picked) = revoked_for_good(copy, docs, backed_up, kept, answer, kind)?;
        let mut apps = Vec::new();
        let mut not_found = Vec::new();
        for listed in &copy.body().apps {
            let at_dispatch = answer.apps.iter().any(|status| {
                status.app_id == listed.app_id
                    && (status.revoked_at.is_some() || status.departed_at.is_some())
            });
            let distrust_from = picked
                .iter()
                .find(|p| p.app_id == listed.app_id)
                .map(|p| p.distrust_from);
            let fate = if at_dispatch {
                AppFate::RemovedAtDispatch { distrust_from }
            } else if revoked.contains(&listed.app_id) {
                AppFate::RevocationPending { distrust_from }
            } else if !held(&listed.cert) {
                not_found.push(listed.app_id);
                AppFate::CertificateNotFound
            } else {
                AppFate::Stays
            };
            apps.push((listed.app_id, fate));
        }
        let mut certs_dropped: Vec<[u8; 32]> = copy
            .body()
            .renewed
            .iter()
            .filter(|entry| !held(&entry.cert))
            .map(|entry| entry.cert)
            .collect();
        certs_dropped.sort_unstable();
        let mut renewals_dropped: Vec<[u8; 16]> = copy
            .body()
            .renewed
            .iter()
            .filter(|entry| !held(&entry.cert))
            .map(|entry| entry.app_id)
            .collect();
        renewals_dropped.dedup();
        Ok(Fates {
            apps,
            renewals_dropped,
            certs_dropped,
            revoked,
            earlier: picked
                .iter()
                .filter(|p| {
                    copy.body()
                        .removed
                        .iter()
                        .any(|r| r.app_id == p.app_id && p.distrust_from < r.distrust_from)
                })
                .copied()
                .collect(),
            picked,
            certs,
            clients: known_clients(copy, backed_up, kept),
            not_found,
            others,
        })
    }

    /// The certificates the key verifies, from the backup `backed_up` of any age, the records
    /// `kept`, the own record on the Homeserver of each app `copy` lists where a certificate
    /// that one of `docs`, `copy` among them, names for it isn't among them, and last, where
    /// that record doesn't carry it, the one the Dispatch's `answer` shows for `copy`
    /// ([`served_cert`]).
    async fn found_certs(
        &self,
        copy: &IdentityDoc,
        docs: &[&IdentityDoc],
        backed_up: Option<&BackupView>,
        kept: &SignerState,
        answer: &AppsAnswer,
    ) -> Result<Vec<AppCert>> {
        let identity = self.state.identity;
        let mut certs: Vec<AppCert> = backed_up.map(|view| view.certs.clone()).unwrap_or_default();
        certs.extend(
            kept.certs
                .iter()
                .filter_map(|cert| AppCert::verify(cert, &identity).ok()),
        );
        for listed in &copy.body().apps {
            let found = |cert: [u8; 32]| certs.iter().any(|found| found.hash() == cert);
            let mut named = docs.iter().filter_map(|d| d.listed_cert(&listed.app_id));
            if named.all(found) {
                continue;
            }
            let record = self
                .env
                .homeserver
                .get(&app_record_path(&listed.app_id))
                .await
                .map_err(SignerError::Homeserver)?
                .and_then(|bytes| serde_json::from_slice::<SignedDoc>(&bytes).ok())
                .and_then(|signed| AppRecord::verify(&signed, &identity).ok());
            certs.extend(record.map(|record| record.cert().clone()));
            if !certs.iter().any(|cert| cert.hash() == listed.cert) {
                certs.extend(served_cert(answer, listed, &identity));
            }
        }
        // Each once: the backup and the records hold most of the same.
        let mut held: Vec<AppCert> = Vec::new();
        for cert in certs {
            if !held.iter().any(|kept| kept.hash() == cert.hash()) {
                held.push(cert);
            }
        }
        Ok(held)
    }
}
