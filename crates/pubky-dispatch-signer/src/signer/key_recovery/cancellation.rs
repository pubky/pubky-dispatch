//! Disposition of an ordinary existing enrollment before the recovery signs its version
//! (Dispatch spec 12.8, Dispatch account binding 3).

use pubky_dispatch_client::ClientError;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{AccountObservation, Enrollment, EnrollmentAnswer};

use super::survey::{Held, stop};
use crate::error::{KeyRecoveryStop, RecordsFault, Refusal, Result, SignerError};
use crate::signer::clients::{RequestClient, Target};
use crate::signer::revocation::UserConfirmed;
use crate::signer::{Signer, gate};
use crate::state::{Flow, KeyEnrollmentStep, RecoveryEnrollment};

impl Signer {
    /// The original service for a locally pending ordinary recovery, before the install
    /// signs its version (Dispatch spec 12.8). The host can offer to resume or stop here.
    pub fn pending_key_recovery(&self) -> Option<&str> {
        match &self.flow {
            Some(Flow::KeyRecover { origin, .. }) => Some(origin),
            _ => None,
        }
    }

    /// Stop a pending ordinary key recovery on the holder's confirmation (Dispatch spec 12.8).
    /// Where its enrollment may already have been sent, retry that exact enrollment to
    /// obtain its result. The call signs no identity document. With the result already
    /// recorded, or before the first possible send, it needs no network. Where the service
    /// shows that it changed its key, or that the account the recovery selected is gone, there
    /// is no result to wait for, and it stops too.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoPendingKeyRecovery`] after the recovery signed its version or with
    /// another operation pending. An unverifiable, unavailable or differently bound
    /// enrollment answer leaves the original recovery available for retry.
    pub async fn cancel_key_recovery(&mut self, _confirmed: UserConfirmed) -> Result<()> {
        self.refresh().await?;
        let Some(Flow::KeyRecover {
            origin,
            enrollment,
            step,
            fresh,
            ..
        }) = self.flow.clone()
        else {
            return Err(Refusal::NoPendingKeyRecovery.into());
        };
        // Even a wholly local stop requires the original store and its identity key.
        drop(gate::key_recovery_key(
            &self.keyring,
            &self.state,
            &self.store,
        )?);
        let (observed, signed) = enrollment.existing(&self.state.identity, &origin)?;
        let held = if fresh { Held::Fresh } else { Held::InPlace };
        if matches!(step, KeyEnrollmentStep::Sending) {
            match self.key_enrollment_answer(&observed, &signed, held).await {
                Ok(answer) => {
                    if !self.enrollment_settled(&observed, &answer).await? {
                        return Err(stop(KeyRecoveryStop::NotServing));
                    }
                }
                Err(SignerError::Dispatch(error)) => {
                    if !self.selected_account_gone(&observed, &error).await? {
                        return Err(error.into());
                    }
                }
                Err(error) => return Err(error),
            }
        }
        self.clear_key_recovery(held).await
    }

    /// Whether the pending recovery may stop now (Dispatch spec 12.8, "Stopping an interrupted
    /// recovery with the key alone at the serving account"): before the first possible send
    /// of its enrollment, or once that enrollment's success from the selected service key is
    /// recorded, its exact bytes sent again to learn it. An outcome still unknown is the
    /// error, with nothing else committed. An answer under another key can't stop it. A
    /// refused enrollment is refused as the recovery refuses it, with this one send
    /// ([`Signer::enrollment_refused`]). An answer under another key is returned with the
    /// `false`, for the recovery that goes on to take rather than send its enrollment again.
    pub(crate) async fn key_recovery_may_stop(
        &mut self,
    ) -> Result<(bool, Option<EnrollmentAnswer>)> {
        let Some(Flow::KeyRecover {
            origin,
            enrollment,
            step,
            fresh,
            ..
        }) = self.flow.clone()
        else {
            return Ok((false, None));
        };
        if !matches!(step, KeyEnrollmentStep::Sending) {
            return Ok((true, None));
        }
        let (observed, signed) = enrollment.existing(&self.state.identity, &origin)?;
        let held = if fresh { Held::Fresh } else { Held::InPlace };
        match self.key_enrollment_answer(&observed, &signed, held).await {
            Ok(answer) if answer.service_key == observed.body().service_key => Ok((true, None)),
            Ok(answer) => Ok((false, Some(answer))),
            Err(SignerError::Dispatch(error)) => {
                Err(self.enrollment_refused(&observed, held, error).await)
            }
            Err(error) => Err(error),
        }
    }

    /// What the refusal `error` of the pending enrollment leaves. Where the service shows
    /// that the account it selected is gone, no answer can come any more, and the recovery
    /// ends. Otherwise it stays pending, also when the service says it doesn't host the
    /// identity, since one whose mark is lost answers so too (Dispatch account binding 2-3).
    pub(super) async fn enrollment_refused(
        &mut self,
        observed: &AccountObservation,
        held: Held,
        error: ClientError,
    ) -> SignerError {
        let not_serving = stop(KeyRecoveryStop::NotServing);
        match self.selected_account_gone(observed, &error).await {
            Ok(true) => self.end_key_recovery(held, not_serving).await,
            Ok(false) if error.is_not_hosted() => not_serving,
            Ok(false) => error.into(),
            Err(unread) => unread,
        }
    }

    /// Whether `answer`, the success of the exact enrollment at the account creation in
    /// `observed`, lets the recovery end (Dispatch spec 12.8): it is under the service key the
    /// recovery selected, or the service changed that key since (Dispatch spec 12.5), which
    /// its account discovery then shows by naming the answer's key. The recovery's survey is
    /// bound to the selected key, so it can't succeed there again.
    pub(super) async fn enrollment_settled(
        &self,
        observed: &AccountObservation,
        answer: &EnrollmentAnswer,
    ) -> Result<bool> {
        let selected = observed.body();
        if answer.service_key == selected.service_key {
            return Ok(true);
        }
        let now = self.discovery(&selected.origin, None).await??;
        Ok(now.body().service_key == answer.service_key)
    }

    /// Whether the service that refused the enrollment with `error` shows that the account
    /// selected in `observed` is gone: its erasure completed since, or a later account took its
    /// place. A service that lost the later one too can answer with its recovery notice
    /// (Dispatch wire 7.6). The selected key's own refusal is checked with that key. One that
    /// key didn't sign proves nothing: only a discovery that verifies under another key shows
    /// that the service changed its key (Dispatch spec 12.5) and may have signed the refusal
    /// with it. A zero mark can also answer not hosted: the refusal alone never shows this
    /// (Dispatch account binding 2-3).
    async fn selected_account_gone(
        &self,
        observed: &AccountObservation,
        error: &ClientError,
    ) -> Result<bool> {
        let selected = observed.body();
        let pinned = match error {
            ClientError::Dispatch {
                status: 404 | 409, ..
            }
            | ClientError::Dispatch {
                code: ErrorCode::RecoveryRequired,
                ..
            } => Some(selected.service_key),
            ClientError::BadServiceSignature {
                status: 404 | 409 | 503,
            } => None,
            _ => return Ok(false),
        };
        let now = self.discovery(&selected.origin, pinned).await??;
        let now = now.body();
        if pinned.is_none() && now.service_key == selected.service_key {
            return Ok(false);
        }
        let erased = now.store_id == selected.store_id
            && now.erased_at > selected.erased_at
            && now.erased_at >= selected.created;
        // A later creation, also where the service lost that account and only its mark is left:
        // the selected account is served no more (Dispatch account binding 1).
        let replaced = now.created > selected.created;
        Ok(erased || replaced)
    }

    /// Persist possible dispatch before HTTP and a verified success before another survey.
    /// Over damaged records, the first local change remains the recovery version's commit.
    pub(super) async fn key_enrollment_answer(
        &mut self,
        observed: &AccountObservation,
        signed: &Enrollment,
        held: Held,
    ) -> Result<EnrollmentAnswer> {
        if held != Held::Unusable {
            match &self.flow {
                Some(Flow::KeyRecover {
                    step: KeyEnrollmentStep::Applied(answer),
                    ..
                }) => {
                    return Ok((**answer).clone());
                }
                Some(Flow::KeyRecover {
                    step: KeyEnrollmentStep::Sending,
                    ..
                }) => {}
                Some(Flow::KeyRecover {
                    step: KeyEnrollmentStep::Unsent,
                    ..
                }) => {
                    self.record_enrollment_step(KeyEnrollmentStep::Sending)
                        .await?;
                }
                _ => return Err(RecordsFault::Invariant("missing key recovery enrollment").into()),
            }
        }
        let target = Target {
            origin: &observed.body().origin,
            pinned: Some(observed.body().service_key),
            created: signed.body().intent.created(),
            identity: self.state.identity,
        };
        let answer = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .enroll(signed)
            .await?;
        // Ordinary recovery has its own key-change handling. Only the originally
        // selected service key can settle the enrollment for an offline stop.
        if held != Held::Unusable && answer.service_key == observed.body().service_key {
            self.record_enrollment_step(KeyEnrollmentStep::Applied(Box::new(answer.clone())))
                .await?;
        }
        Ok(answer)
    }

    async fn record_enrollment_step(&mut self, next: KeyEnrollmentStep) -> Result<()> {
        let mut flow = self.flow.clone();
        let Some(Flow::KeyRecover { step, .. }) = &mut flow else {
            return Err(RecordsFault::Invariant("missing key recovery enrollment").into());
        };
        *step = next;
        self.commit(self.state.clone(), flow).await
    }

    /// End a recovery with the key alone refused before its version was signed, with
    /// `refused`, as a stop ends it: records made for it on a store that held none are
    /// deleted, and this signer reads as not set up from then on. In place the records stay as
    /// they were, also before the install's first version: a recovery kept there would refuse
    /// every survey after this one once its service can't serve what it selected. Over unusable
    /// records, nothing was written.
    pub(super) async fn end_key_recovery(
        &mut self,
        held: Held,
        refused: SignerError,
    ) -> SignerError {
        let ended = self.clear_key_recovery(held).await;
        ended.err().unwrap_or(refused)
    }

    /// Remove the pending recovery. Before the first version, a fresh survey still needs the
    /// authenticated selection of the serving account: the original signed creation was retired
    /// when the holder selected it.
    async fn clear_key_recovery(&mut self, held: Held) -> Result<()> {
        if held == Held::InPlace
            && self.state.before_first_version()
            && let Some(Flow::KeyRecover {
                origin,
                enrollment: RecoveryEnrollment::Ready { observation, .. },
                ..
            }) = self.flow.clone()
        {
            let flow = Flow::FirstAccountPresent {
                origin,
                observation,
            };
            return self.commit(self.state.clone(), Some(flow)).await;
        }
        match held {
            Held::Fresh => {
                self.delete_records().await?;
                self.flow = None;
                self.unsure = true;
                Ok(())
            }
            Held::InPlace => self.commit(self.state.clone(), None).await,
            Held::Unusable => Ok(()),
        }
    }
}
