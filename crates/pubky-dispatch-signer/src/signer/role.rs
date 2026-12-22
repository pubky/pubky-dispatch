//! The two calls with which an app that holds the identity key signs here (Dispatch spec 4.3,
//! 12.8), each confirmed by the user's own action:
//!
//! - [`Signer::restore_own`] goes on as the signer while the identity's signer is still this
//!   app's own install, as after the user restored the app on a new device;
//! - [`Signer::take_over_signing`] takes the role from whichever install signs, when the user
//!   starts it.
//!
//! Both work on an empty store and in place. They finish what a stopped call left, restore
//! from the signer backup, and, past a backup that is missing, unreadable or stale, recover
//! with the identity key alone. A failure of the Homeserver, the Dispatch or the store, or a
//! service that doesn't serve the account, is the error, and never a reason to go on with the
//! key alone.

use pubky_dispatch_core::enc::random_bytes;

use super::key_recovery::{AppFate, Found, KeyRecoveryConfirmed};
use super::restore::{RestoreLocal, backup_refused, check_local_restore};
use super::revocation::UserConfirmed;
use super::{Signer, SignerEnv};
use crate::error::{KeyRecoveryStop, Refusal, Result, SignerError};
use crate::key::IdentityKeyring;
use crate::state::{self, Flow, SignerState};

/// What [`Signer::restore_own`] and [`Signer::take_over_signing`] return.
#[derive(Debug)]
pub struct RestoredSigner {
    /// The signer, whose records the store holds now. The app keeps its
    /// [`Signer::install_id`] in its own backup.
    pub signer: Signer,
    /// The apps a recovery with the key alone cut off, ascending, since no copy of their
    /// certificate was found: each must connect again, under a new key. Empty after a restore
    /// from the backup. The app shows them. No call names them again once they are removed,
    /// also when the call that removed them stopped before it returned.
    pub cut_off: Vec<[u8; 16]>,
}

impl Signer {
    /// Go on as the signer with the records of this app's own install, whose signer ID the app
    /// kept as `signer_id` (Dispatch spec 12.8). The app calls this by itself, as part of
    /// the user's own restore of the app or sign-in to the identity
    /// ([`UserConfirmed::by_own_action`]).
    ///
    /// It goes on only while the version it builds on names `signer_id` or the install this
    /// store holds. The Dispatch takes one version on it, so an install that takes over
    /// meanwhile keeps the role. An install that signs already is returned as it is. After a
    /// failure, call it again with the same `signer_id` until it returns.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]). A backup taken while
    /// a provider was being replaced restores that recovery too: follow [`Signer::status`]
    /// where it isn't [`crate::SignerStatus::Signing`].
    ///
    /// # Errors
    ///
    /// [`SignerError::NotNamed`] when another install signs: the app offers
    /// [`Signer::take_over_signing`]. [`Refusal::KeyRecovery`] with the reason a recovery
    /// with the key alone can't go ahead. Otherwise as [`Signer::restore`].
    pub async fn restore_own(
        env: SignerEnv,
        keyring: IdentityKeyring,
        signer_id: [u8; 16],
        _confirmed: UserConfirmed,
    ) -> Result<RestoredSigner> {
        Box::pin(Self::sign_here(env, keyring, Some(signer_id))).await
    }

    /// Sign for the identity from this install on, whichever install signs now (Dispatch spec
    /// 4.3, 12.8). The app calls this only when the user starts it, never by itself: two
    /// installs would take the role from each other in turns. Otherwise it is as
    /// [`Signer::restore_own`].
    ///
    /// # Errors
    ///
    /// [`SignerError::NotNamed`] when another install's version won at the same time, which
    /// the user may take over from again; otherwise as [`Signer::restore_own`].
    pub async fn take_over_signing(
        env: SignerEnv,
        keyring: IdentityKeyring,
        _confirmed: UserConfirmed,
    ) -> Result<RestoredSigner> {
        Box::pin(Self::sign_here(env, keyring, None)).await
    }

    /// Both calls, with `own` the signer ID the app kept, for the one that goes on only while
    /// that install is named.
    async fn sign_here(
        env: SignerEnv,
        keyring: IdentityKeyring,
        own: Option<[u8; 16]>,
    ) -> Result<RestoredSigner> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let mut signer = if state::set_up(&store, &identity).await? {
            let mut signer = Self::open_owned(env, keyring, store).await?;
            match Box::pin(signer.go_on()).await {
                Ok(cut_off) => return Ok(RestoredSigner { signer, cut_off }),
                // What a restore settles: another install is named, the records are behind, a
                // first setup found the account, or what a pending recovery was confirmed on
                // changed.
                Err(
                    SignerError::NotNamed { .. }
                    | SignerError::Refused(
                        Refusal::RecordsBehind { .. }
                        | Refusal::FirstAccountPresent
                        | Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged),
                    ),
                ) => {}
                Err(error) => return Err(error),
            }
            signer
        } else {
            Self::restore_target(env, keyring, store)?
        };
        let cut_off = match Box::pin(signer.restore_or_recover(own)).await {
            // A copy changed between the survey and the signing. What is there now decides.
            Err(SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged))) => {
                Box::pin(signer.restore_or_recover(own)).await?
            }
            restored => restored?,
        };
        Ok(RestoredSigner { signer, cut_off })
    }

    /// Finish what a stopped call left on these records, and check that every copy still shows
    /// this install as the signer. Returns the apps a recovery with the key alone cut off, as
    /// far as they were still listed.
    async fn go_on(&mut self) -> Result<Vec<[u8; 16]>> {
        let mut cut_off = self.unheld_apps()?;
        self.resume().await?;
        cut_off.extend(self.unheld_apps()?);
        self.complete_removals().await?;
        cut_off.sort_unstable();
        cut_off.dedup();
        Ok(cut_off)
    }

    /// Restore from the backup, and past one refused for itself, recover with the key alone,
    /// under a survey read now ([`Signer::check_own`] on what either builds on). Returns the
    /// apps cut off.
    async fn restore_or_recover(&mut self, own: Option<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
        let identity = self.state.identity;
        let fresh = !state::set_up(&self.store, &identity).await?;
        if fresh {
            // Also after a refused recovery deleted the records made for it.
            self.state = SignerState::new(identity, random_bytes()?);
            self.flow = None;
            self.unsure = false;
        }
        let pending = matches!(self.flow, Some(Flow::KeyRecover { .. }));
        if !pending {
            let local = if fresh {
                None
            } else {
                let flow = self.flow.as_ref().is_some_and(Flow::blocks_restore);
                check_local_restore(&self.state, flow)?;
                Some(RestoreLocal::intact(self.state.clone())?)
            };
            match Box::pin(self.restore_records(local, true, own)).await {
                Err(error) if backup_refused(&error) => {}
                restored => return restored.map(|_| Vec::new()),
            }
        }
        // The survey reads the backup once more, which another install's restore writes a moment
        // after its version: one that matches by now is restored from. The recovery reads all
        // of it again before it signs, and is refused if it changed.
        let survey = self.survey_key_recovery().await?;
        self.check_own(own, survey.signer)?;
        let confirmed = KeyRecoveryConfirmed::of(&survey, &[]);
        if pending {
            Box::pin(self.restore_or_key_recovery(confirmed)).await?;
        } else {
            let found = if fresh {
                Found::Fresh(None)
            } else {
                Found::InPlace
            };
            Box::pin(self.recover_with_key(found, confirmed)).await?;
        }
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        Ok(survey
            .apps
            .iter()
            .filter(|(app, fate)| {
                matches!(fate, AppFate::CertificateNotFound) && newest.listed_cert(app).is_none()
            })
            .map(|(app, _)| *app)
            .collect())
    }

    /// Whether a restore may build on a version that names `named`: any for a take-over, and
    /// for the app's `own` install only one that names it, or this store's.
    pub(super) fn check_own(&self, own: Option<[u8; 16]>, named: [u8; 16]) -> Result<()> {
        match own {
            Some(own) if named != own && named != self.state.install => {
                Err(SignerError::NotNamed { install: named })
            }
            _ => Ok(()),
        }
    }
}
