//! The two calls with which an app that holds the identity key signs here (Dispatch spec 4.3,
//! 12.8), each confirmed by the user's own action:
//!
//! - [`Signer::restore_own`] goes on as the signer while the identity's signer is still this
//!   app's own install, as after the user restored the app on a new device;
//! - [`Signer::take_over_signing`] takes the role from whichever install signs, when the user
//!   starts it.
//!
//! Both work on an empty store, in place, over records that don't read or verify, and over a
//! take-over from a hand-over that hasn't won. They finish what a stopped call left, restore
//! from the signer backup, and, past a backup that is missing, unreadable or stale, recover with
//! the identity key alone. A failure of the Homeserver, the Dispatch or the store, or a service
//! that doesn't serve the account, is the error, and never a reason to go on with the key alone
//! or to replace records. So are records of another version of the signer, which the updated app
//! opens.

use pubky_dispatch_client::store::OwnedStoreHandle;
use pubky_dispatch_core::enc::random_bytes;

use super::key_recovery::{AppFate, Found, KeyRecoveryConfirmed};
use super::restore::{
    RestoreLocal, SavedTakeOver, backup_refused, check_local_restore, local_damage,
};
use super::{Signer, SignerEnv, answers_binding, gate};
use crate::alert::Alert;
use crate::error::{KeyRecoveryStop, Refusal, Result, SignerError};
use crate::key::IdentityKeyring;
use crate::state::{self, Flow};

/// The host's word that the user's own action started this: they restored the app or signed in
/// to the identity in it, its records there no longer read or verify or are behind, or they
/// started the take-over. It stands for the confirmation of what [`Signer::restore_own`] and
/// [`Signer::take_over_signing`] do, a recovery with the key alone and the replacement of
/// unusable records included, with no separate question (Dispatch spec 12.8). Every call that
/// needs one takes [`crate::UserConfirmed`] instead, which this never gives.
#[derive(Clone, Copy, Debug)]
pub struct UserAction(());

impl UserAction {
    /// Made by the host only for the two calls, as part of that action.
    #[must_use]
    pub fn started() -> Self {
        Self(())
    }
}

/// What [`Signer::restore_own`] and [`Signer::take_over_signing`] return.
#[derive(Debug)]
pub struct RestoredSigner {
    /// The signer, whose records the store holds now. The app keeps its
    /// [`Signer::install_id`] in its own backup, also when it is the one kept before.
    pub signer: Signer,
    /// The apps a recovery with the key alone cut off, ascending, since no copy of their
    /// certificate was found: each must connect again, under a new key. Empty after a restore
    /// from the backup. The app shows them. No call names them again once they are removed,
    /// also when the call that removed them stopped before it returned.
    pub cut_off: Vec<[u8; 16]>,
    /// Whether this install's records didn't read or verify and were replaced, in this call or
    /// in one that stopped: the signer holds [`Alert::RecordsReplaced`], which says what may
    /// be lost. The app tells the user, asks nothing, and clears the alert.
    pub records_replaced: bool,
}

/// What a store holds for the identity, as the calls that sign here take it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stored {
    /// No records, or only those of a hand-over that took effect, waiting to be deleted.
    Nothing,
    /// Records these calls go on with.
    Usable,
    /// Records these calls replace: those that don't read or verify, and a take-over from a
    /// hand-over that hasn't won, which only its one-time key could go on with.
    Replaced,
}

impl Stored {
    async fn read(store: &OwnedStoreHandle, identity: &[u8; 32]) -> Result<Self> {
        match state::load(store, identity).await {
            Ok(Some((_, Some(flow)))) if flow.is_undecided_take_over() => Ok(Self::Replaced),
            Ok(Some((state, _))) if state.handover.handed_over_to.is_none() => Ok(Self::Usable),
            Ok(_) => Ok(Self::Nothing),
            Err(error) => local_damage(error).map(|()| Self::Replaced),
        }
    }
}

impl Signer {
    /// Go on as the signer with the records of this app's own install, whose signer ID the app
    /// kept as `signer_id` (Dispatch spec 12.8). The app calls this by itself, as part of
    /// the user's own restore of the app or sign-in to the identity, when [`Signer::open`]
    /// finds records that don't read or verify, and when a signer finds its records behind
    /// ([`Alert::RecordsBehind`]) ([`UserAction`]).
    ///
    /// It goes on only while the version it builds on names `signer_id` or the install this
    /// store holds. The Dispatch takes one version on it, so an install that takes over
    /// meanwhile keeps the role. An install that signs already is returned as it is. After a
    /// failure, call it again with the same `signer_id` until it returns.
    ///
    /// Of two copies of one install, as after a device backup was put back, the one restored
    /// last signs: it gets a new signer ID, so the same call on the other one answers
    /// [`SignerError::NotNamed`]. That one's records then say which install signs
    /// ([`crate::SignerStatus::ManagedBy`]), and nothing else is changed.
    ///
    /// Records that still hold a first setup, a provider loss whose enrollment has no answer
    /// yet, or a recovery with the key alone ([`Signer::pending_key_recovery`]) don't change at
    /// [`SignerError::NotNamed`]: that operation's own calls still go on with it or end it, and
    /// the answer, not [`Signer::status`], says that another install signs.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]). A backup taken while
    /// a provider was being replaced restores that recovery too: follow [`Signer::status`]
    /// where it isn't [`crate::SignerStatus::Signing`].
    ///
    /// Records that hold an operation with calls of its own are refused before anything is
    /// sent or deleted, as [`Signer::restore`] refuses them. [`Signer::open`] and
    /// [`Signer::status`] show which; end it, then make this call again:
    ///
    /// - an erasure, [`Refusal::FlowInProgress`]: [`Signer::abort_erasure`], or, once a
    ///   request of it went unanswered, [`Signer::resume`], which sends it again;
    /// - a hand-over to another app, [`Refusal::HandingOver`]: [`Signer::abort_hand_over`];
    /// - a take-over received from another signer that has won, [`Refusal::FlowInProgress`]:
    ///   [`Signer::resume_take_over`], with the signer closed;
    /// - a first setup not finished, [`Refusal::FlowInProgress`]: [`Signer::resume`], or
    ///   [`Signer::create`] at another service or where its records don't read or verify, which
    ///   says how to go on. Where the Homeserver shows that the identity was set up meanwhile,
    ///   this call goes on over it.
    ///
    /// A take-over that hasn't won doesn't hold this call back, since it may have lost the
    /// one-time key it needs ([`crate::HandoverKeyVault`]): it goes once this install signs, and
    /// the version it signed stays spent. Until then, also at [`SignerError::NotNamed`], it is
    /// left as it is. A one-time key still in the host's vault is then the host's to delete.
    ///
    /// Records put back from an older copy of the device can hold one that their own call no
    /// longer ends, since this install went on from it. The same call on a separate, empty
    /// store needs nothing of them.
    ///
    /// # Errors
    ///
    /// [`SignerError::NotNamed`] when another install signs, also one that started the
    /// identity's lost account again at the service: the app offers
    /// [`Signer::take_over_signing`]. [`Refusal::KeyRecovery`] with the reason a recovery
    /// with the key alone can't go ahead: [`KeyRecoveryStop::NoCopy`] where nothing shows
    /// a signer, where [`Signer::create`] sets the identity up,
    /// [`KeyRecoveryStop::NotServing`] to be tried again, unless the first setup never
    /// finished, where [`Signer::create`] goes on with it, and
    /// [`KeyRecoveryStop::SurveyChanged`] where the copies changed again while this call
    /// surveyed them a second time: make the same call again.
    /// [`crate::RecordsFault::InvalidHeader`] for records of another version of the signer,
    /// and [`Refusal::WrittenByLaterVersion`] for a backup or an `identity.json` of a later
    /// one: nothing is changed, and the user updates the app. A host, store or transport
    /// error, or the service's `503 unavailable`, also to be tried again. Otherwise as
    /// [`Signer::restore`].
    pub async fn restore_own(
        env: SignerEnv,
        keyring: IdentityKeyring,
        signer_id: [u8; 16],
        _started: UserAction,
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
        _started: UserAction,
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
        let usable = Stored::read(&store, &identity).await? == Stored::Usable;
        let (mut signer, first) = if usable {
            let mut signer = Self::open_owned(env, keyring, store).await?;
            // A first setup is left to its own calls, unless the identity was set up meanwhile, by
            // another install or by this one before these records were put back: then there is
            // something to restore.
            signer.hold_where_set_up_elsewhere().await?;
            signer.check_no_other_operation()?;
            let first = Box::pin(signer.go_on_or_restore(own)).await;
            (signer, first)
        } else {
            let mut signer = Self::restore_target(env, keyring, store).await?;
            let first = Box::pin(signer.restore_or_recover(own)).await;
            (signer, first)
        };
        let restored = match first {
            // A copy changed between the survey and the signing. What is there now decides.
            Err(SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged))) => {
                Box::pin(signer.restore_or_recover(own)).await
            }
            restored => restored,
        };
        match restored {
            Ok(cut_off) => Ok(signer.restored(cut_off)),
            Err(SignerError::NotNamed { install }) => Err(signer.left_to(install).await),
            Err(error) => Err(error),
        }
    }

    /// The answer of a call that leaves the role with `install`, which a version the identity
    /// key signed names. The records it didn't replace say so from then on
    /// ([`Signer::managed_by`]), so that the signer opened on them next doesn't take itself for
    /// the one that signs. That commit ends the flow, so it is made only where nothing in
    /// progress is lost by it: with no flow, or with one that only delivers a version this
    /// install signed, which lost to `install`'s and ends at any other look that finds it too.
    /// Records that hold anything else in progress are left as they are, for the calls that go
    /// on with it or end it, and so are records that don't read.
    async fn left_to(&mut self, install: [u8; 16]) -> SignerError {
        let left = SignerError::NotNamed { install };
        let (state, flow) = match state::load(&self.store, &self.state.identity).await {
            Ok(Some(records)) => records,
            Ok(None) => return left,
            Err(error) => return local_damage(error).err().unwrap_or(left),
        };
        let goes_on = match &flow {
            // A take-over in progress is refused by what the state says ([`check_local_restore`]).
            None | Some(Flow::Renew { .. } | Flow::Deliver { .. } | Flow::TakingOver { .. }) => {
                false
            }
            // The account a first setup found, or the creation it signed: the restore the user
            // confirms goes on from it (Dispatch account binding 3).
            Some(Flow::Enroll { .. } | Flow::FirstAccountPresent { .. }) => true,
            // An enrollment that may have been applied: only its answer or the user ends it
            // (Dispatch account binding 3, Dispatch spec 12.8).
            Some(Flow::Recover { .. } | Flow::KeyRecover { .. }) => true,
            // Refused before the restore ([`Signer::check_no_other_operation`]).
            Some(Flow::Erase { .. }) => true,
        };
        if state.managed_by == Some(install) || check_local_restore(&state, goes_on).is_err() {
            return left;
        }
        self.state = state;
        self.flow = flow;
        self.unsure = false;
        self.managed_by(install).await.err().unwrap_or(left)
    }

    /// Refuse records that hold an operation only its own calls continue or end, as a restore
    /// in place refuses them ([`check_local_restore`]): an erasure, a hand-over in either
    /// direction, or a first enrollment not answered yet and not held
    /// ([`Signer::hold_where_set_up_elsewhere`]). Every other flow is a restore's, a
    /// recovery's, or a version this install signed, which these calls finish.
    fn check_no_other_operation(&self) -> Result<()> {
        let other = matches!(
            self.flow,
            Some(Flow::Enroll { .. } | Flow::TakingOver { .. } | Flow::Erase { .. })
        );
        check_local_restore(&self.state, other && self.flow_blocks_restore())
    }

    fn restored(self, cut_off: Vec<[u8; 16]>) -> RestoredSigner {
        RestoredSigner {
            records_replaced: self.alerts().contains(&Alert::RecordsReplaced),
            signer: self,
            cut_off,
        }
    }

    /// Go on with records that read, or restore where another copy has to settle what was found:
    /// another install is named, the records are behind, a first setup found the identity set
    /// up elsewhere, what a pending recovery was confirmed on changed, or the service holds
    /// another account than the records name or a provider loss was declared on.
    async fn go_on_or_restore(&mut self, kept_id: Option<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
        let gone_on = {
            let _restores_next = self.with_restores_next();
            Box::pin(self.go_on()).await
        };
        match gone_on {
            Err(
                SignerError::NotNamed { .. }
                | SignerError::Refused(
                    Refusal::RecordsBehind { .. }
                    | Refusal::FirstAccountPresent
                    | Refusal::FirstEnrollmentHeld
                    | Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged),
                ),
            ) => Box::pin(self.restore_or_recover(kept_id)).await,
            // The service's word alone drops nothing: the restore replaces these records only
            // once the service shows a version the identity key signed, no older than any the
            // records or the Homeserver show, under the creation that the identity key's backup
            // or a signed discovery gives, and it keeps their removals and spent versions.
            Err(error) if error.is_creation_conflict() || ended_enrollment(&error) => {
                Box::pin(self.restore_or_recover(kept_id)).await
            }
            gone_on => gone_on,
        }
    }

    /// Finish what a stopped call left on these records, and check that every copy still shows
    /// this install as the signer. Returns the apps a recovery with the key alone cut off, as
    /// far as they were still listed.
    async fn go_on(&mut self) -> Result<Vec<[u8; 16]>> {
        let mut cut_off = self.unheld_apps()?;
        let resumed = self.resume().await;
        // A provider loss still in progress, whose service doesn't answer or refused its
        // version: the signer is returned, as by the restore that found it in the backup, and
        // its status says how to go on (Dispatch spec 12.6 step 1). One that another install
        // named, or a newer version of this install's own, holds back is no such signer: its
        // gate's refusal says so, also once an earlier call met it.
        if self.state.recovery.recovering {
            if let Some(refused) = gate::recovery_refusal(&self.state, gate::Step::Routine)? {
                return Err(refused);
            }
            // Nor is one whose service holds another account, which a restore replaces, or one
            // that a recovery with the key alone is replacing already.
            let waits = match &resumed {
                Ok(()) => true,
                Err(error) => {
                    matches!(error, SignerError::Dispatch(_))
                        && !error.is_creation_conflict()
                        && !ended_enrollment(error)
                }
            };
            if waits && !matches!(self.flow, Some(Flow::KeyRecover { .. })) {
                return Ok(Vec::new());
            }
        }
        resumed?;
        cut_off.extend(self.unheld_apps()?);
        let removed = self.complete_removals().await;
        // The version a restore owes comes before a removal, and waits for the user itself while
        // an alarm is held: the alarm is the answer, on this call as on the one that raised it.
        if removed == Err(Refusal::FlowInProgress.into())
            && let Some(alarm) = gate::held_alarm(&self.state)
        {
            return Err(SignerError::Alarm(alarm.clone()));
        }
        removed?;
        self.no_longer_listed(cut_off)
    }

    /// Restore from the backup, and past one refused for itself, recover with the key alone,
    /// under a survey read now. What either builds on is checked for `kept_id`, the signer ID
    /// the app kept, or the install these records hold ([`check_own`]).
    /// Returns the apps cut off.
    async fn restore_or_recover(&mut self, kept_id: Option<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
        let identity = self.state.identity;
        let stored = Stored::read(&self.store, &identity).await?;
        let (fresh, replaced) = (stored != Stored::Usable, stored == Stored::Replaced);
        if fresh {
            // Also after a refused recovery deleted the records made for it.
            self.state = state::fresh(&self.store, identity, random_bytes()?).await?;
            self.flow = None;
            self.unsure = false;
        }
        let mut own = kept_id.map(|kept_id| [kept_id, self.state.install]);
        let pending = matches!(self.flow, Some(Flow::KeyRecover { .. }));
        let restored = if replaced {
            let records = state::read(&self.store, &identity).await?;
            let idle = matches!(records.flow, Ok(None));
            let take_over = SavedTakeOver::GivenUp;
            let mut local = RestoreLocal::unusable_for_backup(records, &identity, take_over)?;
            if let (Some([_, here]), Some(kept)) = (&mut own, &local.state) {
                *here = kept.install;
            }
            if self.repair_signed_step(&mut local, own).await? {
                return self.go_on_or_restore(kept_id).await;
            }
            self.restore_over(local, idle, true, None, own).await
        } else if pending {
            Err(Refusal::NoBackup.into())
        } else {
            let local = if fresh {
                None
            } else {
                // A version these records still had to deliver to an account the service holds
                // no more is kept until the restore's own commit replaces it.
                self.check_no_other_operation()?;
                Some(RestoreLocal::intact(self.state.clone())?)
            };
            let restored = Box::pin(self.restore_records(local, true, None, own)).await;
            restored.map(|_| true)
        };
        match restored {
            Err(error) if backup_refused(&error) => {}
            // A held alarm kept the records, which are repaired: it is the error.
            Ok(false) => return self.go_on_or_restore(kept_id).await,
            restored => return restored.map(|_| Vec::new()),
        }
        // The survey reads the backup once more, which another install's restore writes a moment
        // after its version: one that matches by now is restored from, with no enrollment sent
        // unless one is pending ([`Signer::recover_with_key`]). The recovery reads all of it
        // again before it signs, and is refused if it changed.
        let (survey, found) = if replaced {
            let records = state::read(&self.store, &identity).await?;
            let take_over = SavedTakeOver::GivenUp;
            let local = Box::new(RestoreLocal::unusable(records, &identity, take_over)?);
            (self.survey_over(&local).await?, Found::Fresh(Some(local)))
        } else if pending {
            (self.survey_pending().await?, Found::InPlace)
        } else {
            // What the records have in progress was checked before the restore above: a version
            // not delivered, a renewal or a provider loss is replaced by the recovery's own
            // commit.
            self.refresh().await?;
            let found = if fresh {
                Found::Fresh(None)
            } else {
                Found::InPlace
            };
            (self.survey_held_records().await?, found)
        };
        check_own(own, survey.goes_on_from())?;
        let confirmed = KeyRecoveryConfirmed::of(&survey, &[]);
        if pending {
            Box::pin(self.restore_or_key_recovery(confirmed, own)).await?;
        } else {
            Box::pin(self.recover_with_key(found, confirmed)).await?;
        }
        let unfound = |(app, fate): &([u8; 16], AppFate)| {
            matches!(fate, AppFate::CertificateNotFound).then_some(*app)
        };
        self.no_longer_listed(survey.apps.iter().filter_map(unfound).collect())
    }

    /// Those of `apps` the newest version doesn't list any more, ascending: a backup that came
    /// back meanwhile keeps the others connected.
    fn no_longer_listed(&self, mut apps: Vec<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        apps.retain(|app| newest.listed_cert(app).is_none());
        apps.sort_unstable();
        apps.dedup();
        Ok(apps)
    }
}

/// Whether `error` is the service's answer that the account a provider loss's enrollment was
/// signed for changed (Dispatch account binding 3): as where the lost account is served again,
/// or another install started it again. The same enrollment never succeeds after that.
fn ended_enrollment(error: &SignerError) -> bool {
    matches!(error, SignerError::Dispatch(error) if answers_binding(error, "changed"))
}

/// Whether a restore may build on a version that names `named`: any for a take-over, which has
/// no `own`; else only one that names the install whose ID the app kept, or the one whose
/// records the store holds.
pub(super) fn check_own(own: Option<[[u8; 16]; 2]>, named: [u8; 16]) -> Result<()> {
    match own {
        Some(own) if !own.contains(&named) => Err(SignerError::NotNamed { install: named }),
        _ => Ok(()),
    }
}
