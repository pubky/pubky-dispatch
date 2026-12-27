//! The signer of one identity: enrolling it at a Dispatch, signing and delivering its
//! `identity.json` versions with the high-water mark, the one-signer rule, and the backup of
//! its records (Dispatch spec 4.3, 12.8; Dispatch wire 3.3, 3.7, 3.13, 7.4.1, 7.4.2).
//!
//! Every network effect follows one rule: sign the artifact and commit it with the flow's
//! next step, send exactly those bytes until there is an answer, then commit the outcome. The
//! signer takes a new state as its own only once the store holds it. A crash anywhere is
//! finished by [`Signer::resume`], which resends the bytes kept, so nothing is signed twice
//! (Dispatch wire 2.1).
//!
//! A new version takes these steps (Dispatch spec 4.3, Dispatch wire 3.13):
//!
//! 1. this install must be the one named;
//! 2. sign the version, naming this install as `signer`, above every version this install
//!    signed before, and commit it;
//! 3. read the backup on the Homeserver: one naming another install at or past the high-water
//!    mark means that install took over, and this one stops, unless it builds on what the mark
//!    built on: a losing delivery's, which this install writes over. One that doesn't open, or none
//!    where this signer wrote one, stops it too, unless the Dispatch still holds the high-water
//!    version;
//! 4. write the backup holding the new version; a failed write stops the delivery;
//! 5. deliver it with `PUT /identity`, naming the version it builds on;
//! 6. take the answer: success moves the high-water mark; `409 stale_identity` carries the
//!    Dispatch's copy, which is adopted only when it is strictly newer, and raises an alarm when
//!    it is older or another body at the high-water version;
//! 7. publish it on the Homeserver.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::clock::Clock;
use pubky_dispatch_client::store::{OwnedStoreHandle, StoreHandle};
use pubky_dispatch_client::transport::{Transport, TransportError};
use pubky_dispatch_client::{ClientError, StoreError};
use pubky_dispatch_core::enc::{hash, pubky_id, random_bytes};
use pubky_dispatch_core::http::{ErrorCode, IdentityDelivery};

use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, AppCert, ConnectRequests, Enrollment, EnrollmentAnswer,
    EnrollmentBody, EnrollmentIntent, IDENTITY_PATH, IdentityBody, IdentityDoc, IdentityPolicy,
    Inbox, SIGNER_BACKUP_PATH, SignerBackup, VersionOrder,
};
use pubky_dispatch_core::sig::SignedDoc;

use serde_json::Value;

use crate::alert::{Alert, AlertOccurrence, Source};
use crate::error::{RecordsFault, Refusal, Result, SignerError, SizedBody};
use crate::homeserver::Homeserver;
use crate::key::{BackupView, IdentityKeyring, SigningKey};
use crate::protocol::Protocols;
use crate::state::{self, BackedUp, DeliverStep, Flow, Newest, Service, SignerState};

mod approval;
mod apps;
mod clients;
mod erasure;
pub(crate) mod gate;
mod handover;
mod key_recovery;
#[cfg(all(feature = "approval-inbox", not(target_arch = "wasm32")))]
mod link_approval;
mod recovery;
mod renewal;
mod restore;
mod revocation;
mod role;
mod takeover;
#[cfg(test)]
mod vector_cases;
#[cfg(test)]
#[path = "../tests/common/vector_protocol.rs"]
mod vector_protocol;

pub use approval::{AppReview, ApprovalConsent, ApprovedRequest, AskedPath};
pub use apps::{AppStanding, AppSummary};
use clients::{RequestClient, SigningClient, Target};
pub use handover::AbortOutcome;
pub use key_recovery::{
    AppFate, BackupFound, FirstEnrollmentRestore, KeyRecoveryConfirmed, KeyRecoveryKind,
    KeyRecoverySurvey, RestoreConfirmed,
};
#[cfg(all(feature = "approval-inbox", not(target_arch = "wasm32")))]
pub use link_approval::{
    ApprovalHost, ApprovalOutcome, GrantOutcome, ResumedApproval, ResumedApprovals,
};
pub use renewal::{CertChange, RunDue};
pub use restore::RecordsDiscarded;
pub use revocation::UserConfirmed;
pub use role::{RestoredSigner, UserAction};
pub use takeover::ReceivingApp;

/// What the signer works with, from the host.
#[derive(Clone)]
pub struct SignerEnv {
    /// The host's durable store.
    pub store: StoreHandle,
    /// The clock requests are signed with.
    pub clock: Arc<dyn Clock>,
    /// The transport to the Dispatches.
    pub transport: Arc<dyn Transport>,
    /// The identity's own Homeserver.
    pub homeserver: Arc<dyn Homeserver>,
    /// The protocols the host supports (Dispatch spec 1).
    pub protocols: Protocols,
}

impl std::fmt::Debug for SignerEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerEnv")
            .field("protocols", &self.protocols)
            .finish_non_exhaustive()
    }
}

/// The signer's high-water mark: the newest `identity.json` a service accepted from it, or
/// that it adopted (Dispatch spec 4.3). It never adopts or republishes a copy with a lower
/// version or generation, or another body at this version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HighWater {
    /// The generation.
    pub generation: u64,
    /// The version.
    pub version: u64,
    /// The document hash.
    pub doc_hash: [u8; 32],
    /// The hash of the body bytes, which equivocation compares.
    pub body_hash: [u8; 32],
}

impl HighWater {
    fn of(doc: &IdentityDoc) -> Self {
        Self {
            generation: doc.generation(),
            version: doc.version(),
            doc_hash: doc.hash(),
            body_hash: doc.body_hash(),
        }
    }
}

/// Where the signer stands.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerStatus {
    /// Set up, but no Dispatch has accepted a first `identity.json` yet: [`Signer::resume`]
    /// finishes the enrollment.
    Enrolling,
    /// The identity was set up elsewhere, before this install signed a first creation or while
    /// that was pending ([`Alert::FirstEnrollmentHeld`]). Offer a confirmed
    /// [`Signer::restore`] (Dispatch account binding 3, Dispatch spec 12.8).
    FirstEnrollmentHeld,
    /// The selected service already held an account an install set up, or left with its backup
    /// written, or its mark, before this install signed a creation. Offer a confirmed
    /// [`Signer::restore`] (Dispatch spec 12.8).
    FirstAccountPresent,
    /// This install signs for the identity.
    Signing,
    /// Another install is the identity's signer; this one signs nothing until the user has it
    /// take over (Dispatch spec 4.3, 12.8).
    ManagedBy {
        /// That install's signer ID.
        install: [u8; 16],
    },
    /// The Dispatch or the Homeserver holds a newer version this install signed itself: its
    /// records are behind, and it signs nothing until they are restored from the signer
    /// backup ([`Alert::RecordsBehind`]).
    RecordsBehind {
        /// That version.
        version: u64,
    },
    /// This install is handing the identity over to the app `to_app`, until the hand-over
    /// takes effect or is aborted (Dispatch wire 3.12).
    HandingOver {
        /// The new signer's App ID.
        to_app: [u8; 16],
    },
    /// This install is taking the identity over, until its first delivery has won.
    TakingOver,
    /// A rollback or an equivocation was seen: its alert is held, or the Dispatch hasn't
    /// confirmed since that it holds this signer's newest version. Claims are held, and
    /// nothing is signed, an owed closing included, until the user clears the alert
    /// ([`Signer::clear_alert`]) and the Dispatch is confirmed again.
    Alarm,
    /// The identity's account at its Dispatch is being erased ([`Signer::close_account`]):
    /// `identity.json` may be off the Homeserver already, and nothing else is signed until
    /// the erasure is done or aborted ([`Signer::abort_erasure`]).
    Erasing,
    /// The erasure's request may have landed, and a check or a retry met an unsigned `404` at
    /// `since_ms`, by the device clock, with no answer the pinned key signs since: the account
    /// looks erased, unconfirmed until the `404` has held for 24 hours (Dispatch wire 7.4.16,
    /// spec 12.7 step 5). Nothing else is signed, the revocations included, and the erasure
    /// can't be aborted.
    ErasedUnconfirmed {
        /// When a check first met the `404`, in Unix milliseconds, by the device clock.
        since_ms: u64,
    },
    /// The identity's account at its Dispatch is erased ([`Signer::close_account`]): the
    /// records stay, and nothing more is signed for it.
    Erased,
    /// A provider loss is declared ([`Signer::declare_provider_loss`]) and the service at
    /// `origin` hasn't taken the recovery's version yet: [`Signer::resume`] goes on with it,
    /// and nothing else is signed meanwhile (Dispatch spec 12.6 step 1). Declaring it again, at
    /// that service or another, replaces it.
    Recovering {
        /// The service the recovery goes to.
        origin: String,
    },
    /// The service at `origin` refused the recovery's version for good: nothing is sent there
    /// again, and the recovery waits for the user to declare it again, at that service or
    /// another (Dispatch spec 12.6 step 1). Nothing else is signed meanwhile.
    RecoveryRefused {
        /// The service that refused it.
        origin: String,
    },
}

/// Where the records `state` stand: what holds signing back is the signing gate's verdict
/// ([`gate::refusal`]), so the status says signing only when the gate lets it through.
fn status_of(state: &SignerState) -> SignerStatus {
    match gate::refusal(state) {
        Some(SignerError::NotNamed { install }) => SignerStatus::ManagedBy { install },
        Some(SignerError::Refused(Refusal::RecordsBehind { version })) => {
            SignerStatus::RecordsBehind { version }
        }
        Some(SignerError::Refused(Refusal::HandingOver { to_app })) => {
            SignerStatus::HandingOver { to_app }
        }
        Some(SignerError::Refused(Refusal::TakingOver)) => SignerStatus::TakingOver,
        Some(SignerError::Refused(Refusal::Erased)) => SignerStatus::Erased,
        Some(_) => SignerStatus::Alarm,
        None if state.newest.is_none() => SignerStatus::Enrolling,
        None => SignerStatus::Signing,
    }
}

/// The signer of one identity, on one install.
pub struct Signer {
    store: OwnedStoreHandle,
    env: SignerEnv,
    keyring: IdentityKeyring,
    state: SignerState,
    flow: Option<Flow>,
    /// Set before a possibly committing await: cancellation or an ambiguous answer requires
    /// the records and flow to be read again before the next step.
    unsure: bool,
    /// Set while a restore or a take-over goes on with these records: what it restores from
    /// judges the copies of an account they don't name ([`Signer::judged`]).
    restores_next: bool,
    /// Set where what a copy shows became the error in place of a creation conflict
    /// ([`Signer::judged`]), which that error no longer tells ([`Signer::ends_the_call`]).
    conflict_judged: bool,
    /// What the [`Signer::run_due`] in progress left because a bound cut it short.
    left: RunDue,
    /// What the public call in progress may still do: one budget for the whole call, however
    /// its steps nest, a [`Signer::run_due`] or a direct one. Empty between calls; a guard
    /// empties it when the call ends, also when its future is dropped part way.
    run: Arc<Mutex<Option<Allowance>>>,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("identity", &pubky_id(&self.state.identity))
            .field("status", &self.status())
            .field(
                "high_water",
                &self.high_water().map(|h| h.map(|mark| mark.version)),
            )
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Set up the signer of a new identity, whose key `keyring` holds, to enroll at the Dispatch
    /// at `origin`: commit this install's signer ID and enrollment nonce before discovery
    /// (Dispatch spec 4.3, account binding 2-3). Nothing is sent to the Dispatch, and the
    /// Homeserver is read only over records that don't read or verify: [`Signer::resume`] enrolls,
    /// delivers the first `identity.json` and publishes it. Where an earlier install of this
    /// identity was lost before its first version was delivered, that goes on with the account
    /// it left (Dispatch account binding 3).
    ///
    /// Where this install's first setup hasn't finished at another service, such as at a wrong
    /// address or one that is gone, the user chose `origin` in its place: the setup goes on
    /// there, and the enrollment it may have sent to the other one is sent no more.
    ///
    /// Records of a first set-up that don't read or verify are replaced where there is surely
    /// nothing to restore: what still reads of them shows no more than that set-up, and the
    /// Homeserver holds no `identity.json` and no signer backup. Whoever holds the key goes on
    /// with the set-up (Dispatch spec 12.8).
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadySetUp`] when the store holds signer records for this identity, those
    /// of a first setup at `origin` or one that found an account included;
    /// [`SignerError::InvalidData`] for an origin that isn't a Dispatch origin; or a key,
    /// store, Homeserver or random generator failure. Over records that don't read or verify,
    /// nothing is written, and each has its way on:
    ///
    /// - [`Refusal::UnreadableBackup`] or [`Refusal::HomeserverCopyUnreadable`] for a file
    ///   there that can't be read, which may be another install's: this call again, once the
    ///   user removed it, sure that no other install signs, or it reads again;
    /// - [`RecordsFault::InvalidHeader`] for records of another version of the signer: the
    ///   user updates the app, and the updated one opens them;
    /// - otherwise the error [`Signer::open`] gives: [`Signer::restore_own`] and
    ///   [`Signer::take_over_signing`] restore from the version that shows. Where they answer
    ///   [`Refusal::FlowInProgress`] or [`crate::KeyRecoveryStop::NoCopy`], as over records of
    ///   another identity ([`RecordsFault::OtherIdentity`]) or ones that hold an alarm or a
    ///   removal, those calls, then this one, go on on a separate, empty store.
    pub async fn create(env: SignerEnv, keyring: IdentityKeyring, origin: &str) -> Result<Self> {
        if !pubky_dispatch_core::records::is_origin(origin) {
            return Err(
                pubky_dispatch_core::Error::Invalid("invalid Dispatch origin".into()).into(),
            );
        }
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let set_up = state::set_up(&store, &identity).await;
        let mut signer = Self::restore_target(env, keyring, store).await?;
        match set_up {
            Ok(false) => {}
            Ok(true) if signer.leaves_a_first_setup(origin).await? => {}
            Ok(true) => return Err(Refusal::AlreadySetUp.into()),
            Err(error) if signer.only_a_first_set_up(&error).await? => {}
            Err(error) => return Err(error),
        }
        let flow = Flow::Enroll {
            origin: origin.to_owned(),
            nonce: random_bytes()?,
            enrollment: None,
            policy: IdentityPolicy::default(),
        };
        state::save(&mut signer.store, &mut signer.state, Some(&flow)).await?;
        signer.flow = Some(flow);
        Ok(signer)
    }

    /// Whether the records this store holds are a first setup at another service than `origin`,
    /// which the user leaves for the one they chose now: it found no account and signed no
    /// version, and they show no alarm or removal (Dispatch account binding 3).
    async fn leaves_a_first_setup(&self, origin: &str) -> Result<bool> {
        let records = state::read(&self.store, &self.state.identity).await?;
        let elsewhere = matches!(&records.flow,
            Ok(Some(Flow::Enroll { origin: chosen, .. })) if chosen != origin);
        let held = matches!(&records.state,
            Ok(Some(state)) if state.alerts.contains(&Alert::FirstEnrollmentHeld));
        // This signer's own records are new ones, which show only the version spent.
        let first = records.show_only_a_first_set_up(self.state.signed_through);
        Ok(elsewhere && !held && first)
    }

    /// Whether a new set-up may replace the records this store holds, which don't read or
    /// verify as `damage` says: nothing shows more than a first set-up, neither what still
    /// reads of them nor the Homeserver. `false` for any other error, such as a read the store
    /// failed.
    ///
    /// # Errors
    ///
    /// Those of [`Signer::shown_at_homeserver`].
    async fn only_a_first_set_up(&self, damage: &SignerError) -> Result<bool> {
        if !restore::is_local_damage(damage) {
            return Ok(false);
        }
        let records = state::read(&self.store, &self.state.identity).await?;
        let first = records.show_only_a_first_set_up(self.state.signed_through);
        Ok(first && !self.shown_at_homeserver().await?)
    }

    /// The signer whose records the store holds for the identity `keyring` holds the key of.
    /// Nothing is sent: [`Signer::resume`] finishes a flow a crash left. A take-over from
    /// another signer, [`SignerStatus::TakingOver`], is the exception: close the signer again
    /// and call [`Signer::resume_take_over`], which also deletes its one-time key.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotSetUp`] when the store holds none, [`SignerError::Records`] when they
    /// don't read, or the store's error.
    pub async fn open(env: SignerEnv, keyring: IdentityKeyring) -> Result<Self> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        Self::open_owned(env, keyring, store).await
    }

    /// Close the signer, releasing its exclusive ownership of the store's records. A store
    /// call that a canceled call left running is waited for first, even one that lost the
    /// ownership: until it ends, it holds it, and the records it leaves are the ones the next
    /// signer reads. Close
    /// takes the signer, so it is called at most once, and nothing can use the signer after.
    ///
    /// Close the open signer before a call that takes the store itself, such as
    /// [`Signer::open`], [`Signer::survey_key_recovery_new`] or
    /// [`Signer::survey_provider_loss_with_key`]: while this signer, or a write it left, owns
    /// the records, such a call is refused with [`StoreError::InUse`]. Once close returns,
    /// this signer holds nothing; another owner, such as another process, may still take the
    /// records first, and the call is refused the same way: try again later.
    ///
    /// # Errors
    ///
    /// The left call's failure, a write's or a read's, as [`SignerError::Store`], or
    /// [`StoreError::NotOwner`] when ownership was lost. This signer's ownership is released
    /// either way.
    /// With [`StoreError::Unknown`] whether the write was applied is unknown: the host
    /// trusts no state it holds from this signer, and the next call that takes the store,
    /// such as the key-only call, reads the records again from the store.
    pub async fn close(self) -> Result<()> {
        self.store.drain().await?;
        Ok(())
    }

    async fn open_owned(
        env: SignerEnv,
        keyring: IdentityKeyring,
        store: OwnedStoreHandle,
    ) -> Result<Self> {
        let identity = keyring.public_key();
        let (state, flow) = state::load(&store, &identity)
            .await?
            .ok_or(Refusal::NotSetUp)?;
        let handed_over = state.handed_over_to;
        let mut signer = Self {
            store,
            env,
            keyring,
            state,
            flow,
            unsure: false,
            restores_next: false,
            conflict_judged: false,
            left: RunDue::default(),
            run: Arc::default(),
        };
        // Records of a hand-over that took effect: the deletion is finished now.
        if let Some(install) = handed_over {
            signer.delete_handed_over(install).await?;
        }
        Ok(signer)
    }

    /// Finish the flow in progress, resending what it signed, then publish the newest version
    /// if it isn't published yet. A call that fails leaves the flow to the next one.
    ///
    /// # Errors
    ///
    /// The error of the step that failed: a Dispatch, Homeserver, store or key error;
    /// [`SignerError::NotNamed`] when another install took over; [`SignerError::Alarm`] for a
    /// rollback or an equivocation; [`Refusal::RecordsBehind`] when the Dispatch or the
    /// Homeserver holds a newer version this install signed itself; [`Refusal::TakingOver`]
    /// for a take-over the store holds, which [`Signer::resume_take_over`] goes on with.
    pub async fn resume(&mut self) -> Result<()> {
        Box::pin(self.resume_steps()).await
    }

    /// Before a recovery's generation is published, which is how apps find the service that
    /// took it, before the backup it owes, whose write can fail, and before the version a
    /// restore owes, whose delivery can: each revocation of an app the version lists that this
    /// service hasn't taken goes there first, so no app revoked is current there meanwhile,
    /// alarm held or not. The version removing them follows (Dispatch spec 12.6 step 1). It is
    /// asked from the records alone, so no read and no failed step holds it back.
    pub(super) async fn revoke_first(&mut self) -> Result<()> {
        if self.revoke_before_publication()? {
            self.revoke_at_dispatch().await?;
        }
        Ok(())
    }

    /// The steps of [`Signer::resume`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn resume_steps(&mut self) -> Result<()> {
        // One budget for this call and what it runs, unless a call in progress holds one.
        let _budget = self.budget();
        self.refresh().await?;
        loop {
            Box::pin(self.finish_flow()).await?;
            // An erased account: nothing more is owed to it (Dispatch spec 12.7).
            if self.state.erased {
                return Ok(());
            }
            // A recovery whose version no service took waits to be declared again: that
            // version isn't published, and nothing else is owed before one is delivered
            // (Dispatch spec 12.6 step 1).
            if self.state.recovering {
                return Ok(());
            }
            // `publish` is reached from this loop alone, so always past this.
            self.revoke_first().await?;
            // A restore's recovery taken after the restore: the version naming this install
            // comes next, as the restore would have signed it (Dispatch wire 3.13), after the
            // copies a restore checks first. The Dispatch's is the version just delivered. The
            // Homeserver's must be neither newer nor another body at it, and the backup must
            // name neither another install that took over nor a newer own version; the one
            // this install was restored from holds that version itself, and is no take-over.
            if self.state.owes_own_version
                && self.flow.is_none()
                && gate::refusal(&self.state).is_none()
            {
                self.check_before_own_version().await?;
                self.sign_own_version().await?;
                continue;
            }
            // A restoring install, until the delivery of the version naming it has ended as
            // the gate's rule says ([`gate::owed_version_refusal`]), does nothing more: no hand-over step, closing, backup, publication or clean-up, each
            // of which would judge the copies as this install's own. Its own version waits for
            // what holds signing back, an alarm the user clears included (Dispatch wire 3.13).
            if gate::owed_version_refusal(&self.state).is_some() {
                // An install another one manages reads nothing more (Dispatch spec 4.3).
                if self.state.managed_by.is_some() {
                    return Ok(());
                }
                if self.read_while_restoring().await? {
                    continue;
                }
                return Ok(());
            }
            // While a hand-over is in progress nothing routine is signed: its own step only,
            // and owed work stays owed (Dispatch wire 3.12).
            if self.state.handing_over.is_some() {
                self.continue_hand_over().await?;
                // Still handing over: nothing more this run. Over, as when its own abort or
                // take-back is found to have won: the run goes on.
                if self.state.handing_over.is_some() {
                    return Ok(());
                }
                continue;
            }
            // A hand-over take-over or abort must write and confirm its Homeserver backup
            // before publishing or signing anything further (Dispatch spec 12.8; wire 3.12, 3.13).
            if self.state.handover_outcome && self.state.backup_owed {
                self.write_owed_backup().await?;
                if self.state.backup_owed {
                    return Ok(());
                }
            }
            // A closing delivery a reduction owes comes before routine publication and later
            // changes: it cuts the earlier certificate off at the Dispatch, and once any
            // hand-over backup confirmation wait above is settled (a compliant hand-over is
            // never sealed with a closing owed; Dispatch spec 12.8; wire 3.12, 3.13), only the
            // closing delivery's own backup write comes before it (Dispatch wire 3.8, 3.13).
            if !self.queue_owed_closing().await? {
                // A restore's backup is written once its delivery has won, and one that lacks a
                // removal the records hold is written again, before publication, so a failed
                // publication doesn't hold it back (Dispatch wire 3.13).
                let revoking = self.state.revoking.clone();
                self.write_owed_backup().await?;
                // The backup's check may have found that the service forgot a revocation of an
                // app the version lists: it goes there again before publication, as every such
                // revocation does (Dispatch spec 12.6 step 1).
                if self.state.revoking != revoking {
                    self.revoke_first().await?;
                }
                self.publish().await?;
                // An earlier time the checks before the backup or the publication found left
                // the version carrying it owed: it is signed now, before anything is published
                // (Dispatch wire 3.13).
                if gate::owed_version_refusal(&self.state).is_some() {
                    continue;
                }
                self.check_owed_deletions().await?;
                // A removed app's record goes once its removal is published (Dispatch spec
                // 12.2 step 4).
                self.clean_up_removed().await?;
                // The end of a staged admission comes last, after publication, which is how
                // apps find the new service: it stays owed, and is sent again at the next
                // run, without holding any other step back (Dispatch spec 12.6 step 2).
                // Only once published: a version waiting for an alarm to be cleared waits
                // with it (Dispatch wire 7.4.14).
                let published = self.state.newest.as_ref().is_some_and(|n| n.published);
                if published && self.state.admission_owed {
                    match self.end_owed_admission().await {
                        Ok(()) => {}
                        // The service holds another account, or a copy stops this install, as
                        // at any other step: that is the error, and no failure of this one.
                        Err(error)
                            if error.is_creation_conflict()
                                || matches!(
                                    error,
                                    SignerError::NotNamed { .. }
                                        | SignerError::Refused(_)
                                        | SignerError::Alarm(_)
                                ) =>
                        {
                            return Err(error);
                        }
                        Err(_) => {
                            let mut state = self.state.clone();
                            state.alert(Alert::AdmissionNotEnded);
                            if state != self.state {
                                self.commit(state, self.flow.clone()).await?;
                            }
                        }
                    }
                }
                return Ok(());
            }
        }
    }

    /// The copies a restore checks before it signs the version naming this install (Dispatch
    /// wire 3.13), checked again before the owed one (the caller's comment). The Homeserver's
    /// `identity.json` and the signer backup are each read once and judged, and every removal
    /// either shows, a backup's revoked App IDs and picked times included, is kept in the
    /// records as soon as its copy is judged, before the next read, as the restore keeps them
    /// ([`restore::VerifiedCopies`]): the version
    /// signed next may still list such an app, but with its revocation pending and kept in
    /// the backup written with it. After a recovery, a revocation found here goes to the new
    /// service at once, before the next read and that version, either of which can fail
    /// ([`Signer::keep_verified`]).
    async fn check_before_own_version(&mut self) -> Result<()> {
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(());
        };
        let published = self.published_identity().await?;
        self.judge_homeserver_copy(&newest, published.clone())
            .await?;
        // Each copy is kept as soon as it is judged, before the next read, which may fail:
        // a removal it shows is never held across another source's read.
        self.keep_verified(restore::VerifiedCopies::of(published))
            .await?;
        let found = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        if let Some(found) = found.and_then(|bytes| self.open_backup(&bytes).transpose()) {
            self.backup_read_before_signing(found?).await?;
        }
        Ok(())
    }

    /// A verified backup `found` read before this install signs again, by any step that
    /// writes nothing over it: judged as any backup is, unless it holds the version the
    /// records came from ([`Signer::restored_from`]). While a restore or a recovery hasn't
    /// signed its own version, the removals and earliest times it shows are kept in the
    /// records at once, before anything is signed or a revocation's answer is kept, whether
    /// or not its document is the one the records came from: a backup of the same document
    /// can still hold a revocation or an earlier time the records lack (Dispatch spec 12.8).
    async fn backup_read_before_signing(&mut self, found: BackupView) -> Result<()> {
        if let Some(copies) = self.backup_read_kept(found).await? {
            self.keep_verified(copies).await?;
        }
        Ok(())
    }

    /// [`Signer::backup_read_before_signing`], judging `found` but returning what is to be
    /// kept rather than committing it, for a step that commits it with what it does next, or
    /// that sends the revocations itself.
    async fn backup_read_kept(
        &mut self,
        found: BackupView,
    ) -> Result<Option<restore::VerifiedCopies>> {
        let restored = self.restored_from(&found.identity_doc)?;
        if !restored {
            self.judge_backup(&found).await?;
        }
        if self.state.owes_own_version || self.state.recovering {
            return Ok(Some(restore::VerifiedCopies::of(None).and_backup(found)));
        }
        Ok(None)
    }

    /// Run the flow in progress to its end.
    async fn finish_flow(&mut self) -> Result<()> {
        // A saved backup must hold the pending delivery before retrying its write or
        // sending the document. A delivery racing another signer owes its backup only
        // after it wins (Dispatch wire 3.13).
        if let Some(Flow::Deliver {
            account,
            doc,
            prev,
            backup: Some(backup),
            ..
        }) = &self.flow
        {
            self.check_named()?;
            if !self
                .keyring
                .open_backup(backup)?
                .is_some_and(|view| view.holds_delivery(doc, *prev, account))
            {
                return Err(RecordsFault::Damaged("backup differs from pending delivery").into());
            }
        }
        while let Some(flow) = self.flow.clone() {
            match flow.clone() {
                Flow::Renew {
                    account,
                    batches,
                    sent,
                    doc,
                    prev,
                } => {
                    self.send_renewal(account, &batches, sent, doc, prev)
                        .await?
                }
                Flow::Enroll {
                    origin,
                    nonce,
                    enrollment,
                    policy,
                } => Box::pin(self.finish_first_setup(&origin, nonce, policy, enrollment)).await?,
                Flow::FirstAccountPresent { .. } => return Err(Refusal::FirstAccountPresent.into()),
                Flow::TakingOver { delivery, .. } => self.take_over(delivery).await?,
                Flow::Recover { origin, enrollment } => self.recover(&origin, &enrollment).await?,
                Flow::KeyRecover {
                    origin,
                    enrollment,
                    digest,
                    dropped,
                    fresh,
                    ..
                } => {
                    let held = if fresh {
                        key_recovery::Held::Fresh
                    } else {
                        key_recovery::Held::InPlace
                    };
                    let marks = key_recovery::marks_of(&self.state)?;
                    Box::pin(self.key_recover(
                        &origin,
                        &enrollment,
                        digest,
                        &dropped,
                        held,
                        &marks,
                        None,
                        None,
                    ))
                    .await?;
                }
                Flow::Erase {
                    unpublished,
                    reminded,
                    unanswered,
                    ..
                } => self.erase(unpublished, reminded, unanswered).await?,
                Flow::Deliver {
                    account,
                    doc,
                    prev,
                    backup,
                    step: DeliverStep::Signed,
                } => {
                    if self.renewal_doc_cut_off(&doc)? {
                        let mut state = self.state.clone();
                        self.note_refused_renewals(&mut state, &doc)?;
                        self.commit(state, None).await?;
                    } else if gate::owed_version_refusal(&self.state).is_some() {
                        // A version signed in place of the one a restore owes, while that one
                        // can't be signed for its size, goes as it does: the backup on the
                        // Homeserver is the one the records came from, and the backup of this
                        // version is written once it has won ([`Signer::sign_own_version`]).
                        let mut state = self.state.clone();
                        state.backup_owed = true;
                        let flow = Flow::Deliver {
                            account,
                            doc,
                            prev,
                            backup: None,
                            step: DeliverStep::BackupWritten,
                        };
                        self.commit(state, Some(flow)).await?;
                    } else {
                        self.write_backup(account, &doc, prev, backup).await?;
                    }
                }
                Flow::Deliver {
                    account,
                    doc,
                    prev,
                    step: DeliverStep::BackupWritten,
                    ..
                } => {
                    // A revocation asked for goes to the Dispatch before its app's closing,
                    // which is owed only to keep the reduction's cutoff: cutting the app off is
                    // never held back by it (Dispatch spec 12.2 step 1), also when the closing
                    // was queued before the revocation. One the Dispatch doesn't take stays
                    // pending. An alarm the reads before it raise ends the delivery: nothing
                    // is sent without its flow.
                    if self.closes_for_a_revocation(&doc, prev)? {
                        self.revoke_at_dispatch().await?;
                        if self.flow.as_ref() != Some(&flow) {
                            if let Some(error) = gate::refusal(&self.state) {
                                return Err(error);
                            }
                            continue;
                        }
                    }
                    if self.renewal_doc_cut_off(&doc)? {
                        self.resolve_cut_off_delivery(account, doc, prev).await?;
                    } else {
                        self.deliver(account, doc, prev).await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether delivering `doc`, built on `prev`, closes the reduction of an app a revocation
    /// was asked for: a closing this install signed on its own newest version, sent first or
    /// again with the same document (Dispatch wire 3.8). A restore's delivery is none until it
    /// has won and its backup is written: the backup's version and the version on it are
    /// another install's records until then (Dispatch wire 3.13). Nor is a recovery's version,
    /// of the next generation: the revocations go to its service once it lands (Dispatch spec
    /// 12.6 step 1).
    fn closes_for_a_revocation(&self, doc: &SignedDoc, prev: Option<[u8; 32]>) -> Result<bool> {
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(false);
        };
        let closing = crate::state::stored_identity(doc, &self.state.identity)?;
        if self.state.recovering
            || closing.generation() != newest.generation()
            || self.state.backup_owed
            || newest.body().signer != self.state.install
            || prev != Some(newest.hash())
            || self.check_named().is_err()
        {
            return Ok(false);
        }
        Ok(self.owed_in(&newest)?.iter().any(|app| {
            closing.listed_cert(app).is_some()
                && self.state.revoking.iter().any(|r| &r.app_id == app)
        }))
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.state.identity
    }

    /// This install's signer ID (Dispatch spec 4.3). The host keeps it in the app's own
    /// backup, for [`Signer::restore_own`], and saves it whenever a call returns a signer and
    /// after [`Signer::restore`], also when that fails, and when it is unchanged (Dispatch
    /// spec 12.8).
    pub fn install_id(&self) -> [u8; 16] {
        self.state.install
    }

    /// Where the signer stands.
    pub fn status(&self) -> SignerStatus {
        match &self.flow {
            Some(Flow::FirstAccountPresent { .. }) => return SignerStatus::FirstAccountPresent,
            Some(_) if self.first_enrollment_held() => return SignerStatus::FirstEnrollmentHeld,
            Some(Flow::Erase {
                first_404_ms: Some(since_ms),
                ..
            }) => {
                return SignerStatus::ErasedUnconfirmed {
                    since_ms: *since_ms,
                };
            }
            Some(Flow::Erase { .. }) => return SignerStatus::Erasing,
            _ => {}
        }
        // A recovery shows as one while its own gate lets it go on: another install named,
        // records behind, a hand-over or a take-over stop it as they stop every step.
        if self.state.recovering
            && matches!(
                gate::recovery_refusal(&self.state, gate::Step::Routine),
                Ok(None)
            )
        {
            let origin = match &self.flow {
                Some(Flow::Recover { origin, .. }) => Some(origin.clone()),
                _ => self
                    .state
                    .recovery_origin
                    .clone()
                    .or_else(|| self.state.service.as_ref().map(|s| s.origin.clone())),
            }
            .unwrap_or_default();
            return match self.flow {
                Some(_) => SignerStatus::Recovering { origin },
                None => SignerStatus::RecoveryRefused { origin },
            };
        }
        status_of(&self.state)
    }

    /// The newest `identity.json` a service accepted from this signer, or that it adopted.
    ///
    /// # Errors
    ///
    /// [`SignerError::StoredData`] when the stored copy no longer verifies.
    pub fn identity_doc(&self) -> Result<Option<IdentityDoc>> {
        self.state.newest_doc()
    }

    /// The high-water mark; `None` before the first delivery.
    ///
    /// # Errors
    ///
    /// [`SignerError::StoredData`] when the stored newest document no longer verifies.
    pub fn high_water(&self) -> Result<Option<HighWater>> {
        Ok(self.state.newest_doc()?.map(|doc| HighWater::of(&doc)))
    }

    /// The alerts the user hasn't cleared, in the order the signer keeps them: a new alert
    /// goes last, and one whose facts change keeps its place, as a new occurrence.
    pub fn alerts(&self) -> &[Alert] {
        &self.state.alerts
    }

    /// The alerts the user hasn't cleared, each as the occurrence it is: what a host shows,
    /// and clears once the user has seen it ([`Signer::clear_alert`]). They are in the order
    /// the signer keeps them: a new alert goes last, and one whose facts change keeps its
    /// place, as a new occurrence.
    pub fn alert_occurrences(&self) -> Vec<AlertOccurrence> {
        self.state
            .alerts
            .iter()
            .zip(&self.state.alert_numbers)
            .map(|(alert, number)| AlertOccurrence {
                number: *number,
                alert: alert.clone(),
            })
            .collect()
    }

    /// Clear `occurrence`, once the user has seen it, and nothing else: an occurrence no
    /// longer held, cleared already or replaced by a later one, is left alone, so an alert
    /// raised again after the user cleared it stays until they have seen it again.
    /// [`Alert::ReductionNotClosed`] stays until its renewals are closed, and
    /// [`Alert::FirstEnrollmentHeld`] until the user restored the signer: it is what keeps a
    /// first creation the signer must send no more, and what lets the restore go on in place.
    ///
    /// A rollback or an equivocation leaves the Dispatch unconfirmed: the signer doesn't know that
    /// it holds the high-water version, so it releases no claim (Dispatch spec 4.3). Clearing such
    /// an alert doesn't confirm it. The signer delivers the newest version it signed again, the
    /// same bytes naming the version they build on (Dispatch wire 2.1, 7.4.2). A Dispatch that went
    /// back to that version takes it, and the signer is confirmed again; a Dispatch that holds an
    /// older version, none, or another body at the high-water version raises the alarm again,
    /// and everything stays held. If it keeps coming back, the user moves to another provider,
    /// or declares a provider loss.
    ///
    /// Nothing is delivered again when the alarm saw no copy at all, since that Dispatch lost
    /// the account's state and must not serve it again under this generation (Dispatch spec
    /// 6.5). Then the Dispatch's copy is read instead: one at the mark, as after a single bad
    /// answer, confirms the Dispatch, and signing goes on; none raises the alarm again, and the
    /// user declares a provider loss. Nothing is delivered or read once another install is
    /// the signer, nor once the account is erased: then only the alert goes.
    ///
    /// During first enrollment the install can lack a service and high-water document to
    /// check a retained alarm against. The alarm stays. Show the identity key holder the
    /// result of [`Signer::survey_provider_loss_with_key`]. If they confirm it, use
    /// [`Signer::declare_provider_loss_with_key`] (Dispatch spec 4.3, 12.6).
    ///
    /// # Errors
    ///
    /// The store's error, or the delivery's as [`Signer::resume`] gives it, the alarm again
    /// among them.
    pub async fn clear_alert(&mut self, occurrence: &AlertOccurrence) -> Result<()> {
        self.refresh().await?;
        let alert = &occurrence.alert;
        let Some(at) = self
            .state
            .alerts
            .iter()
            .zip(&self.state.alert_numbers)
            .position(|(held, number)| *number == occurrence.number && held == alert)
        else {
            return Ok(());
        };
        // Records that are behind stay so until a restore, and so does their alert.
        if matches!(alert, Alert::RecordsBehind { .. }) && self.state.records_behind.is_some() {
            return Ok(());
        }
        // A reduction's alert stays until its renewals are closed (Dispatch wire 3.8).
        if matches!(alert, Alert::ReductionNotClosed { .. }) && !self.owed()?.is_empty() {
            return Ok(());
        }
        // A first setup overtaken elsewhere waits for the restore, and so does its alert
        // (Dispatch account binding 3).
        if matches!(alert, Alert::FirstEnrollmentHeld) && self.first_enrollment_held() {
            return Ok(());
        }
        let mut state = self.state.clone();
        state.alerts.remove(at);
        state.alert_numbers.remove(at);
        // What the user asked of a refused renewal goes with its alert (Dispatch spec 3.2).
        renewal::keep_asked_with_alerts(&mut state);
        // An erased account has no Dispatch to deliver to or read: the alert goes, nothing else
        // (Dispatch spec 12.7).
        if self.state.erased {
            return self.commit(state, self.flow.clone()).await;
        }
        // Nothing is delivered, published or read for an install that isn't the one to sign:
        // another install named, or records behind (Dispatch spec 4.3, wire 3.13).
        let named = self.check_named().is_ok();
        if named
            && self.state.before_first_version()
            && matches!(self.flow, Some(Flow::Enroll { .. }))
            && alert.is_signing_alarm()
        {
            return Err(SignerError::Alarm(alert.clone()));
        }
        // Seen, another body on the Homeserver is published over with the Dispatch's copy once
        // the Dispatch is confirmed to hold this signer's newest version (Dispatch wire 3.3).
        let republish = named
            && matches!(
                alert,
                Alert::Equivocation {
                    source: Source::Homeserver,
                    ..
                }
            )
            && state.homeserver_other.is_some();
        if republish {
            state.republish_over = state.homeserver_other;
            if let Some(newest) = state.newest.as_mut() {
                newest.published = false;
            }
        }
        // Delivered again only when the alarm saw a copy at the Dispatch: one that holds nothing
        // has lost the account's state, and a version 1 delivered onto it would start the
        // account afresh at the same generation (Dispatch spec 6.5 "No restore and continue");
        // the way out is a provider loss. Never once another install signs, or while the
        // records are behind, where the delivery could never go.
        let alarm = matches!(
            alert,
            Alert::Rollback {
                version: Some(_),
                ..
            } | Alert::Equivocation { .. }
        );
        let again = match (&self.state.newest, &self.flow) {
            (Some(newest), None) if alarm && named && state.dispatch_unconfirmed => {
                Some(Flow::Deliver {
                    account: self.newest_account()?,
                    doc: newest.doc.clone(),
                    prev: newest.prev,
                    backup: None,
                    step: DeliverStep::BackupWritten,
                })
            }
            _ => None,
        };
        let deliver_again = again.is_some();
        let flow = again.or_else(|| self.flow.clone());
        self.commit(state, flow).await?;
        if deliver_again || republish {
            self.resume().await?;
        } else if named
            && self.state.dispatch_unconfirmed
            && gate::held_alarm(&self.state).is_none()
        {
            // Nothing to deliver again: the Dispatch's copy confirms it, if it holds the mark.
            // One that holds nothing raises the alarm again; the way out is a provider loss.
            self.dispatch_at_mark().await?;
        }
        Ok(())
    }

    /// Set the record age limit, in seconds, or clear it for the 90-day default (Dispatch spec
    /// 4.3), in a new version. Returns that version once it is delivered and published.
    ///
    /// # Errors
    ///
    /// As [`Signer::resume`]; [`Refusal::FlowInProgress`] while a flow is in progress, and
    /// [`SignerError::InvalidData`] for a limit of 0 or above 2^53 - 1 (Dispatch wire 1.1,
    /// 3.3), before anything is signed.
    pub async fn set_record_max_age(&mut self, seconds: Option<u64>) -> Result<IdentityDoc> {
        self.new_version(|body| body.record_max_age = seconds).await
    }

    /// Set the connect request settings of the policy (Dispatch spec 7, Dispatch wire 3.3), in a
    /// new version. Returns that version once it is delivered and published.
    ///
    /// # Errors
    ///
    /// As [`Signer::set_record_max_age`], with [`SignerError::InvalidData`] for a
    /// `max_pending` above 2^53 - 1 (Dispatch wire 1.1, 3.3), before anything is signed.
    pub async fn set_connect_requests(&mut self, settings: ConnectRequests) -> Result<IdentityDoc> {
        self.new_version(|body| body.policy.connect_requests = settings)
            .await
    }

    /// Sign the next version, built from the newest with `change`, and deliver it. Its
    /// version is above every version this install committed a signed document at, so a
    /// version whose document went out in a flow that was dropped is never signed again
    /// (Dispatch spec 4.3, 13.2).
    async fn new_version(&mut self, change: impl FnOnce(&mut IdentityBody)) -> Result<IdentityDoc> {
        self.new_version_in(change, SizeCheck::Growing).await
    }

    /// As [`Signer::new_version`], for a non-growing change (such as purging a removed app)
    /// that must still run while a future cooperative move's enrollment lacks room
    /// (Dispatch spec 19 question 26; Dispatch wire 3.3).
    async fn new_version_closing(
        &mut self,
        change: impl FnOnce(&mut IdentityBody),
    ) -> Result<IdentityDoc> {
        self.new_version_in(change, SizeCheck::LeaveRemovalRoom)
            .await
    }

    async fn new_version_in(
        &mut self,
        change: impl FnOnce(&mut IdentityBody),
        check: SizeCheck,
    ) -> Result<IdentityDoc> {
        self.new_version_for(change, check, gate::Step::Routine)
            .await
    }

    /// A new version with `change` in the step `step` ([`gate::owed_refusal_for`]): a purge
    /// makes room.
    pub(super) async fn new_version_for(
        &mut self,
        change: impl FnOnce(&mut IdentityBody),
        check: SizeCheck,
        step: gate::Step,
    ) -> Result<IdentityDoc> {
        self.ready_and_read_for(step).await?;
        let key = self.signing_key_for(step)?;
        let (doc, flow) = self.next_version_in(&key, change, check)?;
        drop(key);
        let mut state = self.state.clone();
        state.signed_through = doc.version();
        self.commit(state, Some(flow)).await?;
        self.resume().await?;
        Ok(doc)
    }

    /// Ready for a new signing call: the store read again if a commit left it unsure, this
    /// install named, no flow in progress, the copies checked, and the signing gate passed
    /// ([`gate::refusal`]).
    pub(crate) async fn ready(&mut self) -> Result<()> {
        self.ready_and_read().await.map(drop)
    }

    /// [`Signer::ready_at_dispatch`] for the step `step` ([`gate::owed_refusal_for`]).
    pub(crate) async fn ready_at_dispatch_for(&mut self, step: gate::Step) -> Result<DispatchRead> {
        match self.ready_and_read_for(step).await? {
            Some(read) => Ok(read),
            None => self.dispatch_at_mark().await,
        }
    }

    /// [`Signer::ready`], and the `GET /apps` whose copy that check confirmed: one read for
    /// both, so the apps a step goes by are those of the Dispatch it found holding its mark.
    /// Read again only when that check read no copy, or delivered since.
    pub(crate) async fn ready_at_dispatch(&mut self) -> Result<DispatchRead> {
        match self.ready_and_read().await? {
            Some(read) => Ok(read),
            None => self.dispatch_at_mark().await,
        }
    }

    /// [`Signer::ready`], and the `GET /apps` answer its copy check read, while nothing was
    /// delivered since: `None` before the first version, which no copy is checked against,
    /// and after a closing owed was delivered.
    pub(crate) async fn ready_and_read(&mut self) -> Result<Option<DispatchRead>> {
        self.ready_and_read_for(gate::Step::Routine).await
    }

    /// [`Signer::ready_and_read`] for the step `step`: the version a restore owes holds it back
    /// as [`gate::owed_refusal_for`] says.
    async fn ready_and_read_for(&mut self, step: gate::Step) -> Result<Option<DispatchRead>> {
        self.refresh().await?;
        // An erased account has no Dispatch to read (Dispatch spec 12.7).
        if self.state.erased {
            return Err(Refusal::Erased.into());
        }
        self.check_named()?;
        if self.flow.is_some() {
            return Err(Refusal::FlowInProgress.into());
        }
        // A recovery in progress has no Dispatch whose copy to read: the lost one can't be
        // asked, and the new one holds nothing yet (Dispatch spec 12.6 step 1).
        if self.state.recovering {
            return Err(Refusal::Recovering.into());
        }
        // A restore that owes the version naming this install signs that one first: the
        // copies name the install it was restored from, which no routine step judges or
        // builds on (Dispatch wire 3.13). While that version can't be signed for its size, a
        // step that makes room goes in its place: the copies are checked as before that
        // version, and the version this step signs, if it fits, is delivered as the owed one
        // ([`gate::owed_version_refusal`]).
        if gate::owed_version_refusal(&self.state).is_some() {
            if let Some(refused) = gate::owed_refusal_for(&self.state, step)? {
                return Err(refused);
            }
            self.check_before_own_version().await?;
            if let Some(refused) = gate::refusal(&self.state) {
                return Err(refused);
            }
            return self.dispatch_at_mark().await.map(Some);
        }
        // The copies are read first, so a take-over or records behind are found also while an
        // alarm holds signing back; then the signing gate decides.
        let read = self.check_copies().await?;
        if let Some(refused) = gate::refusal(&self.state) {
            return Err(refused);
        }
        // After a recovery with the key alone, the version that drops the certificates this
        // install doesn't hold comes before every other: no backup holding them can be
        // sealed (Dispatch spec 12.8).
        if self.unheld_references()? {
            Box::pin(self.remove_unheld()).await?;
            return Ok(None);
        }
        // Cut off between that version and the rotations it calls for.
        let newest = self.state.newest_doc()?;
        if newest.is_some_and(|newest| newest.data_epoch() < self.state.rotates_to) {
            Box::pin(self.rotate_up_to(self.state.rotates_to)).await?;
            return Ok(None);
        }
        if self.owes_closing()? {
            self.resume().await?;
            // The delivery changed what the Dispatch holds.
            return Ok(None);
        }
        Ok(read)
    }

    /// Before a new version is signed, check every copy that could show this install's
    /// records aren't the newest: the Dispatch's copy is its mark, the signer backup names
    /// neither another install that took over nor a newer version of this install's own, and
    /// the Homeserver's `identity.json` is neither newer nor another body at the mark (Dispatch
    /// spec 4.3, Dispatch wire 3.13). So nothing stale is signed, backed up or sent. Returns
    /// the Dispatch's answer that showed its copy, `None` before the first version.
    async fn check_copies(&mut self) -> Result<Option<DispatchRead>> {
        Box::pin(self.check_copies_steps()).await
    }

    /// The steps of [`Signer::check_copies`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn check_copies_steps(&mut self) -> Result<Option<DispatchRead>> {
        let Some(newest) = self.state.newest_doc()? else {
            // No version to compare the Dispatch's or the Homeserver's copy with, as after a
            // refused first delivery. The backup still shows another install that took over.
            self.check_backup_copy().await?;
            return Ok(None);
        };
        let read = self.ensure_signer().await?;
        self.judge_homeserver(&newest).await?;
        Ok(Some(read))
    }

    /// Stop at a backup that shows another install took over, or that holds a version of
    /// this install's own above every version its records signed: the records are behind,
    /// and that backup is the one to restore from, so it is never written over (Dispatch wire
    /// 3.13).
    async fn judge_backup(&mut self, found: &BackupView) -> Result<()> {
        let doc = &found.identity_doc;
        // The very backup the user gave up with the provider loss they confirmed.
        let given_up = self.state.key_loss.as_ref().and_then(|loss| loss.backup);
        if given_up.is_some() && given_up == found.file {
            return Ok(());
        }
        let mark = self.state.newest_doc()?;
        // The backup this install's records came from, before a version of its own, as after
        // a restore whose delivery of that version was refused mid-recovery: it shows no
        // take-over and no records behind. A revocation or an earlier time it holds beyond
        // the records is kept by the read before signing, which every read while recovering
        // goes through ([`Signer::backup_read_before_signing`]; Dispatch spec 12.6 step 1).
        if mark.as_ref().is_some_and(|mark| mark.hash() == doc.hash()) && self.state.recovering {
            return Ok(());
        }
        let newest = self.state.newest.as_ref();
        let mark_prev = newest.and_then(|n| n.prev);
        let created = newest
            .and_then(|n| n.account.as_ref())
            .map(|account| account.created);
        if self.state.handover_conflict == Some(doc.hash())
            || self.state.handover_outcome
                && found.handover_conflict(&self.state.install, mark.as_ref(), mark_prev)
        {
            return self.handover_conflict_alarm(found).await;
        }
        if found.taken_over(&self.state.install, mark.as_ref(), mark_prev, created) {
            return self.managed_by(doc.body().signer).await;
        }
        if doc.body().signer == self.state.install && doc.version() > self.state.signed_through {
            return self
                .records_behind(Source::Backup, doc.version(), doc.generation())
                .await;
        }
        Ok(())
    }

    /// Whether `doc` is the version this install's records came from, before a version of its
    /// own: during a recovery, or until a delivery of the version naming a restored install
    /// has won.
    /// A backup holding exactly that version names the install this install was restored
    /// from, not one that took over since: that one would hold a newer version. A revocation
    /// or an earlier time it holds beyond the records is still kept, by the read before
    /// signing (Dispatch spec 12.6 step 1, 12.8; wire 3.13). Every other
    /// document is judged as any backup is. That holds until the delivery of a version naming
    /// this install has won, its delivery in flight included. Asked only for a backup read
    /// before signing, by the steps that write nothing over it: the checks before the owed
    /// version, and a revocation's ([`Signer::backup_read_before_signing`];
    /// [`gate::owed_version_refusal`] holds back every other step meanwhile).
    fn restored_from(&self, doc: &IdentityDoc) -> Result<bool> {
        if !(self.state.recovering || self.state.owes_own_version) {
            return Ok(false);
        }
        Ok(self
            .state
            .newest_doc()?
            .is_some_and(|mark| mark.hash() == doc.hash()))
    }

    /// Record a signing alarm when the Homeserver signer backup, `conflicting`, holds another
    /// install's verified document that proves a conflict with this install's take-over or
    /// abort: one built on the same handed-over `prev`, or one the read-back found at or past
    /// the mark (Dispatch spec 12.8; wire 3.12, 3.13). Leave the backup untouched, keep the
    /// key, publish nothing and stop signing. In the same commit as the alert, its version
    /// counts as spent, so no later version this install signs, a provider loss's included,
    /// shares a version with it (Dispatch spec 4.3, 12.6 step 1), and the document is kept by
    /// its hash, so the same backup found again raises the same alarm.
    pub(super) async fn handover_conflict_alarm(&mut self, conflicting: &BackupView) -> Result<()> {
        let version = conflicting.identity_doc.version();
        let alert = Alert::Equivocation {
            source: Source::Backup,
            version,
        };
        let mut state = self.state.clone();
        state.signed_through = state.signed_through.max(version);
        state.handover_conflict = Some(conflicting.identity_doc.hash());
        let shown = restore::VerifiedCopies::of(None).and_backup(conflicting.clone());
        Err(self.alarm(state, alert, shown).await?)
    }

    /// Judge the Homeserver's `identity.json` against `mine`, the mark (Dispatch spec 4.3): a
    /// newer copy, a higher version at no lower generation, is taken as [`Signer::adopt`]
    /// says; another body at the mark's version is equivocation, kept as it is, the removals
    /// it shows kept with the alarm. Returns whether it holds `mine` already.
    async fn judge_homeserver(&mut self, mine: &IdentityDoc) -> Result<bool> {
        Box::pin(self.judge_homeserver_steps(mine)).await
    }

    /// The steps of [`Signer::judge_homeserver`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn judge_homeserver_steps(&mut self, mine: &IdentityDoc) -> Result<bool> {
        let copy = self.published_identity().await?;
        self.judge_homeserver_copy(mine, copy).await
    }

    /// [`Signer::judge_homeserver`] on `copy`, the Homeserver's copy as just read and
    /// verified.
    async fn judge_homeserver_copy(
        &mut self,
        mine: &IdentityDoc,
        copy: Option<IdentityDoc>,
    ) -> Result<bool> {
        // A copy that doesn't verify is written over.
        let Some(copy) = copy else {
            return Ok(false);
        };
        // For a hand-over's take-over (`v + 1`) or abort (`v + 2`), another install's
        // verified document on the Homeserver at the same generation at or adjacent to the
        // mark (and not the handed-over predecessor itself) proves a conflicting outcome from
        // a faulty service (Dispatch spec 12.8; wire 3.12, 3.13). Its version isn't counted as
        // spent: a backup of this install's own at that version must still show the records
        // behind once the alarm is cleared (Dispatch wire 3.13).
        let mark_prev = self.state.newest.as_ref().and_then(|n| n.prev);
        if self.state.handover_outcome
            && copy.body().signer != self.state.install
            && copy.generation() == mine.generation()
            && copy.version() >= mine.version().saturating_sub(1)
            && Some(copy.hash()) != mark_prev
        {
            let alert = Alert::Equivocation {
                source: Source::Homeserver,
                version: copy.version(),
            };
            let shown = restore::VerifiedCopies::of(Some(copy));
            return Err(self.alarm(self.state.clone(), alert, shown).await?);
        }
        if copy.version() > mine.version() && copy.generation() >= mine.generation() {
            self.adopt(copy, Source::Homeserver).await?;
            return Ok(false);
        }
        if copy.version() == mine.version() && copy.body_hash() != mine.body_hash() {
            // The Dispatch decides which body is the version, and the Homeserver only publishes
            // it (Dispatch wire 3.3 "Deliver, then publish"). Another body there needed the
            // identity key, so the user is told first; once they have cleared the alert, the
            // Dispatch's copy is published over it.
            let other = copy.hash();
            if self.state.republish_over == Some(other) {
                return Ok(false);
            }
            let mut state = self.state.clone();
            state.homeserver_other = Some(other);
            let alert = Alert::Equivocation {
                source: Source::Homeserver,
                version: copy.version(),
            };
            let shown = restore::VerifiedCopies::of(Some(copy));
            return Err(self.alarm(state, alert, shown).await?);
        }
        Ok(copy.signed() == mine.signed())
    }

    /// The next version, built from the newest with `change` and signed with `key`, and the
    /// flow that delivers it, for a change that grows the document: both the conservatively
    /// priced delivery and a future move's enrollment keep [`CAP_HEADROOM`] under their caps
    /// (Dispatch spec 19 question 26; Dispatch wire 3.3, 3.7). Nothing is committed.
    pub(crate) fn next_version(
        &self,
        key: &SigningKey,
        change: impl FnOnce(&mut IdentityBody),
    ) -> Result<(IdentityDoc, Flow)> {
        self.next_version_in(key, change, SizeCheck::Growing)
    }

    /// As [`Signer::next_version`], for a non-growing version: a closing of renewals, an epoch
    /// completion, a restore's next version, dropping unheld entries, or a removal. Every
    /// non-removal version still leaves a removal its room (conservatively priced delivery with
    /// [`CAP_HEADROOM`]), without requiring room for a future cooperative move's enrollment
    /// (Dispatch spec 19 question 26; Dispatch wire 3.3).
    pub(crate) fn next_version_closing(
        &self,
        key: &SigningKey,
        change: impl FnOnce(&mut IdentityBody),
    ) -> Result<(IdentityDoc, Flow)> {
        self.next_version_in(key, change, SizeCheck::LeaveRemovalRoom)
    }

    fn next_version_in(
        &self,
        key: &SigningKey,
        change: impl FnOnce(&mut IdentityBody),
        check: SizeCheck,
    ) -> Result<(IdentityDoc, Flow)> {
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let body = self.next_body_on(&newest, change, check)?;
        let doc = IdentityDoc::sign(key, body)?;
        let flow = Flow::Deliver {
            account: self.newest_account()?,
            doc: doc.signed().clone(),
            prev: Some(newest.hash()),
            backup: None,
            step: DeliverStep::Signed,
        };
        Ok((doc, flow))
    }

    /// The body of the next version built on `base` with `change`, at a version above both
    /// `base`'s and every version this install signed. A removal drops closed entries of
    /// removed apps as needed and signs whenever its own delivery fits (Dispatch wire 3.3).
    /// Other changes use `check`. Nothing is signed.
    fn next_body_on(
        &self,
        base: &IdentityDoc,
        change: impl FnOnce(&mut IdentityBody),
        check: SizeCheck,
    ) -> Result<IdentityBody> {
        Self::body_on(&self.state, base, change, check)
    }

    /// Whether the newest version names a certificate, of an app it lists or in `renewed`,
    /// that this install doesn't hold, as after a recovery with the key alone that found no
    /// copy of it (Dispatch spec 12.8): no backup holding that version can be sealed.
    pub(crate) fn unheld_references(&self) -> Result<bool> {
        match self.state.newest_doc()? {
            Some(newest) => self.names_unheld(&newest),
            None => Ok(false),
        }
    }

    /// Whether `doc` names a certificate, of an app it lists or in `renewed`, that this
    /// install doesn't hold ([`Signer::unheld_references`]).
    pub(crate) fn names_unheld(&self, doc: &IdentityDoc) -> Result<bool> {
        let held = self.held_certs()?;
        let body = doc.body();
        Ok(body
            .apps
            .iter()
            .map(|a| a.cert)
            .chain(body.renewed.iter().map(|r| r.cert))
            .any(|cert| !held.iter().any(|h| h.hash() == cert)))
    }

    /// The body of the next version of the records `state` built on `base` with `change`, at
    /// a version above both `base`'s and every version they signed (Dispatch wire 3.3).
    fn body_on(
        state: &SignerState,
        base: &IdentityDoc,
        change: impl FnOnce(&mut IdentityBody),
        check: SizeCheck,
    ) -> Result<IdentityBody> {
        let version = state.next_version(Some(base))?;
        let mut body = base.next_base()?;
        body.version = version;
        body.signer = state.install;
        change(&mut body);
        Self::apply_earlier_distrust(state, &mut body);
        if sized_as_removal(base.body(), &body, check) {
            return Self::select_removal_entries(state, body, base.hash());
        }
        Self::measured(state, body, check)
    }

    fn apply_earlier_distrust(state: &SignerState, body: &mut IdentityBody) {
        // A removed app's earlier time is taken, whichever version is built: one a recovery
        // with the key alone found, and one the user picked in a revocation asked for again
        // once the version removing the app was signed. It only ever trusts the app less
        // (Dispatch spec 12.2, 12.8).
        for removed in &mut body.removed {
            let found = state
                .earlier_distrust
                .iter()
                .filter(|e| e.app_id == removed.app_id)
                .map(|e| e.distrust_from);
            let picked = state
                .revoking
                .iter()
                .filter(|r| r.app_id == removed.app_id)
                .filter_map(|r| r.distrust_from);
            if let Some(earliest) = found.chain(picked).min() {
                removed.distrust_from = removed.distrust_from.min(earliest);
            }
        }
    }

    /// `body`, once checked against `check` for the records `state`. Nothing is signed.
    pub(super) fn measured(
        state: &SignerState,
        body: IdentityBody,
        check: SizeCheck,
    ) -> Result<IdentityBody> {
        if let Some(measure) = Self::over_limit(state, &body, check)? {
            return Err(Refusal::IdentityTooLarge {
                body: measure.body,
                bytes: u64::try_from(measure.bytes).unwrap_or(u64::MAX),
                limit: u64::try_from(measure.limit).unwrap_or(u64::MAX),
            }
            .into());
        }
        Ok(body)
    }

    /// `body` for a provider-loss recovery, judged only by its own two requests: its loss
    /// enrollment without `identity_doc` against `POST /enroll`'s cap, and its own
    /// `PUT /identity` delivery (`prev: None`) against `PUT /identity`'s cap; never by a
    /// projected cooperative move or reserved removal room (Dispatch spec 12.6 step 1, 19
    /// question 26; Dispatch wire 3.3, 3.7, 7.1). If the delivered version leaves no removal
    /// room, [`Signer::delivered`] raises [`Alert::IdentityNearLimit`].
    pub(super) fn measured_recovery(
        state: &SignerState,
        body: IdentityBody,
    ) -> Result<IdentityBody> {
        if let Some(measure) = loss_enrollment_measure(state, &body)?
            && over_cap(measure.bytes, measure.limit, 0)
        {
            return Err(Refusal::IdentityTooLarge {
                body: measure.body,
                bytes: u64::try_from(measure.bytes).unwrap_or(u64::MAX),
                limit: u64::try_from(measure.limit).unwrap_or(u64::MAX),
            }
            .into());
        }
        if let Some(measure) = delivery_measure(&body, None)?
            && over_cap(measure.bytes, measure.limit, 0)
        {
            return Err(Refusal::IdentityTooLarge {
                body: measure.body,
                bytes: u64::try_from(measure.bytes).unwrap_or(u64::MAX),
                limit: u64::try_from(measure.limit).unwrap_or(u64::MAX),
            }
            .into());
        }
        Ok(body)
    }

    /// The first body over its budget under `check`, with conservative pricing: full `prev`
    /// hash, `version` and `data_epoch` at `2^53 - 1`, open renewals closed, and
    /// [`CAP_HEADROOM`] under each checked cap (Dispatch spec 19 question 26; Dispatch wire
    /// 3.3, 3.7, 7.1).
    pub(super) fn over_limit(
        state: &SignerState,
        body: &IdentityBody,
        check: SizeCheck,
    ) -> Result<Option<Measure>> {
        let priced = priced_for_removal(body);
        if let Some(measure) = delivery_measure(&priced, FULL_PREV)?
            && over_cap(measure.bytes, measure.limit, CAP_HEADROOM)
        {
            return Ok(Some(measure));
        }
        if check == SizeCheck::Growing
            && let Some(measure) = move_enrollment_measure(state, &priced)?
            && over_cap(measure.bytes, measure.limit, CAP_HEADROOM)
        {
            return Ok(Some(measure));
        }
        Ok(None)
    }

    /// Keep the longest history that fits after removal, dropping the earliest closures of
    /// removed apps and preserving the signed order of the rest (Dispatch wire 3.3, 3.7, 7.1).
    /// First tries to fit both the conservatively priced delivery and a future move's
    /// enrollment with [`CAP_HEADROOM`]. If dropping every eligible closed entry still leaves
    /// a future move's enrollment over cap, drops only as many entries as needed for the
    /// conservatively priced delivery (or, failing that, the removal's own `PUT /identity`
    /// delivery) to fit, rather than discarding history that buys no fit: missing move room is
    /// an alert (`IdentityNearLimit`), never a refusal.
    fn select_removal_entries(
        state: &SignerState,
        mut body: IdentityBody,
        prev: [u8; 32],
    ) -> Result<IdentityBody> {
        let fits_growing = |body: &IdentityBody| -> Result<bool> {
            Ok(Self::over_limit(state, body, SizeCheck::Growing)?.is_none())
        };
        if fits_growing(&body)? {
            return Ok(body);
        }
        let removed: BTreeSet<_> = body.removed.iter().map(|r| r.app_id).collect();
        let entries = std::mem::take(&mut body.renewed);
        let mut order: Vec<_> = entries
            .iter()
            .enumerate()
            .filter(|(_, r)| removed.contains(&r.app_id))
            .filter_map(|(index, r)| Some((r.until?, r.app_id, r.cert, index)))
            .collect();
        order.sort_unstable();
        let keep_after = |body: &mut IdentityBody, count: usize| {
            let dropped: BTreeSet<_> = order
                .iter()
                .take(count)
                .map(|&(_, _, _, index)| index)
                .collect();
            body.renewed.clear();
            body.renewed.extend(
                entries
                    .iter()
                    .enumerate()
                    .filter_map(|(index, r)| (!dropped.contains(&index)).then_some(*r)),
            );
        };
        // Dropping one more entry can only shorten both bodies. Find the smallest drop count
        // that satisfies `fits`, returning `true` when one exists.
        let min_drops = |body: &mut IdentityBody,
                         fits: &dyn Fn(&IdentityBody) -> Result<bool>|
         -> Result<bool> {
            let (mut low, mut high) = (0, order.len());
            while low < high {
                let mid = low.midpoint(high);
                keep_after(body, mid);
                if fits(body)? {
                    high = mid;
                } else {
                    low = mid + 1;
                }
            }
            keep_after(body, low);
            fits(body)
        };
        if min_drops(&mut body, &fits_growing)? {
            return Ok(body);
        }
        // A future move's enrollment can't be brought under its cap even with every eligible
        // closed entry dropped. Keep as much history as fits the removal's own conservatively
        // priced delivery (often dropping nothing) and sign with `IdentityNearLimit` (Dispatch
        // spec 19 question 26; Dispatch wire 3.3).
        let fits_delivery = |body: &IdentityBody| -> Result<bool> {
            Ok(Self::over_limit(state, body, SizeCheck::LeaveRemovalRoom)?.is_none())
        };
        if min_drops(&mut body, &fits_delivery)? {
            return Ok(body);
        }
        // If even the conservatively priced delivery doesn't fit, keep as much history as fits
        // the removal's actual `PUT /identity` cap.
        let fits_actual_delivery = |body: &IdentityBody| -> Result<bool> {
            Ok(!delivery_measure(body, Some(prev))?.is_some_and(|m| over_cap(m.bytes, m.limit, 0)))
        };
        if min_drops(&mut body, &fits_actual_delivery)? {
            return Ok(body);
        }
        if let Some(measure) = delivery_measure(&body, Some(prev))?
            && over_cap(measure.bytes, measure.limit, 0)
        {
            return Err(Refusal::IdentityTooLarge {
                body: measure.body,
                bytes: u64::try_from(measure.bytes).unwrap_or(u64::MAX),
                limit: u64::try_from(measure.limit).unwrap_or(u64::MAX),
            }
            .into());
        }
        Ok(body)
    }

    /// Refuse every signing call while another install is the signer (Dispatch spec 4.3).
    /// Nor while its records are behind its own newer version.
    fn check_named(&self) -> Result<()> {
        clients::Named::check(&self.state).map(drop)
    }

    /// Commit `state` and `flow`, and only then take them as the signer's own, so the signer
    /// never acts on anything the store doesn't hold. A commit the store can't tell about
    /// makes the signer read the store again before its next step.
    pub(crate) async fn commit(&mut self, state: SignerState, flow: Option<Flow>) -> Result<()> {
        Box::pin(self.commit_steps(state, flow)).await
    }

    /// The steps of [`Signer::commit`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn commit_steps(&mut self, mut state: SignerState, flow: Option<Flow>) -> Result<()> {
        if matches!(self.flow, Some(Flow::Enroll { .. })) && self.flow != flow {
            state.alerts.retain(|a| *a != Alert::FirstEnrollmentHeld);
        }
        state.settle_revocation_alerts();
        state.number_alerts(&self.state);
        if flow.is_none() {
            // A flow that ended without its version delivered leaves no certificate or claim.
            state.prune_unreferenced()?;
        }
        self.unsure = true;
        match state::save(&mut self.store, &mut state, flow.as_ref()).await {
            Ok(()) => {
                self.state = state;
                self.flow = flow;
                self.unsure = false;
                Ok(())
            }
            Err(SignerError::Store(StoreError::Unknown)) => {
                self.unsure = true;
                let _ = self.refresh().await;
                Err(StoreError::Unknown.into())
            }
            Err(error) => Err(error),
        }
    }

    /// After a commit the store couldn't tell about, read the records and the flow again.
    async fn refresh(&mut self) -> Result<()> {
        self.store.drain().await?;
        if self.unsure {
            let (state, flow) = state::load(&self.store, &self.state.identity)
                .await?
                .ok_or(Refusal::NotSetUp)?;
            self.state = state;
            self.flow = flow;
            self.unsure = false;
        }
        // A hand-over that took effect: what is left of the key and the records goes first.
        if let Some(install) = self.state.handed_over_to {
            return self.delete_handed_over(install).await;
        }
        Ok(())
    }

    fn check_owned_state(&self) -> Result<()> {
        self.store.ownership()?;
        if self.unsure {
            return Err(StoreError::Unknown.into());
        }
        Ok(())
    }

    async fn delete_records(&mut self) -> Result<()> {
        self.unsure = true;
        state::delete(&mut self.store, &self.state.identity).await?;
        self.unsure = false;
        Ok(())
    }

    fn service(&self) -> Result<Service> {
        self.state
            .service
            .clone()
            .ok_or(SignerError::Records(RecordsFault::Invariant(
                "no Dispatch before the enrollment",
            )))
    }

    fn newest_account(&self) -> Result<Service> {
        self.state
            .newest
            .as_ref()
            .and_then(|newest| newest.account.clone())
            .ok_or_else(|| RecordsFault::Invariant("the document has no retained account").into())
    }

    fn account_client(&self, account: &Service) -> Result<RequestClient> {
        RequestClient::new(
            &self.env,
            &self.service_target(account),
            &self.keyring,
            &self.store,
        )
    }

    /// A client of the Dispatch the identity is enrolled at, for requests: it signs no
    /// operation ([`crate::key::IdentityKeyring::request_signer`]).
    fn service_client(&self) -> Result<RequestClient> {
        let service = self.service()?;
        self.account_client(&service)
    }

    /// What the call in progress may still do: a full budget when none was taken.
    pub(crate) fn allowance(&self) -> Allowance {
        let run = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        run.unwrap_or(Allowance::RUN)
    }

    /// Spend from the call's budget.
    pub(crate) fn spend(&mut self, spend: impl FnOnce(&mut Allowance)) {
        let mut run = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(run) = run.as_mut() {
            spend(run);
        }
    }

    /// Take one budget for the public call that begins here, unless a call in progress holds
    /// one already, which its nested steps share. The guard returned gives it back when the
    /// call ends, or when its future is dropped part way.
    pub(crate) fn budget(&self) -> Option<BudgetGuard> {
        let mut run = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        if run.is_some() {
            return None;
        }
        *run = Some(Allowance::RUN);
        Some(BudgetGuard(Arc::clone(&self.run)))
    }

    /// Whether the key a recovery in place's service served the lost generation with is
    /// pinned for the service the signer goes to ([`Signer::service_target`]).
    fn pins_the_lost_generations_key(&self) -> Result<bool> {
        let service = self.service()?;
        Ok(self
            .state
            .recovery_serving
            .as_ref()
            .is_some_and(|serving| serving.origin == service.origin))
    }

    /// While recovering, whether the service the signer goes to took a version of this
    /// recovery under a key an earlier declaration's enrollment answered there, read under
    /// each such key but the one pinned ([`Signer::taken_under_an_earlier_key`], which reads
    /// nothing unless recovering): that version is then delivered.
    async fn taken_under_a_remembered_key(&mut self) -> Result<bool> {
        let origin = self.service()?.origin;
        self.taken_under_an_earlier_key(&origin, true).await
    }

    /// Whether the service the signer goes to answers `GET /apps` under the key the version
    /// in flight names, the key its records hold for it: an error it signs counts too, but
    /// for `503 unavailable`, which it signs with that key before it looks at the account, as
    /// while it has no trusted time (Dispatch wire 7.3).
    async fn version_key_signs(&self) -> Result<bool> {
        let service = self.service()?;
        let target = Target {
            origin: &service.origin,
            pinned: Some(service.service_key),
            created: Some(service.created),
            identity: self.state.identity,
        };
        let read = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .apps()
            .await;
        Ok(match read {
            Ok(_) => true,
            Err(error) => error
                .code()
                .is_some_and(|code| code != ErrorCode::Unavailable),
        })
    }

    /// Where the clients of the enrolled Dispatch go. While a recovery declared in place, after
    /// the service changed its key (Dispatch spec 12.5), goes to the service that served the
    /// lost generation, its answers are checked with the key it served that generation with,
    /// but the `200` of the delivery that starts the new generation, which the client checks
    /// with the new key the version names (Dispatch wire 3.13, 7.4.2): no answer under a third
    /// key is taken, and none under the earlier key as the new generation's.
    fn service_target<'a>(&self, service: &'a Service) -> Target<'a> {
        let serving = self.state.recovery_serving.as_ref().filter(|serving| {
            serving.origin == service.origin && serving.created == service.created
        });
        Target {
            origin: &service.origin,
            pinned: Some(serving.map_or(service.service_key, |s| s.service_key)),
            created: Some(service.created),
            identity: self.state.identity,
        }
    }

    /// A client of the Dispatch the identity is enrolled at that signs operations with `key`,
    /// which the signing gate handed out.
    pub(super) fn signing_client(&self, key: &SigningKey) -> Result<SigningClient> {
        let service = self.service()?;
        SigningClient::new(&self.env, &self.service_target(&service), key)
    }

    /// The identity key for this call's signing steps, through the signing gate
    /// ([`gate::signing_key`]).
    pub(crate) fn signing_key(&self) -> Result<SigningKey> {
        gate::signing_key(&self.keyring, &self.state, &self.store)
    }

    /// The identity key for the step `step` ([`gate::signing_key_for`]).
    pub(crate) fn signing_key_for(&self, step: gate::Step) -> Result<SigningKey> {
        gate::signing_key_for(&self.keyring, &self.state, &self.store, step)
    }

    /// The original service to show when asking about a first enrollment that is still
    /// pending or found an existing account or mark (Dispatch account binding 3). Read it
    /// again after reopening the signer.
    ///
    /// # Errors
    ///
    /// A lost store lease or an uncertain commit that must first be reloaded.
    pub fn first_enrollment_origin(&self) -> Result<Option<&str>> {
        self.check_owned_state()?;
        Ok(match &self.flow {
            Some(Flow::Enroll { origin, .. } | Flow::FirstAccountPresent { origin, .. }) => {
                Some(origin)
            }
            _ => None,
        })
    }

    /// Whether the first setup found the identity set up elsewhere, and waits for the user to
    /// restore the signer (Dispatch account binding 3).
    fn first_enrollment_held(&self) -> bool {
        matches!(self.flow, Some(Flow::Enroll { .. }))
            && self.state.alerts.contains(&Alert::FirstEnrollmentHeld)
    }

    /// Whether the flow in progress refuses a restore in place. A first setup that found the
    /// identity set up elsewhere doesn't: the restore is its way on (Dispatch account
    /// binding 3).
    fn flow_blocks_restore(&self) -> bool {
        !self.first_enrollment_held() && self.flow.as_ref().is_some_and(Flow::blocks_restore)
    }

    /// Keep the pending first creation, and send it no more until the user restored the
    /// signer (Dispatch account binding 3).
    async fn keep_first_enrollment_held(&mut self) -> Result<()> {
        let mut state = self.state.clone();
        state.alert(Alert::FirstEnrollmentHeld);
        self.commit(state, self.flow.clone()).await
    }

    /// Hold a first setup in progress where the Homeserver shows the identity set up by another
    /// install, whatever the service this one chose answers: that one can be gone, or never have
    /// been a Dispatch (Dispatch account binding 3). Returns whether one is held.
    pub(super) async fn hold_where_set_up_elsewhere(&mut self) -> Result<bool> {
        let overtaken = self.first_setup_overtaken().await;
        if overtaken && !self.first_enrollment_held() {
            self.keep_first_enrollment_held().await?;
        }
        Ok(overtaken)
    }

    /// Whether a first setup is in progress and held, or would be
    /// ([`Signer::hold_where_set_up_elsewhere`]), with nothing written. A read that fails, or
    /// a file that doesn't read, shows nothing.
    async fn first_setup_overtaken(&self) -> bool {
        matches!(self.flow, Some(Flow::Enroll { .. }))
            && (self.first_enrollment_held()
                || matches!(self.shown_at_homeserver().await, Ok(true)))
    }

    /// The outcome of a first setup whose service gave `failed` for an answer: it is tried
    /// again, unless the identity was set up elsewhere ([`Signer::hold_where_set_up_elsewhere`]).
    /// A failure of this install's own key or store is no answer, and is told.
    async fn first_setup_failed(&mut self, failed: SignerError) -> Result<()> {
        if matches!(failed, SignerError::Dispatch(_)) && self.hold_where_set_up_elsewhere().await? {
            return Err(Refusal::FirstEnrollmentHeld.into());
        }
        Err(failed)
    }

    /// [`Signer::keep_first_enrollment_held`], and refuse the call that found it.
    async fn hold_first_enrollment(&mut self) -> Result<()> {
        self.keep_first_enrollment_held().await?;
        Err(Refusal::FirstEnrollmentHeld.into())
    }

    /// Take the first setup's saved step again: any failure leaves it to the next call. A
    /// signed creation is sent again with the same bytes. One the service says it can't apply
    /// any more, or that it can't answer under the observed key because its key changed, has
    /// the account discovered again, once in a call, so no answer keeps this one signing: an
    /// absent account gets a new creation, and one no install has finished setting up is
    /// taken on. Anything else shows the identity set up elsewhere (Dispatch account binding 3).
    async fn finish_first_setup(
        &mut self,
        origin: &str,
        nonce: [u8; 16],
        policy: IdentityPolicy,
        enrollment: Option<SignedDoc>,
    ) -> Result<()> {
        if self.first_enrollment_held() {
            return Err(Refusal::FirstEnrollmentHeld.into());
        }
        if enrollment.is_none() {
            return self.observe_first_account(origin, nonce, policy).await;
        }
        let original = self.pending_first_creation(origin)?;
        let old_key = observed_key(&original)?;
        let error = match Box::pin(self.enroll(&original, old_key)).await {
            Err(SignerError::Dispatch(error)) => error,
            sent => return sent,
        };
        let unchecked = matches!(error, ClientError::BadServiceSignature { .. });
        if !unchecked && !answers_binding(&error, "expired") && !answers_binding(&error, "changed")
        {
            return self.first_setup_failed(error.into()).await;
        }
        let found = match self.discover_account(origin).await {
            Ok(found) => found,
            Err(failed) => return self.first_setup_failed(failed).await,
        };
        let key = found.body().service_key;
        if unchecked && key == old_key {
            return self.first_setup_failed(error.into()).await;
        }
        if found.body().association == AccountAssociation::Absent
            && !self.set_up_at_homeserver().await?
        {
            self.keep_first_enrollment(origin, random_bytes()?, policy, &found)
                .await?;
            let new = self.pending_first_creation(origin)?;
            return Box::pin(self.enroll(&new, key)).await;
        }
        if self
            .take_on_unfinished_setup(origin, policy, &found)
            .await?
        {
            return Ok(());
        }
        self.hold_first_enrollment().await
    }

    /// The signed first creation this install can still continue at the selected service.
    fn pending_first_creation(&self, origin: &str) -> Result<Enrollment> {
        let Some(
            flow @ Flow::Enroll {
                origin: selected, ..
            },
        ) = &self.flow
        else {
            return Err(Refusal::FirstEnrollmentUnavailable.into());
        };
        if origin != selected || !self.state.before_first_version() {
            return Err(Refusal::FirstEnrollmentUnavailable.into());
        }
        flow.first_creation_at(&self.state.identity, origin)?
            .ok_or(Refusal::FirstEnrollmentUnavailable.into())
    }

    /// Whether the Homeserver shows this identity set up by another install, before this one
    /// signed a version: a document that verifies, or a signer backup that opens (Dispatch
    /// account binding 3).
    ///
    /// # Errors
    ///
    /// With neither, a file that can't be read: [`Refusal::UnreadableBackup`], with its
    /// alert, or [`Refusal::HomeserverCopyUnreadable`]. It may be another install's, so
    /// nothing is signed over it, and [`Signer::resume`] goes on once it is gone or readable
    /// again. [`Refusal::WrittenByLaterVersion`] for a backup of a later version. Otherwise the
    /// Homeserver's error, the vault's or the store's.
    async fn set_up_at_homeserver(&mut self) -> Result<bool> {
        let shown = self.shown_at_homeserver().await;
        if shown == Err(Refusal::UnreadableBackup.into()) {
            self.unreadable_before_mark().await?;
        }
        shown
    }

    /// What [`Signer::set_up_at_homeserver`] answers, with nothing written.
    async fn shown_at_homeserver(&self) -> Result<bool> {
        let document = self
            .env
            .homeserver
            .get(IDENTITY_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        if document.as_deref().is_some_and(|bytes| {
            serde_json::from_slice::<SignedDoc>(bytes)
                .is_ok_and(|signed| IdentityDoc::verify(&signed, &self.state.identity).is_ok())
        }) {
            return Ok(true);
        }
        let backup = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        if let Some(bytes) = backup {
            if self.open_backup(&bytes)?.is_some() {
                return Ok(true);
            }
            return Err(Refusal::UnreadableBackup.into());
        }
        if document.is_some() {
            return Err(Refusal::HomeserverCopyUnreadable.into());
        }
        Ok(false)
    }

    /// What the service at `origin` shows of this identity's account, under the key it
    /// answers with now (Dispatch account binding 2).
    async fn discover_account(&self, origin: &str) -> Result<AccountObservation> {
        let target = Target {
            origin,
            pinned: None,
            created: None,
            identity: self.state.identity,
        };
        Ok(
            RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .observe_account()
                .await?,
        )
    }

    /// Discover the account before anything is signed. An absent one has the original
    /// authenticated observation and complete signed creation retained before its first
    /// enrollment send, and one no install has finished setting up is taken on. Any other is
    /// retained for the user to restore from (Dispatch account binding 2-3).
    async fn observe_first_account(
        &mut self,
        origin: &str,
        nonce: [u8; 16],
        policy: IdentityPolicy,
    ) -> Result<()> {
        let found = match self.discover_account(origin).await {
            Ok(found) => found,
            Err(failed) => return self.first_setup_failed(failed).await,
        };
        if found.body().association == AccountAssociation::Absent {
            // The first version's backup would replace the one there.
            if self.set_up_at_homeserver().await? {
                return self.hold_first_enrollment().await;
            }
            return self
                .keep_first_enrollment(origin, nonce, policy, &found)
                .await;
        }
        if self
            .take_on_unfinished_setup(origin, policy, &found)
            .await?
        {
            return Ok(());
        }
        let flow = Flow::FirstAccountPresent {
            origin: origin.to_owned(),
            observation: found.carried().clone(),
        };
        self.commit(self.state.clone(), Some(flow)).await
    }

    /// Take on the account `found` shows when no install has finished setting it up: the
    /// service still waits for its first version, and the Homeserver holds neither a document
    /// nor a backup. Returns whether it did. This install's first version is then the next
    /// step. The install that created the account may still deliver its own: the service
    /// takes one of them, and the other install ends as managed by the winner (Dispatch
    /// account binding 3, wire 3.3).
    ///
    /// The enrollment creates nothing and changes nothing at such an account but the key it is
    /// answered with after a service key change, so it isn't kept before it is sent: until
    /// its answer is, the next call starts here again.
    ///
    /// # Errors
    ///
    /// A failed read, or one the service's keys didn't sign, which shows nothing about the
    /// account, and those of [`Signer::set_up_at_homeserver`] and
    /// [`Signer::sign_first_version`].
    async fn take_on_unfinished_setup(
        &mut self,
        origin: &str,
        policy: IdentityPolicy,
        found: &AccountObservation,
    ) -> Result<bool> {
        let account = found.body();
        let (AccountAssociation::Account, Some(created)) = (account.association, account.created)
        else {
            return Ok(false);
        };
        let target = Target {
            origin,
            pinned: Some(account.service_key),
            created: Some(created),
            identity: self.state.identity,
        };
        let client = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?;
        // What the Homeserver shows decides without the account's answer, whatever that was.
        let waits = waits_for_a_first_version(&client).await;
        if matches!(waits, Ok(false)) || self.set_up_at_homeserver().await? {
            return Ok(false);
        }
        // After a service key change an account is answered under the key its document names,
        // and one that has none under the earlier key until an enrollment moves it to the key
        // discovery showed (Dispatch wire 3.7, 7.3 Table 3). So an answer that key didn't sign
        // shows nothing by itself: the account is finished where the service holds a document
        // of it. The public read may come from a cache, and one made before this account was
        // created is about an earlier account of the identity (Dispatch wire 7.1).
        let unsigned = waits.as_ref().is_err_and(is_unsigned);
        if !unsigned {
            waits?;
        } else if client
            .public_identity_unpinned()
            .await
            .is_ok_and(|public| public.server_time_ms() >= created)
        {
            return Ok(false);
        }
        let intent = EnrollmentIntent::Existing { created };
        let enrollment = self.sign_first_enrollment(origin, random_bytes()?, policy, intent)?;
        let answer = Box::pin(client.enroll(&enrollment)).await?;
        check_discovered_key(&answer, account.service_key)?;
        // Read again, an account that waits for its first version now answers under that key.
        if unsigned && !waits_for_a_first_version(&client).await? {
            return Ok(false);
        }
        self.sign_first_version(&enrollment, answer).await?;
        Ok(true)
    }

    async fn keep_first_enrollment(
        &mut self,
        origin: &str,
        nonce: [u8; 16],
        policy: IdentityPolicy,
        observation: &AccountObservation,
    ) -> Result<()> {
        let intent = EnrollmentIntent::Create {
            observation: observation.carried().clone(),
        };
        let enrollment = self.sign_first_enrollment(origin, nonce, policy, intent)?;
        let flow = Flow::Enroll {
            origin: origin.to_owned(),
            nonce,
            policy,
            enrollment: Some(enrollment.signed().clone()),
        };
        self.commit(self.state.clone(), Some(flow)).await
    }

    fn sign_first_enrollment(
        &self,
        origin: &str,
        nonce: [u8; 16],
        policy: IdentityPolicy,
        intent: EnrollmentIntent,
    ) -> Result<Enrollment> {
        let key = self.signing_key()?;
        Ok(Enrollment::sign(
            &key,
            EnrollmentBody {
                identity: self.state.identity,
                origin: origin.to_owned(),
                nonce,
                intent,
                policy,
                identity_doc: None,
                revoked_apps: None,
            },
        )?)
    }

    /// Send the signed first creation to the Dispatch, whose observed key is `service_key`,
    /// then sign the first version (Dispatch spec 4.3 steps 1 and 2, Dispatch wire 3.7).
    async fn enroll(&mut self, creation: &Enrollment, service_key: [u8; 32]) -> Result<()> {
        let target = Target {
            origin: &creation.body().origin,
            pinned: Some(service_key),
            created: None,
            identity: self.state.identity,
        };
        let answer = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .enroll(creation)
            .await?;
        self.sign_first_version(creation, answer).await
    }

    /// Sign the first `identity.json`, naming the account `answer` gives (Dispatch spec 4.3
    /// step 3). At an account another install created, its delivery races the other install's,
    /// so its backup is owed until it has won (Dispatch wire 3.13 "When it is written").
    async fn sign_first_version(
        &mut self,
        enrollment: &Enrollment,
        answer: EnrollmentAnswer,
    ) -> Result<()> {
        let EnrollmentBody {
            origin,
            policy,
            intent,
            ..
        } = enrollment.body();
        let key = self.signing_key()?;
        let body = IdentityBody::first(
            self.state.identity,
            self.state.install,
            Inbox::new(origin, answer.service_key),
            *policy,
        );
        let doc = IdentityDoc::sign(&key, body)?;
        let races = matches!(intent, EnrollmentIntent::Existing { .. });
        let mut state = self.state.clone();
        let account = Service {
            origin: origin.clone(),
            service_key: answer.service_key,
            limits: answer.limits,
            created: answer.created,
        };
        state.service = Some(account.clone());
        state.signed_through = state.signed_through.max(doc.version());
        state.backup_owed = races;
        let flow = Flow::Deliver {
            account,
            doc: doc.signed().clone(),
            prev: None,
            backup: None,
            step: if races {
                DeliverStep::BackupWritten
            } else {
                DeliverStep::Signed
            },
        };
        self.commit(state, Some(flow)).await
    }

    /// Check the backup the Homeserver holds, then write the one holding the new version
    /// (Dispatch wire 3.13 "When it is written", "Another install's backup").
    ///
    /// A backup that names another install at or past the high-water mark stops the signer
    /// without writing, unless it builds on what the mark built on: a losing delivery's, which
    /// is written over. So does a backup that doesn't open, or none where this signer has
    /// written one, unless the Dispatch still holds the newest version this signer delivered:
    /// then no other install has taken over, since one that takes over delivers before it
    /// writes its backup, and the signer writes its own with an alert.
    async fn write_backup(
        &mut self,
        account: Service,
        doc: &SignedDoc,
        prev: Option<[u8; 32]>,
        backup: Option<SignerBackup>,
    ) -> Result<()> {
        Box::pin(self.write_backup_steps(account, doc, prev, backup)).await
    }

    /// The steps of [`Signer::write_backup`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn write_backup_steps(
        &mut self,
        account: Service,
        doc: &SignedDoc,
        prev: Option<[u8; 32]>,
        backup: Option<SignerBackup>,
    ) -> Result<()> {
        self.check_named()?;
        if backup.is_none() {
            // Sealed once and kept, so a retry writes the same bytes. Sealed and committed
            // before the check, so only the check's read comes before the write.
            let backup = self.seal_backup(&self.state, doc, prev, &account)?;
            let flow = Flow::Deliver {
                account: account.clone(),
                doc: doc.clone(),
                prev,
                backup: Some(backup),
                step: DeliverStep::Signed,
            };
            self.commit(self.state.clone(), Some(flow)).await?;
        }
        let (raised, kept) = self.check_backup_write().await?;
        let Some(Flow::Deliver {
            backup: Some(mut backup),
            ..
        }) = self.flow.clone()
        else {
            return Err(RecordsFault::Damaged("pending delivery without its backup").into());
        };
        // The records may hold a removal this backup was sealed without: one the check just
        // kept from the backup written over, or one any commit since then took, such as a
        // revocation asked for while the write kept failing. It is sealed again from them, and
        // kept, before the write, so a retry writes the same bytes (Dispatch wire 3.13). This
        // is the one place a delivery's backup is sealed again.
        if !self.backs_up_every_removal(&backup)? {
            backup = self.seal_backup(&self.state, doc, prev, &account)?;
            let flow = Flow::Deliver {
                account: account.clone(),
                doc: doc.clone(),
                prev,
                backup: Some(backup.clone()),
                step: DeliverStep::Signed,
            };
            self.commit(self.state.clone(), Some(flow)).await?;
        }
        let holds = self.removals_sealed_in(&backup)?;
        let bytes = serde_json::to_vec(&backup).map_err(|_| RecordsFault::Encode)?;
        let mut state = self.state.clone();
        if let Some(alert) = raised {
            state.alert(alert);
        }
        self.put_backup(bytes, kept)
            .await
            .map_err(SignerError::Homeserver)?;
        // A newer backup replaces one a restore owed.
        state.backup_owed = false;
        state.key_loss = None;
        state.backed_up = holds;
        state.alerts.retain(|a| *a != Alert::BackupNotWritten);
        let flow = Flow::Deliver {
            account,
            doc: doc.clone(),
            prev,
            backup: Some(backup),
            step: DeliverStep::BackupWritten,
        };
        self.commit(state, Some(flow)).await
    }

    /// The checks before any write of this install's backup, over the one the Homeserver
    /// holds (Dispatch wire 3.13 "When it is written", "Another install's backup"): this
    /// install is named, and the backup there names neither another install that took over,
    /// at or past the high-water mark, nor a newer version of this install's own
    /// ([`Signer::judge_backup`]). Another install's backup that builds on what the mark built
    /// on and isn't the mark itself is a losing delivery's, whatever its version, and is
    /// written over.
    /// Another install's that passes, this install's own of a generation before the mark's, one
    /// that doesn't open, or none where this signer has written one, is written over only while
    /// the Dispatch still holds the newest version this signer delivered: then no other install
    /// has taken over, since one that takes over delivers before it writes its backup, and no
    /// earlier account or version is back at the service, where another install may sign and
    /// a backup above the service's copy stops a recovery with the key alone. Only a
    /// hand-over's take-over writes over the backup of the version handed over without asking.
    /// Returns the alert the write raises, if any, and the proof the write takes: a backup there
    /// that opens and passes is a verified copy, and its removals, its revoked App IDs and
    /// picked times included, are kept in the records first (Dispatch spec 12.8).
    ///
    /// The Homeserver has no conditional write, so a backup written between this read and
    /// the write can't be told apart: the check narrows the race to that window.
    async fn check_backup_write(&mut self) -> Result<(Option<Alert>, restore::Kept)> {
        Box::pin(self.check_backup_write_steps()).await
    }

    /// The steps of [`Signer::check_backup_write`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn check_backup_write_steps(&mut self) -> Result<(Option<Alert>, restore::Kept)> {
        loop {
            self.check_named()?;
            let (raised, found) = self.judge_backup_write().await?;
            let mut copies = restore::VerifiedCopies::of(None);
            if let Some(found) = found {
                copies = copies.and_backup(found);
            }
            // Read again once a revocation that backup showed was sent, so nothing but this
            // read comes before the write. Each turn sends one the records didn't hold.
            if let Some(kept) = self.keep_verified(copies).await? {
                return Ok((raised, kept));
            }
        }
    }

    /// The judging of [`Signer::check_backup_write`]: the alert the write raises, if any, and
    /// the backup there when it opened and passed.
    async fn judge_backup_write(&mut self) -> Result<(Option<Alert>, Option<BackupView>)> {
        let found = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        match found {
            Some(bytes) => match self.open_backup(&bytes)? {
                Some(found) => {
                    self.judge_backup(&found).await?;
                    // The backup alone doesn't show that the service still serves the mark: one
                    // with an earlier account or version back may serve the install that wrote
                    // it. A recovery can't ask the lost service. The backup of the very version
                    // handed over isn't of an install that signs: its signer writes none until
                    // an abort or a take-back, whose backups are judged above, and it keeps its
                    // key until it sees this one (Dispatch wire 3.12).
                    // This install's own may be of a generation it declared lost since, which
                    // the service may have back: a recovery with the key there needs that
                    // backup, or none. The generation tells it, not the account, which the
                    // service can keep over such a loss.
                    let newest = self.state.newest.as_ref();
                    let handed_over = self.state.handover_outcome
                        && newest.and_then(|n| n.prev) == Some(found.identity_doc.hash());
                    let lost_generation = (self.state.newest_doc()?)
                        .is_some_and(|mark| found.identity_doc.generation() < mark.generation());
                    if (found.identity_doc.body().signer != self.state.install || lost_generation)
                        && !self.state.recovering
                        && !handed_over
                    {
                        self.dispatch_at_mark().await?;
                    }
                    Ok((None, Some(found)))
                }
                None if self.state.newest.is_none() => {
                    // No mark yet, so no copy of the Dispatch to judge: a staged account shows
                    // none. The backup may be another install's, so nothing is written.
                    self.unreadable_before_mark().await.map(|()| (None, None))
                }
                // A recovery can't ask the lost service whether another install took over:
                // the Homeserver's copy is asked instead (Dispatch spec 12.6 step 1).
                None if self.state.recovering => self
                    .homeserver_agrees()
                    .await
                    .map(|()| (Some(Alert::BackupUnreadable), None)),
                None => {
                    self.dispatch_at_mark().await?;
                    Ok((Some(Alert::BackupUnreadable), None))
                }
            },
            None if self.state.recovering => self
                .homeserver_agrees()
                .await
                .map(|()| (Some(Alert::BackupMissing), None)),
            None if self.state.newest.is_some() => {
                self.dispatch_at_mark().await?;
                // The backup of a first version that raced another install's is written only
                // now: none was there to go missing.
                let first = self.state.backup_owed
                    && self.state.newest_doc()?.is_some_and(|mark| {
                        mark.version() == 1 && mark.body().signer == self.state.install
                    });
                Ok(((!first).then_some(Alert::BackupMissing), None))
            }
            None => Ok((None, None)),
        }
    }

    /// While a recovery is in flight, the check a missing or unreadable backup is written over
    /// on: the lost service can't say whether another install took over, so the Homeserver's
    /// `identity.json`, which names the signer (Dispatch spec 4.3), must agree that this install
    /// signs and isn't ahead of its records. A copy that is missing or doesn't verify agrees
    /// only when the declaration waived it: the records explained it, or the user confirmed
    /// them (Dispatch spec 12.6 step 1).
    async fn homeserver_agrees(&mut self) -> Result<()> {
        let held = self
            .env
            .homeserver
            .get(IDENTITY_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        let waived = self.state.homeserver_copy_waived;
        let Some(bytes) = held else {
            return if waived {
                Ok(())
            } else {
                Err(Refusal::HomeserverCopyMissing.into())
            };
        };
        let copy = serde_json::from_slice::<SignedDoc>(&bytes)
            .ok()
            .and_then(|signed| IdentityDoc::verify(&signed, &self.state.identity).ok());
        let Some(copy) = copy else {
            return if waived {
                Ok(())
            } else {
                Err(Refusal::HomeserverCopyUnreadable.into())
            };
        };
        let signer = copy.body().signer;
        let mark = self.high_water()?.map_or(0, |h| h.version);
        // Another install's copy below the mark is one this install signed over already.
        if signer != self.state.install && copy.version() >= mark {
            return self.managed_by(signer).await;
        }
        if signer == self.state.install && copy.version() > self.state.signed_through {
            return self
                .records_behind(Source::Homeserver, copy.version(), copy.generation())
                .await;
        }
        Ok(())
    }

    /// A backup this install can't open, found before its first version was delivered: keep
    /// the flow, so [`Signer::resume`] goes on once the backup is dealt with, and tell the
    /// user (Dispatch wire 3.13).
    async fn unreadable_before_mark(&mut self) -> Result<()> {
        let mut state = self.state.clone();
        state.alert(Alert::UnreadableBackupBeforeEnrollment);
        self.commit(state, self.flow.clone()).await?;
        Err(Refusal::UnreadableBackup.into())
    }

    /// Check that the Dispatch still holds the newest version this signer delivered (`GET
    /// /apps` `identity`, Dispatch wire 7.4.12). Any other copy stops the flow, as
    /// [`Signer::judge_copy`] says. Returns the answer, with the device clock when it came.
    async fn dispatch_at_mark(&mut self) -> Result<DispatchRead> {
        Box::pin(self.dispatch_at_mark_steps()).await
    }

    /// The steps of [`Signer::dispatch_at_mark`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn dispatch_at_mark_steps(&mut self) -> Result<DispatchRead> {
        let read = self.read_apps().await?;
        self.confirm_copy(read.answer.identity.as_ref()).await?;
        Ok(read)
    }

    /// `GET /apps` (Dispatch wire 7.4.12), for a check of the Dispatch's copy: the answer, with the
    /// device clock when it came. A `404` the pinned key didn't sign, with no erasure of this
    /// install's in progress, raises [`Alert::AccountNotHosted`] and is returned as the error
    /// it is; the next answer the pinned key signs clears it, an error included. The signed
    /// `404` of an identity the service doesn't host, with no erasure of this install's in
    /// progress, is the service's word that it holds no account: it raises
    /// [`Alert::ServiceHoldsNoAccount`], which any other answer the pinned key signs clears
    /// (Dispatch wire 7.3 step 2, 7.4.16). Neither is raised once the account is erased. A
    /// creation conflict clears neither: it shows another account hosted, not this one.
    /// Nothing else changes: a `404` with no request in doubt is never an erasure (Dispatch
    /// wire 7.4.16).
    pub(crate) async fn read_apps(&mut self) -> Result<DispatchRead> {
        Box::pin(self.read_apps_steps()).await
    }

    /// The steps of [`Signer::read_apps`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn read_apps_steps(&mut self) -> Result<DispatchRead> {
        let read = self.service_client()?.apps_with_head().await;
        // The device clock when the answer came, before the alert's commit below, so a step
        // judging the clock against the answer's time isn't off by that commit.
        let device_ms = self.env.clock.now_ms();
        // An erasure in progress judges the `404` itself (Dispatch wire 7.4.16).
        let erasing = matches!(self.flow, Some(Flow::Erase { .. }));
        let judged = !erasing && !self.state.erased;
        // Any answer the pinned key signs, an error included, shows the Dispatch answering for
        // the account under that key: it clears the alert for an unsigned `404`, and ends an
        // erasure's wait for one to hold, here where it arrives, whatever the step that read
        // it does next (Dispatch wire 7.3 step 2, 7.4.16).
        let signed = matches!(
            &read,
            Ok(_)
                | Err(ClientError::Dispatch { .. }
                    | ClientError::UnknownCode { .. }
                    | ClientError::InvalidResponse(_))
        );
        // The signed `404` of an identity the service doesn't host is its word that it holds
        // no account, never an answer that shows one hosted (Dispatch wire 7.3 step 2, 7.4.16).
        let not_held = read.as_ref().err().is_some_and(ClientError::is_not_hosted);
        let unsigned_404 = matches!(&read, Err(ClientError::BadServiceSignature { status: 404 }));
        // Nor is a creation conflict: the account it shows is another one (Dispatch wire 7.1).
        let conflict = read
            .as_ref()
            .err()
            .is_some_and(ClientError::is_creation_conflict);
        let mut state = self.state.clone();
        if signed && !conflict {
            state
                .alerts
                .retain(|alert| *alert != Alert::AccountNotHosted);
        }
        if signed && !conflict && !not_held {
            state
                .alerts
                .retain(|alert| *alert != Alert::ServiceHoldsNoAccount);
        }
        if judged && unsigned_404 {
            state.alert(Alert::AccountNotHosted);
        }
        if judged && not_held {
            state.alert(Alert::ServiceHoldsNoAccount);
        }
        // Whether the end of a staged admission is owed is the Dispatch's to say (Dispatch wire
        // 7.4.12 `recovery`), so a restore or a take-over finds it too: owed while the wait is
        // staged and no listed app could end it, or the user asked; never once it ended or
        // without a recovery (Dispatch spec 12.6 step 2).
        if let Ok((answer, _)) = &read {
            match &answer.recovery {
                Some(recovery) if recovery.admission_staged => {
                    if let Some(newest) = state.newest_doc()?
                        && !self.listed_may_manage_lists(&newest)?
                    {
                        state.admission_owed = true;
                    }
                }
                _ => state.admission_settled(),
            }
        }
        // What the service answered for a revocation holds only while it shows it: an answer
        // that shows the app served again clears it here, whatever step read it, before that
        // step selects a removal or delivers one (Dispatch spec 12.2). The lost service a
        // recovery reads is no service a revocation goes to (Dispatch spec 12.6 step 1).
        if let Ok((answer, _)) = &read
            && !state.recovering
        {
            let newest = state.newest_doc()?;
            let held = answer
                .identity
                .as_ref()
                .and_then(|copy| IdentityDoc::verify(copy, &state.identity).ok());
            let listing: Vec<&IdentityDoc> = newest.iter().chain(held.iter()).collect();
            revocation::owe_again_where_served(&mut state, &answer.apps, &listing);
        }
        let mut flow = self.flow.clone();
        if signed && let Some(Flow::Erase { first_404_ms, .. }) = flow.as_mut() {
            *first_404_ms = None;
        }
        if state != self.state || flow != self.flow {
            self.commit(state, flow).await?;
        }
        let (answer, head) = self.answered(read).await??;
        Ok(DispatchRead {
            answer,
            head_generation: head.filter(|head| head.seq > 0).map(|head| head.generation),
            device_ms,
        })
    }

    /// `answer`, what the service answered to a request under the account these records name.
    /// The answer to every request a signer's own steps send goes through here before the step
    /// looks at it: a creation conflict is about that account and says nothing of what was
    /// asked, so it ends the step as [`Signer::judged`] says, and none takes it as a refusal.
    /// A caller that goes on past a failed step still returns it
    /// ([`SignerError::is_creation_conflict`]). Only an erasure's answer is recorded first. A
    /// restore, a recovery with the key alone and a take-over received read the account they
    /// go to with checks of their own.
    pub(super) async fn answered<T>(
        &mut self,
        answer: std::result::Result<T, ClientError>,
    ) -> Result<std::result::Result<T, ClientError>> {
        match answer {
            Err(error) if error.is_creation_conflict() => Err(self.judged(error).await),
            answer => Ok(answer),
        }
    }

    /// What a step returns for `error`, the answer it got from the service. A creation
    /// conflict says that the service holds another account than these records name, as after
    /// another install set the identity up there again. That is the service's word alone, so
    /// what the identity key signed on the Homeserver decides ([`Signer::judge_signed_copies`]):
    /// a copy that shows another install as the signer, or a newer version of this install's
    /// own, stops this one as it does anywhere else. Where none does, or the Homeserver can't
    /// be read, the conflict is the error and nothing changes (Dispatch spec 12.8). A hand-over
    /// in progress judges its copies itself, and so does a restore that comes next.
    pub(super) async fn judged(&mut self, error: ClientError) -> SignerError {
        if !error.is_creation_conflict() || self.state.handing_over.is_some() || self.restores_next
        {
            return error.into();
        }
        match Box::pin(self.judge_signed_copies()).await {
            Ok(()) | Err(SignerError::Homeserver(_)) => error.into(),
            Err(stopped) => {
                self.conflict_judged = true;
                stopped
            }
        }
    }

    /// Whether `error`, of a step of the call in progress, ends the call where another step's
    /// failure holds back no other: the step met a creation conflict, also where a copy then
    /// gave the error ([`Signer::judged`]), or found another install named. Each is about the
    /// account every step asks for, so none is asked for past it (Dispatch spec 4.3, 12.8). A
    /// call that asks this clears `conflict_judged` as it begins.
    pub(super) fn ends_the_call(&self, error: &SignerError) -> bool {
        self.conflict_judged
            || error.is_creation_conflict()
            || matches!(error, SignerError::NotNamed { .. })
    }

    /// Judge the signer backup and a newer `identity.json` on the Homeserver, asking the
    /// service nothing. The backup comes first: it names the account it is of, which tells
    /// another account's version from one of these records' own whatever its number.
    async fn judge_signed_copies(&mut self) -> Result<()> {
        let backup = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        let found = backup.map(|bytes| self.open_backup(&bytes)).transpose()?;
        if let Some(found) = found.flatten()
            && !self.restored_from(&found.identity_doc)?
        {
            self.judge_backup(&found).await?;
        }
        let copy = self.published_identity().await?;
        if let Some(mark) = self.state.newest_doc()? {
            let newer = copy.filter(|copy| copy.version() > mark.version());
            self.judge_homeserver_copy(&mark, newer).await?;
        } else if let Some(copy) = copy.filter(|copy| {
            // Before this install's first delivery there is no mark: as for a backup, any
            // other install's version counts, and one of its own above what it signed.
            copy.body().signer != self.state.install || copy.version() > self.state.signed_through
        }) {
            self.adopt(copy, Source::Homeserver).await?;
        }
        Ok(())
    }

    /// Judge the Dispatch's copy of `identity.json`, `held` as `GET /apps` gave it, against the
    /// mark: its own version goes on; a newer one is adopted and an older one, none or another
    /// body at the mark raises the alarm, and either stops the flow (Dispatch spec 4.3).
    pub(crate) async fn confirm_copy(
        &mut self,
        held: Option<&pubky_dispatch_core::sig::SignedDoc>,
    ) -> Result<()> {
        let copy = match held {
            Some(signed) => Some(IdentityDoc::verify(signed, &self.state.identity)?),
            None => None,
        };
        match self.judge_copy(copy.as_ref())? {
            Ok(Verdict::AtMark) => {
                // The Dispatch's own copy, authenticated with its pinned key and verified for
                // the identity, is the mark's document: it confirms the Dispatch as a delivery
                // does, once no alarm's alert is held (Dispatch spec 4.3). It shows that the
                // Dispatch holds the mark, so a revocation the mark carries out is done (Dispatch
                // spec 12.2).
                let mark = self.state.newest_doc()?.map(|doc| doc.hash());
                let Some(copy) = copy.filter(|c| Some(c.hash()) == mark) else {
                    return Ok(());
                };
                let mut state = self.state.clone();
                state.revocations_done_in(&copy);
                if state.dispatch_unconfirmed && gate::held_alarm(&state).is_none() {
                    state.dispatch_unconfirmed = false;
                }
                if state != self.state {
                    self.commit(state, self.flow.clone()).await?;
                }
                Ok(())
            }
            Ok(Verdict::Newer) => match copy {
                Some(copy) => self.adopt(copy, Source::Dispatch).await,
                None => Ok(()),
            },
            Err(alert) => {
                let shown = restore::VerifiedCopies::of(copy);
                Err(self.alarm(self.state.clone(), alert, shown).await?)
            }
        }
    }

    /// Check that this install still signs before a write at the Dispatch: it is named, the
    /// Dispatch's copy is its mark, and the backup on the Homeserver names neither another
    /// install that took over nor a newer version of this install's own (Dispatch spec 4.3,
    /// 12.8; Dispatch wire 3.13). Returns the Dispatch's answer that showed its copy.
    pub(crate) async fn ensure_signer(&mut self) -> Result<DispatchRead> {
        Box::pin(self.ensure_signer_steps()).await
    }

    /// The steps of [`Signer::ensure_signer`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn ensure_signer_steps(&mut self) -> Result<DispatchRead> {
        self.check_named()?;
        let read = self.dispatch_at_mark().await?;
        self.check_backup_copy().await?;
        Ok(read)
    }

    /// Read the signer backup on the Homeserver and stop at one that shows another install
    /// took over, or a newer version of this install's own ([`Signer::judge_backup`]). Read
    /// for the delivery of the version a restore owes, or of the one a step that makes room
    /// signed in its place ([`gate::owed_version_refusal`]), or while a recovery is declared,
    /// the backup is read as before that version ([`Signer::backup_read_before_signing`]); for
    /// every other step, as on any day.
    pub(crate) async fn check_backup_copy(&mut self) -> Result<()> {
        if let Some(copies) = self.read_backup_copy().await? {
            self.keep_verified(copies).await?;
        }
        Ok(())
    }

    /// [`Signer::check_backup_copy`], returning what is to be kept from the backup read
    /// rather than committing it.
    async fn read_backup_copy(&mut self) -> Result<Option<restore::VerifiedCopies>> {
        let found = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        // A backup that doesn't open, or none, is the backup write's to judge.
        if let Some(found) = found.and_then(|bytes| self.open_backup(&bytes).transpose()) {
            // A flow while that version is owed is its delivery, or that of the version a
            // step that makes room signed in its place: nothing else starts one meanwhile. A
            // recovery declared, again or not, hasn't signed this install's version either: a
            // backup of the same version can still hold a revocation or an earlier time, which
            // its next declaration and its backup keep (Dispatch spec 12.6 step 1, 12.8).
            let owed_delivery =
                gate::owed_version_refusal(&self.state).is_some() && self.flow.is_some();
            if owed_delivery || self.state.recovering {
                return self.backup_read_kept(found?).await;
            }
            self.judge_backup(&found?).await?;
        }
        Ok(None)
    }

    /// The records a backup holds, opened with the identity key; `None` for one that doesn't
    /// read, open or verify.
    fn open_backup(&self, bytes: &[u8]) -> Result<Option<BackupView>> {
        let Ok(backup) = serde_json::from_slice::<SignerBackup>(bytes) else {
            return Ok(None);
        };
        let opened = self.keyring.open_backup(&backup)?;
        Ok(opened.map(|view| BackupView {
            file: Some(hash(bytes)),
            ..view
        }))
    }

    /// Whether `backup`, sealed but not yet written, holds every removal the records hold
    /// ([`BackupView::holds_removals_of`]). Asked right before every backup write: the
    /// records may have taken one since the backup was sealed (Dispatch wire 3.13).
    fn backs_up_every_removal(&self, backup: &SignerBackup) -> Result<bool> {
        Ok(self
            .keyring
            .open_backup(backup)?
            .is_some_and(|sealed| sealed.holds_removals_of(&self.state)))
    }

    /// The removals `backup`, sealed and about to be written, holds: what the records keep of
    /// it once it is written ([`SignerState::backed_up`]).
    fn removals_sealed_in(&self, backup: &SignerBackup) -> Result<BackedUp> {
        Ok(self
            .keyring
            .open_backup(backup)?
            .map(|sealed| BackedUp::of(&sealed))
            .unwrap_or_default())
    }

    /// Seal the records `state` holds, with `doc`, to the backup key (Dispatch wire 3.13). It holds
    /// no identity secret (Dispatch spec 12.8).
    fn seal_backup(
        &self,
        state: &SignerState,
        doc: &SignedDoc,
        prev: Option<[u8; 32]>,
        account: &Service,
    ) -> Result<SignerBackup> {
        let identity = state.identity;
        let doc = state::stored_identity(doc, &identity)?;
        let issued = state
            .certs
            .iter()
            .map(|cert| AppCert::verify(cert, &identity).map_err(SignerError::StoredData))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        account.check_document(&doc)?;
        let limits = account.limits;
        // Sealing signs the backup, so it takes the gated key: a recovery's, while one is
        // delivered (Dispatch spec 12.6 step 1).
        let key = if state.recovering {
            gate::recovery_key(&self.keyring, state, &self.store)?
        } else if state.handover_outcome && state.backup_owed {
            gate::owed_backup_key(&self.keyring, state, &self.store)?
        } else {
            self.signing_key()?
        };
        // The removals a recovery holds apart are revoked in its backups too, which may be
        // their only other copy (Dispatch spec 12.8).
        let revoked: Vec<[u8; 16]> = state.revoked().copied().collect();
        let picked = state.picked_distrust(&doc);
        Ok(key.seal_backup(
            doc,
            account.created,
            &revoked,
            &issued,
            limits,
            &state.bundle_parts,
            &state.clients,
            prev,
            &picked,
        )?)
    }

    /// Deliver the new version (Dispatch wire 7.4.2) and take the answer.
    async fn deliver(
        &mut self,
        account: Service,
        doc: SignedDoc,
        prev: Option<[u8; 32]>,
    ) -> Result<()> {
        Box::pin(self.deliver_steps(account, doc, prev)).await
    }

    /// The steps of [`Signer::deliver`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn deliver_steps(
        &mut self,
        account: Service,
        doc: SignedDoc,
        prev: Option<[u8; 32]>,
    ) -> Result<()> {
        self.check_named()?;
        self.revoke_before_removing(&doc).await?;
        let delivery = IdentityDelivery {
            identity: doc.clone(),
            prev,
        };
        let answer = self.account_client(&account)?.put_identity(&delivery).await;
        match self.answered(answer).await? {
            Ok(answer) => {
                let delivered_at = answer
                    .proofs
                    .first()
                    .and_then(|proof| proof.body().chain.open().ok())
                    .map(|envelope| envelope.server_time);
                self.delivered(account, doc, prev, delivered_at).await
            }
            Err(ClientError::Dispatch {
                code: ErrorCode::StaleIdentity,
                current,
                ..
            }) => self.stale(account, &current, doc, prev).await,
            // The key the lost generation served with is pinned in place, and an answer other
            // than a `200` it didn't sign may be the service's under the key the version names:
            // that version was taken, by this install or another, or the account is one the
            // enrollment made, so the lost generation is served no more (Dispatch wire 7.4.2).
            // One read under that key tells: an answer it signs ends the earlier key's pin, and
            // the delivery is sent again under it. Nothing else is taken from that read, and
            // once the pin is gone this read isn't made again.
            Err(error @ ClientError::BadServiceSignature { status })
                if status != 200 && self.pins_the_lost_generations_key()? =>
            {
                if self.version_key_signs().await? {
                    let mut state = self.state.clone();
                    state.recovery_serving = None;
                    return self.commit(state, self.flow.clone()).await;
                }
                // Not the version's key either: it may still be the key an earlier
                // declaration's enrollment answered here, as below. The service refuses a
                // version of this recovery sent after it took an earlier one with `409`,
                // `stale_identity` or `conflict`, and the read is made whatever the refusal.
                // So one failed delivery reads `GET /apps` at most 1 + R times after its send:
                // once under the version's key, once under each of the R keys earlier
                // declarations' enrollments answered at this service.
                if self.taken_under_a_remembered_key().await? {
                    return Ok(());
                }
                Err(error.into())
            }
            // A refusal the pinned key didn't sign, while recovering at a service an earlier
            // declaration enrolled at: one that took that version answers under the key it
            // serves, so it is read under that key (Dispatch wire 3.7, 7.4.2).
            Err(error @ ClientError::BadServiceSignature { status: 409 })
                if self.state.recovering =>
            {
                if self.taken_under_a_remembered_key().await? {
                    return Ok(());
                }
                Err(error.into())
            }
            // An answer nobody signed shows nothing of the delivery: it is asked for again. But
            // an install that finished the first setup under a key the service changed to, or
            // went on to another service since, leaves this one no answer it can check, ever.
            // What that install published, signed by the identity key, shows it (Dispatch
            // account binding 3).
            Err(error @ ClientError::BadServiceSignature { .. }) => {
                let published = match self.undelivered_first_version(&doc)? {
                    Some(first) => self
                        .published_identity()
                        .await?
                        .filter(|copy| finished_out_of_reach(&first, copy)),
                    None => None,
                };
                match published {
                    Some(copy) => self.adopt(copy, Source::Homeserver).await,
                    None => Err(error.into()),
                }
            }
            Err(error) if delivery_refused_for_good(&error) => {
                // A definite refusal: the same bytes would be refused again. The version stays
                // spent (`signed_through`). A renewal it carried didn't happen, and the user is
                // told in the same commit.
                //
                // Ending what is owed on this install's own version needs the version in
                // force, which this answer doesn't show. The Dispatch's copy confirms it first,
                // the flow still in place, so the debt and the flow end in one commit: a read
                // that fails, or a stop, leaves the delivery to be asked again, and nothing
                // further is signed meanwhile. A copy that doesn't confirm stops there, as it
                // stops every flow (Dispatch wire 3.13).
                let mut unconfirmed = self.state.clone();
                self.own_version_lost(&mut unconfirmed, &doc, false)?;
                let mut ended = self.state.clone();
                self.own_version_lost(&mut ended, &doc, true)?;
                let confirm = unconfirmed.owes_own_version && !ended.owes_own_version;
                if confirm {
                    match self.dispatch_at_mark().await {
                        Ok(read) => {
                            let mark = self.state.newest_doc()?;
                            let at_mark = read
                                .answer
                                .identity
                                .as_ref()
                                .is_some_and(|copy| mark.is_some_and(|m| m.signed() == copy));
                            if !at_mark {
                                return Err(error.into());
                            }
                        }
                        // A failed read keeps the flow. An alarm ends it and tells the refused
                        // renewals itself; an adoption makes another version the newest, against
                        // which this install's renewals mean nothing.
                        Err(read_error) => return Err(read_error),
                    }
                }
                let mut state = self.state.clone();
                self.note_refused_renewals(&mut state, &doc)?;
                let lost = self.own_version_lost(&mut state, &doc, confirm)?;
                self.commit(state, None).await?;
                if let Some(install) = lost {
                    return Err(SignerError::NotNamed { install });
                }
                Err(error.into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Resolve a `BackupWritten` delivery that renews a locally cut-off app before dropping
    /// it: `PUT /identity` may already have landed at the Dispatch with its answer lost
    /// (Dispatch spec 4.3, 12.2).
    ///
    /// - If the Dispatch holds `doc` (compared whole), take it as delivered, like any accepted
    ///   version: it is published and repaired as usual (Dispatch wire 3.3 "Deliver, then
    ///   publish"), and no `RenewalRefused` is raised.
    /// - If the Dispatch holds the previous version (at mark), drop the delivery.
    /// - Any other verified copy is judged by [`Signer::confirm_copy`].
    /// - If `GET /apps` fails or the copy does not verify, keep the flow in place.
    async fn resolve_cut_off_delivery(
        &mut self,
        account: Service,
        doc: SignedDoc,
        prev: Option<[u8; 32]>,
    ) -> Result<()> {
        let read = self.read_apps().await?;
        let held = read.answer.identity;
        if held.as_ref() == Some(&doc) {
            return self.delivered(account, doc, prev, None).await;
        }
        self.confirm_copy(held.as_ref()).await?;
        let mut state = self.state.clone();
        self.note_refused_renewals(&mut state, &doc)?;
        self.commit(state, None).await
    }

    /// The Dispatch took `doc`, built on `prev`, at the service time `delivered_at` when its
    /// answer gave one: it is the mark. An abort that won ends the hand-over (Dispatch wire
    /// 3.12).
    async fn delivered(
        &mut self,
        account: Service,
        doc: SignedDoc,
        prev: Option<[u8; 32]>,
        delivered_at: Option<u64>,
    ) -> Result<()> {
        let mut state = self.state.clone();
        let delivered = IdentityDoc::verify(&doc, &state.identity)?;
        account.check_document(&delivered)?;
        // A recovery's version, the only delivery while one is declared: the new service's
        // account is the one served from here (Dispatch spec 12.6 step 1). Whether the end of
        // its staged admission is owed, the next `GET /apps` says, publication's check first.
        let recovered = state.recovering;
        if recovered {
            Self::recovered_in(&mut state, &delivered);
        } else if self.gives_lists_manage(&delivered)? {
            // After a provider loss, senders wait for an app that kept the lost lists to upload
            // them, and it may be gone for good. The app this version gives `lists.manage`
            // manages the lists from now on. Where no wait is staged, publication's `GET /apps`
            // settles it (Dispatch spec 12.6 step 2).
            state.admission_owed = true;
        }
        // Where a restore's owed version is settled by a win (Dispatch wire 3.13; a refusal for
        // good settles it in `own_version_lost`): a version naming this install that isn't the
        // records' newest has won, the one it signed for it, or an earlier recovery version of its
        // own a service took; or a recovery's version naming this install has won, replayed or not,
        // as its own mid-recovery backup replays. The replay of an ordinary version restored
        // settles nothing, even one naming this install, as an in-place restore of its own backup
        // replays.
        //
        // A replay of its own recovery's version signs nothing more, as where the service held
        // it before the restore ([`Signer::own_recovery_in_force`]).
        let replay = state.newest.as_ref().is_some_and(|n| n.doc == doc);
        if delivered.body().signer == state.install && (!replay || recovered) {
            if replay && state.owes_own_version {
                Self::own_recovery_in_force(&mut state, &delivered);
            } else {
                state.owes_own_version = false;
            }
        }
        if let Some(at) = delivered_at {
            for app in &delivered.body().apps {
                if !state.listed_at.iter().any(|(id, _)| *id == app.app_id) {
                    state.listed_at.push((app.app_id, at));
                }
            }
        }
        let mut abort_won = false;
        if let Some(handing) = state.handing_over.clone() {
            // The abort or the take-back won: the hand-over is over, and this install signs
            // again, so an alert that another install manages the identity no longer holds
            // (Dispatch wire 3.12).
            let take_back = handing.take_back.filter(|t| t.doc == doc);
            if handing.abort == Some(delivered.hash()) {
                abort_won = true;
                state.handover_outcome = true;
                state.publish_after_backup = true;
            }
            if abort_won || take_back.is_some() {
                state.handing_over = None;
                state
                    .alerts
                    .retain(|a| !matches!(a, Alert::ManagedByOtherInstall { .. }));
            }
            if let Some(take_back) = take_back {
                state.alert(Alert::TakenBack {
                    from: take_back.from,
                });
            }
        }
        // A refused renewal is told of until a renewal the user asked for is delivered for
        // the app, or a version removing it: an automatic renewal keeps the scopes the user
        // may have asked to remove (Dispatch spec 3.2).
        {
            let renewed_by_user = std::mem::take(&mut state.user_renewals);
            let before = state.newest_doc()?;
            let asked = state.asked_renewals.clone();
            let certs = self.held_certs()?;
            state.alerts.retain(|alert| match alert {
                Alert::RenewalRefused {
                    app_id, by_user, ..
                } => delivered.listed_cert(app_id).is_some_and(|now| {
                    if !*by_user {
                        // An automatic renewal's: until the app is renewed.
                        return before.as_ref().and_then(|b| b.listed_cert(app_id)) == Some(now);
                    }
                    // The user's: judged from the certificate listed now, whoever renewed it.
                    let Some(asked) = asked.iter().find(|a| a.app_id == *app_id) else {
                        return true;
                    };
                    let met = certs
                        .iter()
                        .find(|cert| cert.hash() == now)
                        .is_some_and(|cert| asked.met_by(cert));
                    // Another renewal the user asks for, delivered, ends one that reduces
                    // nothing: it is the user's newest choice.
                    let superseded =
                        !asked.reduction() && renewed_by_user.contains(&(*app_id, now));
                    !(met || superseded)
                }),
                _ => true,
            });
            renewal::keep_asked_with_alerts(&mut state);
        }
        // How close the version comes to the most a delivery, or a move's enrollment, may
        // carry (Dispatch wire 3.7, 7.1).
        let nearest = version_size(&state, &doc, prev)?;
        state.note_size(nearest.bytes, nearest.limit);
        let same_doc = state.newest.as_ref().is_some_and(|n| n.doc == doc);
        let published = state
            .newest
            .as_ref()
            .is_some_and(|n| n.doc == doc && n.published);
        if !abort_won && !same_doc {
            state.handover_outcome = false;
            state.handover_conflict = None;
        }
        // The Dispatch took it: a revocation it carries out is done (Dispatch spec 12.2).
        state.revocations_done_in(&delivered);
        state.newest = Some(Newest {
            account: Some(account),
            doc,
            prev,
            published,
            delivered_at,
        });
        // The Dispatch took this version, built on the one before: it holds the mark.
        state.dispatch_unconfirmed = false;
        self.commit(state, None).await
    }

    /// `409 stale_identity`: the Dispatch holds another version than the one this delivery
    /// builds on, and its answer carries the copy, or `null` when it holds none (Dispatch wire
    /// 3.3 "Never back", 7.4.2). A copy that is `doc` itself means the Dispatch took it, and
    /// the answer that said so was lost. A verified copy is judged as any copy is: newer, it
    /// is adopted (another install named, or this install's records behind); at the mark, the
    /// delivery was refused for good ([`Signer::own_version_lost`]); older, another body at the
    /// mark, or no copy while the install holds a mark, it raises the alarm. Each of these
    /// ends the delivery. A copy that doesn't verify shows nothing of the outcome: it ends the
    /// delivery, except that of the version a restore owes, which stays in flight and is sent
    /// again, the same bytes (Dispatch wire 3.13).
    async fn stale(
        &mut self,
        account: Service,
        current: &Value,
        doc: SignedDoc,
        prev: Option<[u8; 32]>,
    ) -> Result<()> {
        let copy = match current.get("identity") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let verified = serde_json::from_value::<SignedDoc>(value.clone())
                    .map_err(|e| pubky_dispatch_core::Error::Invalid(e.to_string()))
                    .and_then(|signed| IdentityDoc::verify(&signed, &self.state.identity));
                match verified {
                    Ok(copy) => Some(copy),
                    // An answer whose copy doesn't verify shows nothing of the outcome. The
                    // version a restored install owes is still the delivery in flight: the flow
                    // is kept as it is, and the next run sends that same version again, rather
                    // than signing another over an outcome not known.
                    Err(error) if self.state.owes_own_version && !self.state.recovering => {
                        return Err(error.into());
                    }
                    Err(error) => {
                        let mut state = self.state.clone();
                        self.note_refused_renewals(&mut state, &doc)?;
                        self.commit(state, None).await?;
                        return Err(error.into());
                    }
                }
            }
        };
        if copy.as_ref().is_some_and(|copy| copy.signed() == &doc) {
            return self.delivered(account, doc, prev, None).await;
        }
        if let Some(copy) = copy.as_ref().filter(|copy| self.own_recovery_version(copy)) {
            return self.own_recovery_held(copy.clone()).await;
        }
        // The first version a restore took from its backup is this install's newest, though no
        // service took it. The account's first version is then another install's, and two
        // bodies at that version are no equivocation of the service's (Dispatch wire 3.13).
        if let Some(first) = self.undelivered_first_version(&doc)?
            && let Some(copy) = &copy
            && copy.inbox() == first.inbox()
            && copy.body().signer != first.body().signer
        {
            return self.adopt(copy.clone(), Source::Dispatch).await;
        }
        match self.judge_copy(copy.as_ref())? {
            Err(alert) => {
                let shown = restore::VerifiedCopies::of(copy);
                Err(self.alarm(self.state.clone(), alert, shown).await?)
            }
            Ok(Verdict::Newer) => match copy {
                Some(copy) => self.adopt(copy, Source::Dispatch).await,
                // No copy above no mark: the outcome isn't known, and the owed version stays
                // the delivery in flight, as above.
                None if self.state.owes_own_version && !self.state.recovering => {
                    Err(stale_without_copy())
                }
                None => {
                    self.commit(self.state.clone(), None).await?;
                    Err(stale_without_copy())
                }
            },
            Ok(Verdict::AtMark) => {
                // The Dispatch holds the version this delivery builds on, yet refused it. A
                // renewal it carried didn't happen (Dispatch spec 3.2).
                let mut state = self.state.clone();
                self.note_refused_renewals(&mut state, &doc)?;
                let lost = self.own_version_lost(&mut state, &doc, true)?;
                self.commit(state, None).await?;
                if let Some(install) = lost {
                    return Err(SignerError::NotNamed { install });
                }
                Err(stale_without_copy())
            }
        }
    }

    /// Settle the version a restored install owes once the Dispatch refused, for good, `doc`,
    /// the version naming this install it signed after its restore (Dispatch spec 4.3, 12.8,
    /// wire 3.13). The owed version ends when its delivery ends, one of three ways, each in
    /// the commit that ends the flow:
    ///
    /// - it won: the install is named, and [`Signer::delivered`] ends it;
    /// - it lost for good and another install stands, the one that signed the version the
    ///   install was restored from: it never won, so that install is the one named, and this
    ///   one is managed by it, owing nothing. It signs and backs up nothing over that
    ///   install's records; a restore from the winner's backup, or a recovery with the key, is
    ///   its way back;
    /// - it lost for good and this install already stands, its own version in force: nothing
    ///   more is owed, and the install goes on at that version. The version refused stays
    ///   spent and an owed backup stays owed; the caller reports the refusal. Only the
    ///   Dispatch's copy shows that version in force: with `confirmed` false, when the answer
    ///   carried no copy, this case leaves the version owed, and the caller confirms the copy
    ///   first.
    ///
    /// A refused replay of the version the install was restored from, `doc` being that
    /// version, isn't the install's own next version and settles nothing: the restore stays
    /// owed. Any other refused delivery leaves the records as they are. Applied to `state`,
    /// which the caller commits with the flow's end, so no stop between the two leaves the
    /// version owed with no flow; returns the install named when another stands.
    fn own_version_lost(
        &self,
        state: &mut crate::state::SignerState,
        doc: &SignedDoc,
        confirmed: bool,
    ) -> Result<Option<[u8; 16]>> {
        if !state.owes_own_version || state.recovering {
            return Ok(None);
        }
        let refused = IdentityDoc::verify(doc, &state.identity)?;
        let Some(stands) = state.newest_doc()? else {
            return Ok(None);
        };
        if refused.body().signer != state.install || stands.signed() == doc {
            return Ok(None);
        }
        let install = stands.body().signer;
        if install == state.install {
            if confirmed {
                state.owes_own_version = false;
            }
            return Ok(None);
        }
        Self::managed_in(state, install);
        self.end_erasure_in(state)?;
        Ok(Some(install))
    }

    /// Whether `copy`, while a recovery is in progress, is a version of that recovery this
    /// install signed: its own, declaring the same generation lost, at a version it spent
    /// (Dispatch spec 12.6 step 1), as an earlier declaration's version the service took, its
    /// answer lost; or, after a restore mid-recovery, the backup's version it was restored
    /// from.
    pub(super) fn own_recovery_version(&self, copy: &IdentityDoc) -> bool {
        // A restore's recovery is built on the backup's version itself, which the install
        // the backup came from signed (Dispatch wire 3.13).
        let restored = self.state.recovery_base.as_ref().is_some_and(|base| {
            base == copy.signed()
                && copy.body().recovery_from.is_some()
                && copy.body().recovery_from == self.state.lost_generation
        });
        self.state.recovering
            && (restored
                || (copy.body().signer == self.state.install
                    && copy.body().recovery_from.is_some()
                    && copy.body().recovery_from == self.state.lost_generation
                    && copy.version() <= self.state.signed_through))
    }

    /// The service holds a version recognized for this recovery, including the exact base
    /// carried by a restored backup. When the document names this service and its pinned
    /// key, the signer records delivery. A document naming another service leaves the
    /// recovery waiting for a new declaration.
    pub(super) async fn own_recovery_held(&mut self, copy: IdentityDoc) -> Result<()> {
        let names_it = self.state.service.as_ref().is_some_and(|service| {
            service.origin == copy.inbox().url && service.service_key == copy.inbox().service_key
        });
        if !names_it {
            self.commit(self.state.clone(), None).await?;
            return Err(stale_without_copy());
        }
        self.delivered(self.service()?, copy.signed().clone(), None, None)
            .await
    }

    /// `doc`, the version being delivered, when it is the identity's first, at generation 1 and
    /// version 1, and no answer showed that a service took it: another install's first version
    /// can then have won the account (Dispatch account binding 3). One sent again after an
    /// alarm was taken before.
    fn undelivered_first_version(&self, doc: &SignedDoc) -> Result<Option<IdentityDoc>> {
        let doc = state::stored_identity(doc, &self.state.identity)?;
        let first = (doc.generation(), doc.version()) == (1, 1);
        Ok((first && !self.state.dispatch_unconfirmed).then_some(doc))
    }

    /// Judge a copy of `identity.json` from the Dispatch against the high-water mark (Dispatch
    /// spec 4.3, Dispatch wire 3.3 "Never back"): an older copy, or none under a mark, is a
    /// rollback, and another body at the mark's version is equivocation.
    fn judge_copy(
        &self,
        copy: Option<&IdentityDoc>,
    ) -> Result<std::result::Result<Verdict, Alert>> {
        let Some(high) = self.high_water()? else {
            return Ok(Ok(Verdict::Newer));
        };
        let Some(copy) = copy else {
            return Ok(Err(Alert::Rollback {
                source: Source::Dispatch,
                version: None,
                generation: None,
                high_water_version: high.version,
            }));
        };
        if copy.version() < high.version || copy.generation() < high.generation {
            return Ok(Err(Alert::Rollback {
                source: Source::Dispatch,
                version: Some(copy.version()),
                generation: Some(copy.generation()),
                high_water_version: high.version,
            }));
        }
        if copy.version() == high.version {
            if copy.body_hash() != high.body_hash {
                return Ok(Err(Alert::Equivocation {
                    source: Source::Dispatch,
                    version: high.version,
                }));
            }
            return Ok(Ok(Verdict::AtMark));
        }
        Ok(Ok(Verdict::Newer))
    }

    /// Take a strictly newer copy from `source`, ending the flow (Dispatch spec 4.3). Another
    /// signer's is adopted, and it isn't this install's to publish. This install's own means
    /// its records are behind: nothing it holds accounts for that version, so it is neither
    /// adopted nor signed over, and this install stops until a restore from the signer
    /// backup.
    ///
    /// While a hand-over is in progress (Dispatch wire 3.12), the Dispatch's copy of this
    /// install's own abort or take-back means that delivery won. Another install's newer
    /// version from the Dispatch is the proof that it took the identity only with that install's
    /// backup on the Homeserver ([`Signer::succeeded`]); then the key and the records are
    /// deleted. Any other newer copy stops this install as one that isn't named, keeping the
    /// key and the hand-over, which it looks at again at each run. Once a take-back this
    /// install signed has lost, the hand-over ends and this install stops as one that isn't
    /// named, keeping the key whatever proof there is ([`Signer::take_back_lost`]).
    async fn adopt(&mut self, copy: IdentityDoc, source: Source) -> Result<()> {
        let version = copy.version();
        let signer = copy.body().signer;
        if self.state.handing_over.is_some() && !self.take_back_lost(&copy, source)? {
            if source == Source::Dispatch {
                if let Some(prev) = self.own_hand_over_delivery(&copy)? {
                    return self
                        .delivered(
                            self.state
                                .handing_over
                                .as_ref()
                                .ok_or(Refusal::NotSetUp)?
                                .account
                                .clone(),
                            copy.signed().clone(),
                            Some(prev),
                            None,
                        )
                        .await;
                }
                if self.succeeded_by(&copy)? {
                    return self.succeeded(&copy).await;
                }
            }
            if signer != self.state.install {
                return Err(Refusal::SuccessorUnproven { install: signer }.into());
            }
        }
        if signer == self.state.install {
            return self
                .records_behind(source, version, copy.generation())
                .await;
        }
        self.named_elsewhere(&copy, source).await
    }

    /// Take `copy`, another install's verified version, as the newest, ending any hand-over and
    /// flow: this install stops as one that isn't named, keeping its key and records (Dispatch
    /// spec 4.3; wire 3.12). Nothing is kept for a restore that comes next, as in
    /// [`Signer::managed_by`].
    pub(super) async fn named_elsewhere(
        &mut self,
        copy: &IdentityDoc,
        source: Source,
    ) -> Result<()> {
        let version = copy.version();
        let signer = copy.body().signer;
        if self.restores_next {
            return Err(SignerError::NotNamed { install: signer });
        }
        let mut state = self.state.clone();
        // The Dispatch's copy is one it holds; any other source's may be one it never took.
        if source == Source::Dispatch {
            state.revocations_done_in(copy);
        }
        state.handing_over = None;
        state.newest = Some(Newest {
            account: None,
            doc: copy.signed().clone(),
            prev: None,
            published: true,
            delivered_at: None,
        });
        state.signed_through = state.signed_through.max(version);
        state.publish_after_backup = false;
        state.handover_outcome = false;
        state.handover_conflict = None;
        Self::managed_in(&mut state, signer);
        // An erasure in progress ends without erasing, in the same commit (Dispatch spec 12.7).
        self.end_erasure_in(&mut state)?;
        self.commit(state, None).await?;
        Err(SignerError::NotNamed { install: signer })
    }

    /// A newer version of this install's own, `version` at `generation`, seen at `source`:
    /// its records are behind, and it signs nothing more until a restore, ending the flow.
    /// Nothing is kept for a restore that comes next, as in [`Signer::managed_by`].
    async fn records_behind(
        &mut self,
        source: Source,
        version: u64,
        generation: u64,
    ) -> Result<()> {
        if self.restores_next {
            return Err(Refusal::RecordsBehind { version }.into());
        }
        let mut state = self.state.clone();
        state.generation_seen = state.generation_seen.max(generation);
        // A backup owed would hold the older records: the one there is newer. The end of a
        // staged admission is the newer copy's to send.
        state.backup_owed = false;
        state.admission_settled();
        state.records_behind = Some(version);
        state.signed_through = state.signed_through.max(version);
        state.alert(Alert::RecordsBehind {
            source,
            version,
            high_water_version: self.high_water()?.map_or(0, |h| h.version),
        });
        self.commit(state, self.erasure_kept()).await?;
        Err(Refusal::RecordsBehind { version }.into())
    }

    /// Another install is the signer: this one stops signing (Dispatch spec 4.3, 12.8). A
    /// restore or a take-over that comes next reads who signs again, and replaces these
    /// records or says in them who signs, so nothing is kept for it here.
    async fn managed_by(&mut self, install: [u8; 16]) -> Result<()> {
        if self.restores_next {
            return Err(SignerError::NotNamed { install });
        }
        let mut state = self.state.clone();
        Self::managed_in(&mut state, install);
        // An erasure in progress ends without erasing, in the same commit (Dispatch spec 12.7).
        self.end_erasure_in(&mut state)?;
        self.commit(state, None).await?;
        Err(SignerError::NotNamed { install })
    }

    /// Mark `state` managed by `install`, with its alert. Another install's backup is never
    /// written over.
    fn managed_in(state: &mut crate::state::SignerState, install: [u8; 16]) {
        // An install managed by another owes nothing: no backup, no version of its own, and no
        // end of a staged admission.
        state.backup_owed = false;
        state.owes_own_version = false;
        state.admission_settled();
        state.managed_by = Some(install);
        state.alert(Alert::ManagedByOtherInstall { install });
    }

    /// Commit `state` with `alert`, the rollback or equivocation alarm that `shown`, the
    /// verified copy found, or none, raises, and return the alarm. The flow ends: the signer
    /// doesn't build on what it saw. An erasure in progress is kept
    /// ([`Signer::erasure_kept`]), and so is the enrollment of a provider loss the user
    /// declared, which goes on while an alarm is held (Dispatch spec 12.6 step 1), so a crash
    /// after this commit doesn't end it. Every such alarm goes through here, so the removals the
    /// copy shows are kept in the same commit: it may be gone at the next read (Dispatch spec
    /// 12.8).
    async fn alarm(
        &mut self,
        mut state: SignerState,
        alert: Alert,
        shown: restore::VerifiedCopies,
    ) -> Result<SignerError> {
        self.keep_shown(&mut state, shown)?;
        state.alert(alert.clone());
        state.dispatch_unconfirmed = true;
        // The flow ends, a renewal it carried with it: the user is told it didn't happen
        // (Dispatch spec 3.2).
        if let Some(Flow::Renew { doc, .. } | Flow::Deliver { doc, .. }) = &self.flow {
            self.note_refused_renewals(&mut state, doc)?;
        }
        let kept = match &self.flow {
            Some(Flow::Recover { .. }) => self.flow.clone(),
            _ => self.erasure_kept(),
        };
        self.commit(state, kept).await?;
        Ok(SignerError::Alarm(alert))
    }

    /// The flow an alarm or records behind keep: an erasure in progress, whose request may be
    /// in doubt, in the same commit, so neither a crash nor another caller loses it; any other
    /// flow ends (Dispatch spec 12.7). The signing gate holds the erasure's steps back meanwhile.
    fn erasure_kept(&self) -> Option<Flow> {
        self.flow
            .clone()
            .filter(|flow| matches!(flow, Flow::Erase { .. }))
    }

    /// Publish the newest version again where the Homeserver's copy is older, missing or
    /// doesn't verify (Dispatch wire 3.3 "Deliver, then publish"; design note, section 4.5 step
    /// 9). It passes the gate of every signing step first ([`Signer::ready`]): this install
    /// is the one named, the Dispatch holds its newest version, no alarm is held, no hand-over
    /// or take-over is in progress (Dispatch wire 3.12), and the copies were judged, so another
    /// body at that version stays the alarm and a newer copy stops this install. Only a
    /// version published already is published again: the first publication is
    /// [`Signer::publish`]'s, which a take-over's first version passes only once its backup is
    /// written. A write that fails is tried again at the next run. Returns whether it wrote,
    /// failed or not.
    pub(super) async fn republish(&mut self) -> Result<bool> {
        self.ready().await?;
        let Some(newest) = self.state.newest.clone() else {
            return Ok(false);
        };
        if !newest.published {
            return Ok(false);
        }
        let mine = state::stored_identity(&newest.doc, &self.state.identity)?;
        let copy = self.published_identity().await?;
        if self.judge_homeserver_copy(&mine, copy.clone()).await? {
            return Ok(false);
        }
        let Some(kept) = self
            .keep_verified(restore::VerifiedCopies::of(copy.clone()))
            .await?
        else {
            return Ok(false);
        };
        let Some(kept) = self
            .backed_up_for_publication(kept, copy.as_ref(), &mine)
            .await?
        else {
            return Ok(false);
        };
        let bytes = serde_json::to_vec(&newest.doc).map_err(|_| RecordsFault::Encode)?;
        let _ = self.put_identity(bytes, kept).await;
        Ok(true)
    }

    /// Whether revocations go to the service before the newest version is published, from
    /// the records alone: the version is of a recovery's generation, delivered and not yet
    /// published, and lists an app with a pending revocation. A receipt the records hold for
    /// it doesn't answer the question: a service may have lost what it took, so
    /// [`Signer::revoke_at_dispatch`] asks it again and its fresh answer decides what is sent.
    /// A loss declared again at another service in the same generation makes a new version,
    /// unpublished. During a recovery no service took the version yet, and an install another
    /// one manages sends nothing (Dispatch spec 4.3, 12.6 step 1).
    fn revoke_before_publication(&self) -> Result<bool> {
        let Some(newest) = self.state.newest.as_ref() else {
            return Ok(false);
        };
        if newest.published || self.state.recovering || self.state.managed_by.is_some() {
            return Ok(false);
        }
        let doc = state::stored_identity(&newest.doc, &self.state.identity)?;
        if !restore::is_recovery_doc(&doc) {
            return Ok(false);
        }
        Ok(self
            .state
            .revoking
            .iter()
            .any(|r| doc.listed_cert(&r.app_id).is_some()))
    }

    /// The confirmations a restoring install's own version waits on, and nothing that writes
    /// a version, a backup or a publication (Dispatch spec 4.3, 12.8; wire 3.13). The version
    /// naming it is signed once [`gate::refusal`] is clear; of what that refusal names, a
    /// restoring install clears these by a read:
    ///
    /// - a held alarm: the user clears it. Meanwhile the Homeserver's copy is read, judged
    ///   against the newest version and kept, so a removal it shows still holds once the
    ///   version is signed;
    /// - the Dispatch's copy unconfirmed, with no alarm held: the read at the mark, which
    ///   confirms it, as a publication's check does.
    ///
    /// An install another one manages, records behind or a hand-over wait for their own
    /// steps, which no read here clears. Returns whether the version can now be signed.
    async fn read_while_restoring(&mut self) -> Result<bool> {
        if gate::held_alarm(&self.state).is_some() {
            let Some(newest) = self.state.newest.clone() else {
                return Ok(false);
            };
            let mine = state::stored_identity(&newest.doc, &self.state.identity)?;
            let copy = self.published_identity().await?;
            self.judge_homeserver_copy(&mine, copy.clone()).await?;
            self.keep_verified(restore::VerifiedCopies::of(copy))
                .await?;
            return Ok(false);
        }
        if self.state.dispatch_unconfirmed {
            self.dispatch_at_mark().await?;
        }
        Ok(self.flow.is_none() && gate::refusal(&self.state).is_none())
    }

    /// The proof a publication of `mine` takes, `kept`, once the backup holds every removal
    /// `copy`, the one about to be written over, shows and `mine` doesn't: while it lacks one,
    /// whenever the records came to hold it, that backup is written again first (Dispatch spec
    /// 12.8). `None` while it is still owed: the publication waits. A removal that copy doesn't
    /// show holds nothing back, since writing over it loses none.
    async fn backed_up_for_publication(
        &mut self,
        kept: restore::Kept,
        copy: Option<&IdentityDoc>,
        mine: &IdentityDoc,
    ) -> Result<Option<restore::Kept>> {
        let backed_up = |state: &SignerState| {
            copy.is_none_or(|copy| state.backed_up.holds_removals_in(copy, mine))
        };
        if backed_up(&self.state) {
            return Ok(Some(kept));
        }
        if !self.state.backup_owed {
            let mut state = self.state.clone();
            state.backup_owed = true;
            self.commit(state, self.flow.clone()).await?;
        }
        self.write_owed_backup().await?;
        Ok(backed_up(&self.state).then_some(kept))
    }

    /// Write `bytes` as `identity.json`, over a copy whose removals `kept` says are kept.
    async fn put_identity(
        &self,
        bytes: Vec<u8>,
        kept: restore::Kept,
    ) -> std::result::Result<(), TransportError> {
        drop(kept);
        self.env.homeserver.put(IDENTITY_PATH, bytes).await
    }

    /// Write `bytes` as the signer backup, over a backup whose removals `kept` says are kept.
    async fn put_backup(
        &self,
        bytes: Vec<u8>,
        kept: restore::Kept,
    ) -> std::result::Result<(), TransportError> {
        drop(kept);
        self.env.homeserver.put(SIGNER_BACKUP_PATH, bytes).await
    }

    /// Publish the newest version on the Homeserver once the Dispatch accepted it (Dispatch spec
    /// 4.3: deliver first, publish after). Its one caller, [`Signer::resume`], has sent the
    /// revocations a recovery's version owes its service first
    /// ([`Signer::revoke_first`]). A restored recovery's version isn't published while the
    /// records hold an earlier time to distrust an app it removes: the older copy, which may
    /// be the only public one showing that time, stays until a version carrying it is
    /// delivered, which the next run signs again after a refusal. Only where no such version
    /// can ever be signed for its size is the restored one published without that time, with
    /// [`Alert::EarlierRemovalNotPublished`] (Dispatch wire 3.13).
    async fn publish(&mut self) -> Result<()> {
        Box::pin(self.publish_steps()).await
    }

    /// The steps of [`Signer::publish`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn publish_steps(&mut self) -> Result<()> {
        let Some(newest) = self.state.newest.clone() else {
            return Ok(());
        };
        if newest.published || self.state.managed_by.is_some() {
            return Ok(());
        }
        // Records behind publish nothing over the copies: a newer version of this install's
        // own is elsewhere, and its backup wasn't written (Dispatch wire 3.13).
        if let Some(version) = self.state.records_behind {
            return Err(Refusal::RecordsBehind { version }.into());
        }
        let mine = state::stored_identity(&newest.doc, &self.state.identity)?;
        // A take-over's first version waits for its backup (Dispatch wire 3.12), and so does
        // a restored recovery's version of this install's own.
        if self.state.publish_after_backup && self.state.backup_owed {
            return Ok(());
        }
        if self.published_without(&mine)?.is_none() {
            return Ok(());
        }
        // A publication may come after a crash, once another install has signed and published
        // since: it goes out only while this install still signs and the Homeserver holds
        // nothing newer (Dispatch spec 4.3).
        self.dispatch_at_mark().await?;
        let copy = self.published_identity().await?;
        let already = self.judge_homeserver_copy(&mine, copy.clone()).await?;
        let mut not_carried = Vec::new();
        // The copy this publication would write over is kept at once, as soon as it is
        // judged, also when an alarm then holds the publication (Dispatch spec 12.8).
        let revoking = self.state.revoking.clone();
        let kept = if already {
            None
        } else {
            let copies = restore::VerifiedCopies::of(copy.clone());
            // A revocation the copy showed was sent: the publication starts over.
            let Some(kept) = self.keep_verified(copies).await? else {
                return self.publish().await;
            };
            Some(kept)
        };
        // A recovery's version, the one version delivered while an alarm may be held, waits
        // for the user to clear it, as a publication over another body does (Dispatch spec 12.6
        // step 1): only the Dispatch's alarms go with the lost service.
        if !already && gate::held_alarm(&self.state).is_some() {
            return Ok(());
        }
        if let Some(kept) = kept {
            // While the backup that must hold what the copy removes is still owed, the
            // publication waits.
            let Some(kept) = self
                .backed_up_for_publication(kept, copy.as_ref(), &mine)
                .await?
            else {
                return Ok(());
            };
            // A revocation of an app a recovery's version lists, kept from the backup or
            // forgotten by the service, goes there before the version is published (Dispatch
            // spec 12.6 step 1): then the publication starts over, its checks read again.
            if self.state.revoking != revoking && self.revoke_before_publication()? {
                drop(kept);
                self.revoke_at_dispatch().await?;
                return self.publish().await;
            }
            // The copy about to be written over, or the backup, may have shown an earlier
            // time only since the check above.
            let Some(times) = self.published_without(&mine)? else {
                return Ok(());
            };
            not_carried = times;
            let bytes = serde_json::to_vec(&newest.doc).map_err(|_| RecordsFault::Encode)?;
            self.put_identity(bytes, kept)
                .await
                .map_err(SignerError::Homeserver)?;
        }
        let mut state = self.state.clone();
        state.newest = Some(Newest {
            published: true,
            ..newest
        });
        state.homeserver_other = None;
        state.republish_over = None;
        state.ever_published = true;
        state.publish_after_backup = false;
        for time in not_carried {
            let published = mine
                .body()
                .removed
                .iter()
                .find(|removed| removed.app_id == time.app_id)
                .map_or(time.distrust_from, |removed| removed.distrust_from);
            state.alert(Alert::EarlierRemovalNotPublished {
                app_id: time.app_id,
                distrust_from: time.distrust_from,
                published,
            });
        }
        self.commit(state, self.flow.clone()).await
    }

    /// The earlier times to distrust apps from that `mine`, the newest version, removes from
    /// a later time and is published without; `None` while its publication waits for them. A
    /// version that waits for its backup waits too while the records hold such a time: the
    /// older copy may be the only public one that shows it, until a version carrying it is
    /// delivered (Dispatch wire 3.13). Asked before the publication reads the copies, and
    /// again right before it writes, since they may show one.
    ///
    /// Only where no version carrying that time can ever be signed, the debt ended for it, is
    /// the version published without it, and the host is told, so the key holder is never left
    /// unable to publish. The records and the backup keep the time, and the next version that
    /// fits carries it. The version's size doesn't change, so neither does this answer.
    fn published_without(
        &self,
        mine: &IdentityDoc,
    ) -> Result<Option<Vec<pubky_dispatch_core::records::RemovedApp>>> {
        if !self.state.publish_after_backup {
            return Ok(Some(Vec::new()));
        }
        let held_back = revocation::earlier_picks(&self.state, mine);
        let waits = !held_back.is_empty()
            && (self.state.owes_own_version || !gate::owed_version_too_large(&self.state)?);
        Ok((!waits).then_some(held_back))
    }
}

/// What a copy of `identity.json` is, next to the high-water mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// The mark's own version.
    AtMark,
    /// Strictly newer, or any copy before there is a mark.
    Newer,
}

/// One body a version must fit in, measured (Dispatch wire 3.7, 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Measure {
    /// The body.
    pub(super) body: SizedBody,
    /// Its size with the version in it, in bytes.
    pub(super) bytes: usize,
    /// Its cap, in bytes.
    pub(super) limit: usize,
}

/// Full-width `prev` hash (43 base64url characters) used to price deliveries conservatively
/// so a later version building on a document never grows past the budget through `prev`
/// changing from `null` to a hash (Dispatch wire 3.3).
const FULL_PREV: Option<[u8; 32]> = Some([0; 32]);

/// `body` priced conservatively for a future removal: `version` and `data_epoch` at the widest
/// JSON integer (`2^53 - 1`) and every open `renewed` entry closed (Dispatch spec 19 question
/// 26; Dispatch wire 3.3).
pub(super) fn priced_for_removal(body: &IdentityBody) -> IdentityBody {
    let mut priced = body.clone();
    priced.version = pubky_dispatch_core::json::MAX_INT;
    priced.data_epoch = pubky_dispatch_core::json::MAX_INT;
    for entry in &mut priced.renewed {
        // Every time is written at the same length, three fraction digits (wire 1.6).
        entry.until.get_or_insert(0);
    }
    priced
}

/// A signed form of `body`, as long as a real signed one: every signature is 64 bytes.
fn signed_placeholder(body: &IdentityBody) -> Result<SignedDoc> {
    Ok(SignedDoc {
        body: pubky_dispatch_core::enc::b64(&body.to_json()?),
        sig: pubky_dispatch_core::enc::b64(&[0; 64]),
    })
}

/// The delivery (`PUT /identity`) measure of `body` built on `prev`, byte for byte.
pub(super) fn delivery_measure(
    body: &IdentityBody,
    prev: Option<[u8; 32]>,
) -> Result<Option<Measure>> {
    let Some(limit) = identity_limit() else {
        return Ok(None);
    };
    let doc = signed_placeholder(body)?;
    let delivery = IdentityDelivery {
        identity: doc,
        prev,
    };
    Ok(Some(Measure {
        body: SizedBody::Delivery,
        bytes: delivery.to_json().len(),
        limit,
    }))
}

/// The future cooperative move's enrollment (`POST /enroll`) measure carrying `body` and every
/// revoked App ID (those in `state.tombstones`, `body.removed`, and `body.apps` as if revoked
/// already), at the longest origin a Dispatch may have (Dispatch wire 3.7, 7.1).
pub(super) fn move_enrollment_measure(
    state: &SignerState,
    body: &IdentityBody,
) -> Result<Option<Measure>> {
    let Some(limit) = enrollment_limit() else {
        return Ok(None);
    };
    let doc = signed_placeholder(body)?;
    let mut revoked = state.tombstones.clone();
    revoked.extend(body.removed.iter().map(|removed| removed.app_id));
    // And every app the version lists, as if revoked already: a later removal moves its
    // App ID into `revoked_apps`, which an enrollment carries whatever the version shrinks
    // to, and a tombstone committed before its removal is signed, as a revocation commits
    // it, adds nothing then. So the measure is an upper bound, by these IDs.
    revoked.extend(body.apps.iter().map(|listed| listed.app_id));
    revoked.sort_unstable();
    revoked.dedup();
    Ok(Some(Measure {
        body: SizedBody::Enrollment,
        bytes: Enrollment::max_request_len(&body.policy, Some(&doc), &revoked)?,
        limit,
    }))
}

/// A provider-loss enrollment (`POST /enroll`) measure without `identity_doc`: tombstones not
/// listed in `body.apps`, matching what recovery actually sends (Dispatch spec 12.6 step 1;
/// Dispatch wire 3.7, 7.1).
pub(super) fn loss_enrollment_measure(
    state: &SignerState,
    body: &IdentityBody,
) -> Result<Option<Measure>> {
    let Some(limit) = enrollment_limit() else {
        return Ok(None);
    };
    let mut revoked: Vec<[u8; 16]> = state
        .tombstones
        .iter()
        .copied()
        .filter(|app| body.apps.iter().all(|listed| listed.app_id != *app))
        .collect();
    revoked.sort_unstable();
    revoked.dedup();
    Ok(Some(Measure {
        body: SizedBody::Enrollment,
        bytes: Enrollment::max_request_len(&body.policy, None, &revoked)?,
        limit,
    }))
}

/// Every body the version `body`, built on `prev`, may carry, for the records `state`, each
/// with its own cap (Dispatch wire 3.7, 7.1): its delivery, `PUT /identity`, and a move's
/// enrollment carrying it, `POST /enroll`.
pub(super) fn measures(
    state: &SignerState,
    body: &IdentityBody,
    prev: Option<[u8; 32]>,
) -> Result<Vec<Measure>> {
    let mut measured = Vec::new();
    if let Some(delivery) = delivery_measure(body, prev)? {
        measured.push(delivery);
    }
    if let Some(enrollment) = move_enrollment_measure(state, body)? {
        measured.push(enrollment);
    }
    Ok(measured)
}

/// The measure of the version signed as `doc`, priced conservatively with [`priced_for_removal`]
/// and [`FULL_PREV`], that comes nearest its cap, for the near-limit alert ([`measures`]).
pub(super) fn version_size(
    state: &SignerState,
    doc: &SignedDoc,
    _prev: Option<[u8; 32]>,
) -> Result<Measure> {
    let verified = IdentityDoc::verify(doc, &state.identity)?;
    let priced = priced_for_removal(verified.body());
    measures(state, &priced, FULL_PREV)?
        .into_iter()
        // The larger share of its cap, compared without division.
        .max_by(|a, b| {
            a.bytes
                .saturating_mul(b.limit)
                .cmp(&b.bytes.saturating_mul(a.limit))
        })
        .ok_or(SignerError::Records(RecordsFault::Invariant(
            "no body to measure the version in",
        )))
}

/// Room kept under the cap on top of conservative counter and `prev` pricing so a later
/// removal, closing, or generation increment never crosses the cap through comma or base64
/// padding changes (Dispatch spec 19 question 26; Dispatch wire 3.3, 3.7).
const CAP_HEADROOM: usize = 16;

/// The most certificates one call renews by itself, the soonest to expire first: the rest are
/// renewed at the next run, which half a lifetime leaves months for (design note, section
/// 4.5). Each renewal is a few requests: its read, its `cert.put` and key bundle parts, its
/// delivery and its publication.
pub(crate) const RENEWALS_PER_RUN: usize = 4;

/// The most full-bundle requests one call answers, the oldest first: the rest are answered at
/// the next run, and an app asking again goes behind the others (design note, section 4.5).
pub(crate) const FULL_BUNDLES_PER_RUN: usize = 4;

/// The most removed apps' records one call deletes from the Homeserver, each one request: the
/// rest stay owed, deleted at the next run (design note, section 4.5).
pub(crate) const RECORD_DELETIONS_PER_RUN: usize = 32;

/// Empties the call's budget when dropped ([`Signer::budget`]).
pub(crate) struct BudgetGuard(Arc<Mutex<Option<Allowance>>>);

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// What one run, or one call outside a run, may still do (design note, section 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Allowance {
    /// Certificates renewed by themselves.
    pub(crate) renewals: usize,
    /// Full-bundle requests answered.
    pub(crate) full_bundles: usize,
    /// Removed apps' records deleted, or tried.
    pub(crate) deletions: usize,
    /// Owed deletions checked, or tried.
    pub(crate) checks: usize,
}

impl Allowance {
    /// One run's.
    pub(crate) const RUN: Self = Self {
        renewals: RENEWALS_PER_RUN,
        full_bundles: FULL_BUNDLES_PER_RUN,
        deletions: RECORD_DELETIONS_PER_RUN,
        checks: DELETION_CHECKS_PER_RUN,
    };
}

/// The most owed deletions one run checks on the Homeserver, each one request: the rest at
/// the next run (design note, section 4.5).
pub(crate) const DELETION_CHECKS_PER_RUN: usize = 32;

/// How long, on the device clock, [`Signer::run_due`] goes on starting its later steps: once
/// this has passed since the run began, it starts none, and they come at the next run. The
/// step in progress finishes its unit of work; each step's own work is bounded too.
pub(crate) const RUN_DUE_STEPS_MS: u64 = 30_000;

/// What size rules a version must satisfy before the signer signs it
/// (Dispatch spec 12.5, 12.6, 19 question 26; Dispatch wire 3.3, 3.7, 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SizeCheck {
    /// A version that grows the document (or a cooperative move): both the conservatively priced
    /// delivery and a future move's enrollment keep [`CAP_HEADROOM`] under their caps.
    Growing,
    /// A non-growing version (a closing of renewals, an epoch completion, a restore's next
    /// version, an at-service key recovery, a purge, a hand-over offer): the conservatively
    /// priced delivery keeps [`CAP_HEADROOM`] under its cap so any subsequent removal fits,
    /// without requiring room for a future cooperative move's enrollment. A removal, and a
    /// version that only moves a removed app's time earlier, whatever it purges besides, are
    /// sized as a removal instead ([`sized_as_removal`]).
    LeaveRemovalRoom,
}

/// Whether `body`, the next version on `base` under `check`, is sized as a removal is, in the
/// room every other version leaves for it (Dispatch wire 3.3): it does nothing but trust apps
/// less and grows nothing. That is a version that removes apps or moves a removed app's
/// `distrust_from` earlier, or both, whatever it purges besides; one that only purges is
/// sized by its own check, as is every other. Every member but these is the base's, compared
/// whole so that a member added later counts by construction: `version` and `signer`, which
/// every version sets; `apps`, which only loses apps it removes; `data_epoch`, one higher
/// only with a removal's rotation; `removed`, whose entries only appear for apps no longer
/// listed, move earlier, or go in a purge; and `renewed`, which only loses entries. A growing
/// step never is one, whatever earlier time it carries along. Signing ([`Signer::body_on`])
/// and the repair that rebuilds what was signed both decide by this.
pub(super) fn sized_as_removal(base: &IdentityBody, body: &IdentityBody, check: SizeCheck) -> bool {
    if check == SizeCheck::Growing {
        return false;
    }
    let mut rest = body.clone();
    rest.version = base.version;
    rest.signer = base.signer;
    rest.apps.clone_from(&base.apps);
    rest.data_epoch = base.data_epoch;
    rest.removed.clone_from(&base.removed);
    rest.renewed.clone_from(&base.renewed);
    if rest != *base {
        return false;
    }
    let (mut added, mut earlier, mut grows) = (false, false, false);
    for removed in &body.removed {
        match base.removed.iter().find(|was| was.app_id == removed.app_id) {
            Some(was) => {
                earlier |= removed.distrust_from < was.distrust_from;
                grows |= removed.distrust_from > was.distrust_from;
            }
            None => {
                added = true;
                grows |= body.apps.iter().any(|app| app.app_id == removed.app_id);
            }
        }
    }
    let apps = body.apps.iter().all(|app| base.apps.contains(app))
        && base.apps.iter().all(|app| {
            body.apps.contains(app) || body.removed.iter().any(|r| r.app_id == app.app_id)
        });
    let epoch = body.data_epoch == base.data_epoch
        || (added && base.data_epoch.checked_add(1) == Some(body.data_epoch));
    let renewed = body
        .renewed
        .iter()
        .all(|entry| base.renewed.contains(entry));
    !grows && apps && epoch && renewed && (added || earlier)
}

/// Whether `bytes` exceeds `limit` after reserving `headroom` bytes (Dispatch wire 7.1).
fn over_cap(bytes: usize, limit: usize, headroom: usize) -> bool {
    bytes.saturating_add(headroom) > limit
}

/// The body cap of `PUT /identity` (Dispatch wire 7.1).
pub(crate) fn identity_limit() -> Option<usize> {
    pubky_dispatch_core::http::body_cap("PUT", "/v1/id/identity")
}

/// The body cap of `POST /enroll` (Dispatch wire 3.7, 7.1).
fn enrollment_limit() -> Option<usize> {
    pubky_dispatch_core::http::body_cap("POST", "/v1/enroll")
}

fn stale_without_copy() -> SignerError {
    SignerError::InvalidData(pubky_dispatch_core::Error::Invalid(
        "Dispatch wire 7.4.2: stale_identity without a newer copy than the one built on".into(),
    ))
}

/// A `GET /apps` answer whose copy of `identity.json` a check confirmed, and the device clock
/// when it arrived. A step that judges the device clock against the answer's `server_time`
/// uses `device_ms`, not the clock after the reads that followed it, so a slow read can't
/// widen the clock tolerance (Dispatch spec 10.1).
pub(crate) struct DispatchRead {
    /// The answer.
    pub(crate) answer: AppsAnswer,
    /// Generation of the response's verified head, when it covers a committed item.
    head_generation: Option<u64>,
    /// The device clock when the answer arrived.
    pub(crate) device_ms: u64,
}

impl DispatchRead {
    /// The conservative cutoff for this exact document (Dispatch wire 3.8).
    fn cutoff_for(&self, accepted: &IdentityDoc) -> Option<u64> {
        (self.head_generation == Some(accepted.generation())
            && self.answer.identity.as_ref() == Some(accepted.signed()))
        .then_some(self.answer.server_time)
    }
}

/// Whether the account `client` is bound to still waits for its first version, as its service
/// signs: one that lost a generation or moved had one.
async fn waits_for_a_first_version(client: &RequestClient) -> Result<bool> {
    match client.apps().await {
        Err(ClientError::Dispatch {
            code: ErrorCode::Staged,
            ..
        }) => Ok(true),
        Ok(_)
        | Err(ClientError::Dispatch {
            code: ErrorCode::RecoveryRequired | ErrorCode::Moved,
            ..
        }) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Whether `copy`, the published document, shows a first setup finished where the service
/// `first` names answers its install with nothing it can check: the first version of another
/// install, at that service under another key, or any later version there or at another
/// service. The publication of `first` would be stopped by that later version too (Dispatch
/// spec 4.3).
fn finished_out_of_reach(first: &IdentityDoc, copy: &IdentityDoc) -> bool {
    let (ours, theirs) = (first.inbox(), copy.inbox());
    match first.compare(copy) {
        VersionOrder::Newer => theirs != ours,
        VersionOrder::Equivocation => {
            theirs.url == ours.url
                && theirs.service_key != ours.service_key
                && copy.body().signer != first.body().signer
        }
        VersionOrder::Same | VersionOrder::SameBody | VersionOrder::Older => false,
    }
}

/// Whether `error` is an answer the key the client pinned didn't sign.
fn is_unsigned(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Dispatch(ClientError::BadServiceSignature { .. })
    )
}

/// Check that the answer to an enrollment names `discovered`, the key the account discovery it
/// was signed for showed: a service refuses one signed for another key (Dispatch wire 7.4.1).
fn check_discovered_key(answer: &EnrollmentAnswer, discovered: [u8; 32]) -> Result<()> {
    if answer.service_key == discovered {
        return Ok(());
    }
    Err(SignerError::InvalidData(pubky_dispatch_core::Error::Invalid(
        "Dispatch wire 7.4.1: the enrollment's answer names another key than the account discovery"
            .into(),
    )))
}

/// The service key the signed creation's observation names.
fn observed_key(creation: &Enrollment) -> Result<[u8; 32]> {
    let observation = creation
        .observation()
        .ok_or(Refusal::FirstEnrollmentUnavailable)?;
    Ok(observation.body().service_key)
}

/// Whether the service, under the key the signed creation's observation names, answered that
/// creation with `409 conflict` and exactly `{ "binding": binding }` (Dispatch account
/// binding 3).
fn answers_binding(error: &ClientError, binding: &str) -> bool {
    matches!(
        error,
        ClientError::Dispatch { code: ErrorCode::Conflict, current, .. }
            if *current == serde_json::json!({ "binding": binding })
    )
}

/// Whether a delivery's refusal is for good, so the same bytes would be refused again: a
/// `400`, or a `413 too_large` that binds the delivery as sent, its body included, or a body
/// over the call's cap, which the client refuses before sending it (Dispatch wire 7.1). A `413`
/// given before the body was read binds no body and is final for nothing.
fn delivery_refused_for_good(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Dispatch {
            status: 400 | 413,
            ..
        } | ClientError::BodyOverCap { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_client::store::{MemoryStore, StateStore};
    use pubky_dispatch_client::transport::MockTransport;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct LocalFiles {
        files: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        writes: AtomicUsize,
    }

    impl Homeserver for LocalFiles {
        fn get(
            &self,
            path: &str,
        ) -> pubky_dispatch_client::transport::BoxFuture<
            '_,
            std::result::Result<Option<Vec<u8>>, pubky_dispatch_client::TransportError>,
        > {
            let value = self.files.lock().unwrap().get(path).cloned();
            Box::pin(async move { Ok(value) })
        }
        fn put(
            &self,
            path: &str,
            bytes: Vec<u8>,
        ) -> pubky_dispatch_client::transport::BoxFuture<
            '_,
            std::result::Result<(), pubky_dispatch_client::TransportError>,
        > {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.files.lock().unwrap().insert(path.into(), bytes);
            Box::pin(async { Ok(()) })
        }
        fn delete(
            &self,
            path: &str,
        ) -> pubky_dispatch_client::transport::BoxFuture<
            '_,
            std::result::Result<(), pubky_dispatch_client::TransportError>,
        > {
            self.files.lock().unwrap().remove(path);
            Box::pin(async { Ok(()) })
        }
    }

    struct LocalVault(std::sync::Mutex<Option<[u8; 32]>>);

    impl crate::SecretVault for LocalVault {
        fn load(&self) -> std::result::Result<Option<crate::IdentitySecret>, crate::VaultError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .map(crate::IdentitySecret::from_bytes))
        }
        fn add(
            &self,
            secret: &crate::IdentitySecret,
        ) -> std::result::Result<crate::AddOutcome, crate::VaultError> {
            let mut held = self.0.lock().unwrap();
            if held.is_some() {
                return Ok(crate::AddOutcome::Occupied);
            }
            *held = Some(*secret.as_bytes());
            Ok(crate::AddOutcome::Stored)
        }
        fn delete(
            &self,
            expected: &crate::IdentitySecret,
        ) -> std::result::Result<(), crate::VaultError> {
            let mut held = self.0.lock().unwrap();
            if held.as_ref() == Some(expected.as_bytes()) {
                *held = None;
            }
            Ok(())
        }
    }

    struct Tasks;

    impl crate::Protocol for Tasks {
        fn name(&self) -> &str {
            "tasks"
        }
        fn scopes(&self) -> Vec<crate::ScopeDef> {
            vec![crate::ScopeDef::unkeyed("tasks")]
        }
        fn check_scopes(&self, _: &[&str]) -> std::result::Result<(), String> {
            Ok(())
        }
        fn permissions(&self, _: &[&str]) -> Vec<pubky_dispatch_core::scopes::Permission> {
            Vec::new()
        }
    }

    async fn enrolled_signer() -> (
        Signer,
        Arc<MemoryStore>,
        Arc<LocalFiles>,
        Arc<MockTransport>,
    ) {
        let (signer, store, files, transport, _) = enrolled_at_a_service().await;
        (signer, store, files, transport)
    }

    /// [`enrolled_signer`], with the service it enrolled at.
    async fn enrolled_at_a_service() -> (
        Signer,
        Arc<MemoryStore>,
        Arc<LocalFiles>,
        Arc<MockTransport>,
        Arc<pubky_dispatch_client::testing::ScriptedDispatch>,
    ) {
        use pubky_dispatch_client::clock::TestClock;
        use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, ScriptedDispatch};
        use pubky_dispatch_core::keys::IdentityKey;

        let identity = IdentityKey::from_secret([31; 32]);
        let clock = Arc::new(TestClock::new(1_767_225_600_000));
        let dispatch = ScriptedDispatch::unenrolled(&identity, [32; 32], clock.clone());
        let store = Arc::new(MemoryStore::new());
        let files = Arc::new(LocalFiles::default());
        let transport = dispatch.transport();
        let env = SignerEnv {
            store: StoreHandle::inline(store.clone()),
            clock,
            transport: transport.clone(),
            homeserver: files.clone(),
            protocols: Protocols::new(vec![Arc::new(Tasks)]).unwrap(),
        };
        let keyring =
            IdentityKeyring::open(Arc::new(LocalVault(std::sync::Mutex::new(Some([31; 32])))))
                .unwrap();
        let mut signer = Signer::create(env, keyring, DISPATCH_ORIGIN).await.unwrap();
        signer.resume().await.unwrap();
        (signer, store, files, transport, dispatch)
    }

    #[tokio::test]
    async fn test_stored_mark_failure_propagates_without_pruning_records() {
        let (mut signer, store, _, _) = enrolled_signer().await;
        let original = signer.state.clone();
        let mark = signer.high_water().unwrap().unwrap();
        let ns = state::signer_namespace(&signer.identity());
        let durable = store.scan(&ns, b"", None, 10).unwrap();
        signer.state.newest.as_mut().unwrap().doc.sig = pubky_dispatch_core::enc::b64(&[0; 64]);
        assert!(matches!(
            signer.high_water(),
            Err(SignerError::StoredData(_))
        ));
        let mut damaged = signer.state.clone();
        assert!(matches!(
            signer.state.prune_unreferenced(),
            Err(SignerError::StoredData(_))
        ));
        assert_eq!(signer.state, damaged);
        assert_eq!(
            state::save(&mut signer.store, &mut damaged, None)
                .await
                .unwrap_err(),
            SignerError::Records(RecordsFault::Invariant(
                "the state to write contains an invalid signed copy"
            ))
        );
        assert_eq!(store.scan(&ns, b"", None, 10).unwrap(), durable);
        signer.state = original;
        assert_eq!(signer.high_water().unwrap(), Some(mark));
        signer.state.prune_unreferenced().unwrap();
        assert_eq!(signer.high_water().unwrap(), Some(mark));
    }

    /// The records and a base version removing an app from a later time than the records
    /// hold, with `count` more removed apps and `closed` closed entries of that app, for the
    /// sizing tests of a version that does more than trust less.
    fn earlier_time_pending(count: u128, closed: u32) -> (SignerState, IdentityBody) {
        use pubky_dispatch_core::records::{RemovedApp, RenewedCert};

        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let mut state = SignerState::new(key.public(), [4; 16]);
        let later = 1_767_225_600_000;
        let app = [0x7a; 16];
        state.earlier_distrust = vec![RemovedApp {
            app_id: app,
            distrust_from: later - 5_000,
        }];
        let mut body = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox {
                url: "https://dispatch.example".into(),
                service_key: [5; 32],
            },
            IdentityPolicy::default(),
        );
        body.version = 9;
        body.removed.push(RemovedApp {
            app_id: app,
            distrust_from: later,
        });
        body.removed.extend((1..=count).map(|filler| RemovedApp {
            app_id: (0xf0_u128 << 120 | filler).to_be_bytes(),
            distrust_from: later,
        }));
        body.renewed.extend((0..closed).map(|n| {
            let mut cert = [0u8; 32];
            cert[..4].copy_from_slice(&n.to_be_bytes());
            RenewedCert {
                app_id: app,
                cert,
                until: Some(later - 10_000),
            }
        }));
        (state, body)
    }

    /// The most removed apps with which `change` on [`earlier_time_pending`]'s base, the
    /// earlier time taken, still fits its own delivery with no room to spare, its closed
    /// entries left out.
    fn most_that_fit(change: &dyn Fn(&mut IdentityBody)) -> u128 {
        let fits = |count: u128| {
            let (state, mut next) = earlier_time_pending(count, 0);
            next.version += 1;
            change(&mut next);
            Signer::apply_earlier_distrust(&state, &mut next);
            !delivery_measure(&next, Some([0; 32]))
                .unwrap()
                .is_some_and(|m| over_cap(m.bytes, m.limit, 0))
        };
        let (mut low, mut high) = (0u128, 8_192u128);
        assert!(!fits(high));
        while high - low > 1 {
            let mid = (low + high) / 2;
            if fits(mid) {
                low = mid;
            } else {
                high = mid;
            }
        }
        low
    }

    #[test]
    fn test_growing_version_with_an_earlier_time_pending_keeps_its_room() {
        // A growing version is sized as growing whatever earlier time it carries along: one
        // that fits only without the room every other version leaves is refused (Dispatch
        // wire 3.3).
        let grow = |body: &mut IdentityBody| body.record_max_age = Some(60);
        let (state, base) = earlier_time_pending(most_that_fit(&grow), 0);
        let doc = IdentityDoc::sign(
            &pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]),
            base,
        )
        .unwrap();
        let next = Signer::body_on(&state, &doc, grow, SizeCheck::Growing);
        assert!(
            matches!(
                next,
                Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
            ),
            "{next:?}"
        );
    }

    #[test]
    fn test_growing_version_with_an_earlier_time_pending_keeps_closed_entries() {
        // Nor does a growing version drop a removed app's closed entries to fit, as only a
        // removal does: it keeps every one, or is refused (Dispatch wire 3.3).
        let grow = |body: &mut IdentityBody| body.record_max_age = Some(60);
        let (state, base) = earlier_time_pending(most_that_fit(&grow), 40);
        let doc = IdentityDoc::sign(
            &pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]),
            base.clone(),
        )
        .unwrap();
        match Signer::body_on(&state, &doc, grow, SizeCheck::Growing) {
            Ok(next) => assert_eq!(next.renewed, base.renewed),
            Err(SignerError::Refused(Refusal::IdentityTooLarge { .. })) => {}
            Err(error) => panic!("{error:?}"),
        }
    }

    #[test]
    fn test_non_removal_version_with_an_earlier_time_pending_leaves_removal_room() {
        // A version that isn't a removal, such as an epoch completion, leaves a removal its
        // room though an earlier time rides along: it is refused where it fits only without
        // that room (Dispatch wire 3.3).
        let complete = |body: &mut IdentityBody| body.data_epoch += 1;
        let (state, base) = earlier_time_pending(most_that_fit(&complete), 0);
        let doc = IdentityDoc::sign(
            &pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]),
            base,
        )
        .unwrap();
        let next = Signer::body_on(&state, &doc, complete, SizeCheck::LeaveRemovalRoom);
        assert!(
            matches!(
                next,
                Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
            ),
            "{next:?}"
        );
    }

    #[test]
    fn test_sized_as_removal_is_only_what_trusts_less() {
        // Removing apps and moving a removed app's time earlier, alone or together and whatever
        // is purged besides, are sized as a removal; a purge alone, a growing step, or one that
        // changes anything else, is not (Dispatch wire 3.3).
        use pubky_dispatch_core::records::{ListedApp, RemovedApp};

        let (_, mut base) = earlier_time_pending(2, 2);
        let listed = ListedApp {
            app_id: [0x11; 16],
            cert: [0x12; 32],
        };
        base.apps.push(listed);
        let first = base.removed[0];
        let remove = |body: &mut IdentityBody| {
            super::revocation::remove_from_document(
                body,
                &[RemovedApp {
                    app_id: listed.app_id,
                    distrust_from: first.distrust_from,
                }],
            );
            body.data_epoch += 1;
        };
        let purge = |body: &mut IdentityBody| {
            body.removed.retain(|r| r.app_id != first.app_id);
            body.renewed.retain(|r| r.app_id != first.app_id);
        };
        let earlier = |body: &mut IdentityBody| body.removed[0].distrust_from -= 5_000;
        let sized = |change: &dyn Fn(&mut IdentityBody), check: SizeCheck| {
            let mut body = base.clone();
            body.version += 1;
            body.signer = [9; 16];
            change(&mut body);
            sized_as_removal(&base, &body, check)
        };
        let closing = SizeCheck::LeaveRemovalRoom;
        assert!(sized(&remove, closing));
        assert!(sized(&earlier, closing));
        assert!(sized(
            &|b| {
                purge(b);
                earlier(b)
            },
            closing
        ));
        assert!(sized(
            &|b| {
                remove(b);
                purge(b)
            },
            closing
        ));
        assert!(sized(
            &|b| {
                earlier(b);
                remove(b)
            },
            closing
        ));
        // A version that trusts no less, or grows anything, or trusts more.
        assert!(!sized(&|_| {}, closing));
        assert!(!sized(&purge, closing));
        assert!(!sized(&earlier, SizeCheck::Growing));
        assert!(!sized(
            &|b| {
                purge(b);
                b.record_max_age = Some(60)
            },
            closing
        ));
        assert!(!sized(
            &|b| {
                earlier(b);
                b.data_epoch += 1
            },
            closing
        ));
        assert!(!sized(&|b| b.removed[0].distrust_from += 5_000, closing));
        assert!(!sized(
            &|b| {
                earlier(b);
                b.renewed[0].until = None
            },
            closing
        ));
        assert!(!sized(
            &|b| {
                earlier(b);
                b.removed.push(RemovedApp {
                    app_id: listed.app_id,
                    distrust_from: first.distrust_from,
                });
            },
            closing
        ));
        assert!(!sized(
            &|b| {
                remove(b);
                b.data_epoch += 1
            },
            closing
        ));
    }

    #[test]
    fn test_corrective_version_at_the_recovery_edge() {
        // A provider loss's version is judged by its own delivery with `prev: null` and no
        // headroom, so it can come within a few bytes of `PUT /identity`'s cap. The next
        // version, which only moves a removed app's time earlier, is sized as a removal: its
        // own delivery with the 43-character `prev` and a version one higher. At the edge it
        // can't fit, with no closed entry to drop; a little below the edge it does (Dispatch
        // spec 12.6 step 1, wire 3.3, 3.13).
        use pubky_dispatch_core::records::RemovedApp;

        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let mut state = SignerState::new(key.public(), [4; 16]);
        let later = 1_767_225_600_000;
        let app = [0x7a; 16];
        state.earlier_distrust = vec![RemovedApp {
            app_id: app,
            distrust_from: later - 5_000,
        }];
        let mut first = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox {
                url: "https://dispatch.example".into(),
                service_key: [5; 32],
            },
            IdentityPolicy::default(),
        );
        first.version = 9;
        first.removed.push(RemovedApp {
            app_id: app,
            distrust_from: later,
        });
        let with = |count: u128, pad: usize| {
            let mut body = first.clone();
            body.removed.extend((1..=count).map(|filler| RemovedApp {
                app_id: (0xf0_u128 << 120 | filler).to_be_bytes(),
                distrust_from: later,
            }));
            body.inbox.url = format!("https://{}dispatch.example", "a".repeat(pad));
            body
        };
        let accepted =
            |body: &IdentityBody| Signer::measured_recovery(&state, body.clone()).is_ok();
        // The most removed apps a recovery's version takes, then the longest origin padding.
        let (mut fits, mut over) = (0u128, 8_192u128);
        assert!(!accepted(&with(over, 0)));
        while over - fits > 1 {
            let mid = (fits + over) / 2;
            if accepted(&with(mid, 0)) {
                fits = mid;
            } else {
                over = mid;
            }
        }
        let pad = (0..120)
            .take_while(|pad| accepted(&with(fits, *pad)))
            .last()
            .unwrap();
        let limit = identity_limit().unwrap();
        let delivery =
            |body: &IdentityBody, prev| delivery_measure(body, prev).unwrap().unwrap().bytes;
        let corrective = |body: &IdentityBody| {
            let doc = IdentityDoc::sign(&key, body.clone()).unwrap();
            Signer::body_on(&state, &doc, |_| {}, SizeCheck::LeaveRemovalRoom)
        };
        let edge = with(fits, pad);
        assert!(limit - delivery(&edge, None) < 4);
        let refused = corrective(&edge);
        assert!(
            matches!(
                refused,
                Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
            ),
            "{refused:?}"
        );
        // Sized as a removal: its own delivery, with `prev`, against the cap and no more.
        let mut next = edge.clone();
        next.version += 1;
        Signer::apply_earlier_distrust(&state, &mut next);
        let added = delivery(&next, Some([0; 32])) - delivery(&edge, None);
        assert!((41..=45).contains(&added), "{added}");
        // With that many bytes to spare, it fits, and carries the earlier time.
        let below = (0..pad)
            .rev()
            .find(|shorter| limit - delivery(&with(fits, *shorter), None) >= added)
            .map(|shorter| with(fits, shorter))
            .unwrap_or_else(|| with(fits - 1, pad));
        let body = corrective(&below).unwrap();
        let time = body
            .removed
            .iter()
            .find(|r| r.app_id == app)
            .unwrap()
            .distrust_from;
        assert_eq!(time, later - 5_000);
    }

    #[tokio::test]
    async fn test_replay_whose_earlier_time_cant_fit_is_published_with_an_alert() {
        // A recovery's version replayed, removing an app from a later time than the records
        // hold, as large as a recovery's version may be: the next version, which carries the
        // earlier time, can't fit even sized as a removal. While it is owed, the older
        // `identity.json` stays. Once that debt ends for size, the replay is published
        // without the earlier time and the host is told; a purge then makes room, and the
        // version it signs carries that time (Dispatch spec 12.6 step 1, wire 3.13).
        use pubky_dispatch_core::keys::IdentityKey;
        use pubky_dispatch_core::records::RemovedApp;

        let (mut signer, _, files, _, dispatch) = enrolled_at_a_service().await;
        let base = signer.state.newest.clone().unwrap();
        let listed = state::stored_identity(&base.doc, &signer.state.identity).unwrap();
        let older = files.files.lock().unwrap().get(IDENTITY_PATH).cloned();
        assert!(older.is_some());
        let removed = [0x7a; 16];
        let later = 1_767_225_600_000;
        let earlier = later - 5_000;
        let mut body = listed.body().clone();
        body.version += 1;
        body.removed.push(RemovedApp {
            app_id: removed,
            distrust_from: later,
        });
        let mut state = signer.state.clone();
        state.earlier_distrust = vec![RemovedApp {
            app_id: removed,
            distrust_from: earlier,
        }];
        state.tombstones.push(removed);
        state.owes_own_version = true;
        state.backup_owed = true;
        state.publish_after_backup = true;
        // Removed apps up to the largest version a recovery's own size check takes, then a
        // record age limit and a connect request limit whose digits take up what is left.
        let with = |count: u128, age: u32, pending: u32| {
            let mut padded = body.clone();
            padded.removed.extend((1..=count).map(|filler| RemovedApp {
                app_id: (0xf0_u128 << 120 | filler).to_be_bytes(),
                distrust_from: later,
            }));
            padded.record_max_age = (age > 0).then(|| 10_u64.pow(age) - 1);
            if pending > 0 {
                padded.policy.connect_requests.max_pending = 10_u64.pow(pending) - 1;
            }
            padded
        };
        let accepted =
            |body: &IdentityBody| Signer::measured_recovery(&signer.state, body.clone()).is_ok();
        assert!(!accepted(&with(8_192, 0, 0)));
        let (mut count, mut over) = (0, 8_192);
        while over - count > 1 {
            let mid = (count + over) / 2;
            if accepted(&with(mid, 0, 0)) {
                count = mid;
            } else {
                over = mid;
            }
        }
        // The most digits each limit takes on top, the record age limit first.
        let mut age = 0;
        while age < 15 && accepted(&with(count, age + 1, 0)) {
            age += 1;
        }
        let mut pending = 0;
        while pending < 15 && accepted(&with(count, age, pending + 1)) {
            pending += 1;
        }
        let largest = with(count, age, pending);
        // A version the recovery's own check takes, as large as it may be.
        assert!(accepted(&largest));
        let replay = IdentityDoc::sign(&IdentityKey::from_secret([31; 32]), largest).unwrap();
        assert!(Signer::measured_recovery(&signer.state, replay.body().clone()).is_ok());
        state.newest = Some(Newest {
            doc: replay.signed().clone(),
            account: base.account.clone(),
            prev: Some(listed.hash()),
            published: false,
            delivered_at: None,
        });
        state.signed_through = replay.version();
        assert!(gate::owed_version_too_large(&state).unwrap());
        assert!(!revocation::earlier_picks(&state, &replay).is_empty());
        dispatch.deliver_identity(&replay).unwrap();
        // Owed still: nothing is published.
        let mut owed = state.clone();
        owed.backup_owed = false;
        signer.state = owed;
        signer.publish().await.unwrap();
        assert_eq!(
            files.files.lock().unwrap().get(IDENTITY_PATH).cloned(),
            older
        );
        // The debt ends for size; the backup is written, then the replay is published.
        gate::end_debt_that_cant_be_paid(&mut state).unwrap();
        assert!(!state.owes_own_version);
        signer.state = state;
        signer.write_owed_backup().await.unwrap();
        assert!(!signer.state.backup_owed);
        let backup = files
            .files
            .lock()
            .unwrap()
            .get(SIGNER_BACKUP_PATH)
            .cloned()
            .unwrap();
        let backup = signer.open_backup(&backup).unwrap().unwrap();
        assert_eq!(backup.identity_doc.hash(), replay.hash());
        signer.publish().await.unwrap();
        assert_eq!(
            files.files.lock().unwrap().get(IDENTITY_PATH).cloned(),
            Some(serde_json::to_vec(replay.signed()).unwrap())
        );
        assert!(
            signer
                .state
                .alerts
                .contains(&Alert::EarlierRemovalNotPublished {
                    app_id: removed,
                    distrust_from: earlier,
                    published: later,
                })
        );
        // A purge makes room: the version it signs carries the earlier time, and is published.
        let purged = signer
            .purge_removed((0xf0_u128 << 120 | 1).to_be_bytes())
            .await
            .unwrap();
        let time = purged
            .body()
            .removed
            .iter()
            .find(|r| r.app_id == removed)
            .map(|r| r.distrust_from);
        assert_eq!(time, Some(earlier));
        signer.resume().await.unwrap();
        assert_eq!(
            files.files.lock().unwrap().get(IDENTITY_PATH).cloned(),
            Some(serde_json::to_vec(purged.signed()).unwrap())
        );
    }

    #[tokio::test]
    async fn test_records_behind_publish_nothing() {
        // Records behind a newer version of this install's own publish nothing over the
        // Homeserver's copy, whatever else waits: its backup wasn't written (Dispatch wire
        // 3.13).
        let (mut signer, _, files, _) = enrolled_signer().await;
        files.files.lock().unwrap().remove(IDENTITY_PATH);
        signer.state.newest.as_mut().unwrap().published = false;
        signer.state.records_behind = Some(9);
        assert_eq!(
            signer.publish().await.unwrap_err(),
            Refusal::RecordsBehind { version: 9 }.into()
        );
        assert!(files.files.lock().unwrap().get(IDENTITY_PATH).is_none());
        signer.state.records_behind = None;
        signer.publish().await.unwrap();
        assert!(files.files.lock().unwrap().get(IDENTITY_PATH).is_some());
    }

    #[test]
    fn test_delivery_refused_for_good_takes_only_what_binds_the_bytes() {
        let dispatch = |status: u16, code: ErrorCode| ClientError::Dispatch {
            status,
            code,
            message: String::new(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        };
        for error in [
            dispatch(400, ErrorCode::BadRequest),
            dispatch(413, ErrorCode::TooLarge),
            ClientError::BodyOverCap { cap: 1 },
        ] {
            assert!(delivery_refused_for_good(&error), "{error:?}");
        }
        for error in [
            ClientError::BodyUnread {
                status: 413,
                code: ErrorCode::TooLarge,
                retry_after: None,
            },
            dispatch(409, ErrorCode::Conflict),
            dispatch(503, ErrorCode::Unavailable),
            ClientError::BadServiceSignature { status: 400 },
        ] {
            assert!(!delivery_refused_for_good(&error), "{error:?}");
        }
    }

    #[test]
    fn test_sealed_backup_holds_the_signed_delivery_and_its_original_account() {
        use pubky_dispatch_core::keys::IdentityKey;
        use pubky_dispatch_core::records::{Limits, SignerRecords};

        let key = IdentityKey::from_secret([31; 32]);
        let mut body = IdentityBody::first(
            key.public(),
            [1; 16],
            Inbox::new("https://dispatch.example", [32; 32]),
            IdentityPolicy::default(),
        );
        let first = IdentityDoc::sign(&key, body.clone()).unwrap();
        let prev = Some(first.hash());
        body.version += 1;
        let doc = IdentityDoc::sign(&key, body.clone()).unwrap();
        let account = Service {
            origin: doc.inbox().url.clone(),
            service_key: doc.inbox().service_key,
            created: 23,
            limits: Limits::default(),
        };
        let records = SignerRecords::new(
            key.clone(),
            doc.clone(),
            account.created,
            &[],
            &[],
            account.limits,
            &[],
            prev,
        )
        .unwrap();
        let sealed = SignerBackup::seal(&key, &records).unwrap();
        let view = BackupView::of(&sealed.open(&key).unwrap());
        assert!(view.holds_delivery(doc.signed(), prev, &account));
        body.record_max_age = Some(60);
        let other = IdentityDoc::sign(&key, body).unwrap();
        assert!(!view.holds_delivery(other.signed(), prev, &account));
        assert!(!view.holds_delivery(doc.signed(), None, &account));
        assert!(!view.holds_delivery(doc.signed(), Some([0; 32]), &account));
        assert!(!view.holds_delivery(
            doc.signed(),
            prev,
            &Service {
                created: 24,
                ..account
            }
        ));
    }

    #[tokio::test]
    async fn test_backup_retry_preserves_an_unmatched_saved_delivery() {
        for step in [DeliverStep::Signed, DeliverStep::BackupWritten] {
            let (mut signer, store, files, transport) = enrolled_signer().await;
            let original = files.files.lock().unwrap()[SIGNER_BACKUP_PATH].clone();
            let (candidate, mut flow) = signer
                .next_version(&signer.signing_key().unwrap(), |body| {
                    body.record_max_age = Some(60)
                })
                .unwrap();
            let Flow::Deliver {
                backup,
                step: saved_step,
                ..
            } = &mut flow
            else {
                panic!("expected delivery");
            };
            *backup = Some(serde_json::from_slice(&original).unwrap());
            *saved_step = step;
            let mut state = signer.state.clone();
            state.signed_through = candidate.version();
            signer.commit(state, Some(flow)).await.unwrap();
            let ns = state::signer_namespace(&signer.identity());
            let pending = store.scan(&ns, b"", None, 10).unwrap();
            let Signer {
                env,
                keyring,
                store: owned,
                ..
            } = signer;
            drop(owned);
            let mut reopened = Signer::open(env, keyring).await.unwrap();
            let writes = files.writes.load(Ordering::Relaxed);
            let requests = transport.requests().len();
            assert_eq!(
                reopened.resume().await,
                Err(RecordsFault::Damaged("backup differs from pending delivery").into())
            );
            assert_eq!(files.writes.load(Ordering::Relaxed), writes);
            assert_eq!(transport.requests().len(), requests);
            assert_eq!(files.files.lock().unwrap()[SIGNER_BACKUP_PATH], original);
            assert_eq!(store.scan(&ns, b"", None, 10).unwrap(), pending);
        }
    }

    #[test]
    fn test_identity_cap_keeps_its_headroom() {
        let limit = identity_limit().unwrap();
        assert!(!over_cap(limit - CAP_HEADROOM, limit, CAP_HEADROOM));
        assert!(over_cap(limit - CAP_HEADROOM + 1, limit, CAP_HEADROOM));
        assert!(over_cap(limit, limit, CAP_HEADROOM));
        // Plain cap allows up to `limit`, not more.
        assert!(!over_cap(limit, limit, 0));
        assert!(over_cap(limit + 1, limit, 0));
    }

    /// A removal's state and body at version 99,999 and data epoch 99: `listed` apps listed,
    /// the first with an open renewal, one removed app ([6; 16]) with three closed entries,
    /// and an inbox URL longer by `pad` characters. Tombstones come from [`tombstones`].
    fn removal_at_roll_over(listed: u128, pad: usize) -> (SignerState, IdentityBody) {
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let mut body = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox {
                url: format!("https://{}dispatch.example", "a".repeat(pad)),
                service_key: [5; 32],
            },
            IdentityPolicy::default(),
        );
        body.version = 99_999;
        body.data_epoch = 99;
        body.apps = (0..listed)
            .map(|i| pubky_dispatch_core::records::ListedApp {
                app_id: (1_000 + i).to_be_bytes(),
                cert: [9; 32],
            })
            .collect();
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: [6; 16],
            distrust_from: 1_800_000_000_000,
        });
        body.renewed = (0..3)
            .map(|j| pubky_dispatch_core::records::RenewedCert {
                app_id: [6; 16],
                cert: [j; 32],
                until: Some(1_700_000_000_000 + u64::from(j)),
            })
            .collect();
        if listed > 0 {
            body.renewed
                .push(pubky_dispatch_core::records::RenewedCert {
                    app_id: 1_000_u128.to_be_bytes(),
                    cert: [8; 32],
                    until: None,
                });
        }
        (SignerState::new(key.public(), [4; 16]), body)
    }

    /// `n` tombstones: the removed app's, then purged apps'.
    fn tombstones(n: u128) -> Vec<[u8; 16]> {
        std::iter::once([6; 16])
            .chain((1..n).map(|i| (1_000_000 + i).to_be_bytes()))
            .collect()
    }

    /// The removals at the edge of the move-enrollment cap: for each URL pad, which moves the
    /// edge across every byte of a tombstone's width, the most tombstones with which the
    /// removal still fits `SizeCheck::Growing`, and the body it keeps (Dispatch wire 3.3).
    /// With one tombstone more, dropping entries cannot bring a future move's enrollment under
    /// cap, so the removal is still signed (never refused for a future move) and keeps all of
    /// `[6; 16]`'s closed entries because the conservatively priced delivery already fits.
    fn removals_at_the_cap(listed: u128) -> Vec<(SignerState, IdentityBody)> {
        let prev = [8; 32];
        let mut previous = None;
        (0..48)
            .map(|pad| {
                let (mut state, body) = removal_at_roll_over(listed, pad);
                let mut fits_move = |count| {
                    state.tombstones = tombstones(count);
                    let kept = Signer::select_removal_entries(&state, body.clone(), prev).unwrap();
                    Signer::over_limit(&state, &kept, SizeCheck::Growing)
                        .unwrap()
                        .is_none()
                };
                // One more byte of URL usually leaves the same number of tombstones.
                // Use that count only if this pad still straddles the cap there.
                let low = previous
                    .filter(|&n| fits_move(n) && !fits_move(n + 1))
                    .unwrap_or_else(|| {
                        let (mut low, mut high): (u128, u128) = (1, 12_000);
                        while low < high {
                            let mid = (low + high).div_ceil(2);
                            if fits_move(mid) {
                                low = mid;
                            } else {
                                high = mid - 1;
                            }
                        }
                        low
                    });
                previous = Some(low);
                assert!(low > 1 && low < 12_000, "pad {pad}");
                // One tombstone over the move cap: dropping buys no enrollment fit while the
                // conservatively priced delivery already fits, so all closed entries of `[6; 16]`
                // are kept and `SizeCheck::Growing` still reports the enrollment over cap.
                state.tombstones = tombstones(low + 1);
                let over = Signer::select_removal_entries(&state, body.clone(), prev).unwrap();
                assert_eq!(over.renewed, body.renewed, "pad {pad}");
                assert!(matches!(
                    Signer::over_limit(&state, &over, SizeCheck::Growing).unwrap(),
                    Some(Measure {
                        body: SizedBody::Enrollment,
                        ..
                    })
                ));
                assert_eq!(
                    Signer::over_limit(&state, &over, SizeCheck::LeaveRemovalRoom).unwrap(),
                    None,
                    "pad {pad}"
                );
                state.tombstones = tombstones(low);
                let kept = Signer::select_removal_entries(&state, body.clone(), prev).unwrap();
                (state, kept)
            })
            .collect()
    }

    /// [`removals_at_the_cap`] with 50 apps listed, computed once for the tests that use it.
    static REMOVALS_WITH_APPS_LISTED: std::sync::LazyLock<Vec<(SignerState, IdentityBody)>> =
        std::sync::LazyLock::new(|| removals_at_the_cap(50));

    /// A restore signs the removal again as its own version, 100,000, a digit longer. With
    /// conservative counter pricing it fits both `LeaveRemovalRoom` and `Growing` whatever
    /// the removal kept (Dispatch wire 3.3, 3.13).
    fn assert_restore_fits(removals: &[(SignerState, IdentityBody)], listed: u128) {
        for (state, kept) in removals {
            let mut own = kept.clone();
            own.version += 1;
            assert_eq!(
                Signer::over_limit(state, &own, SizeCheck::LeaveRemovalRoom).unwrap(),
                None,
                "{listed} listed"
            );
            assert_eq!(
                Signer::over_limit(state, &own, SizeCheck::Growing).unwrap(),
                None,
                "{listed} listed"
            );
        }
    }

    #[test]
    fn test_removal_leaves_room_for_its_restore_at_a_counter_roll_over() {
        assert_restore_fits(&REMOVALS_WITH_APPS_LISTED, 50);
    }

    #[test]
    fn test_removal_with_no_app_listed_leaves_room_for_its_restore_at_a_counter_roll_over() {
        assert_restore_fits(&removals_at_the_cap(0), 0);
    }

    #[test]
    fn test_removal_at_the_cap_leaves_room_for_the_versions_after_it() {
        // After a removal signed at the edge of the cap: the closing of the open renewal,
        // an epoch completion, and a purge of the removed app all fit both `LeaveRemovalRoom`
        // and `Growing` (Dispatch wire 3.3, 3.7).
        for (state, kept) in REMOVALS_WITH_APPS_LISTED.iter() {
            let mut closing = kept.clone();
            closing.version += 1;
            for entry in &mut closing.renewed {
                entry.until.get_or_insert(1_800_000_000_000);
            }
            let mut completion = kept.clone();
            completion.version += 1;
            completion.data_epoch += 1;
            let mut purge = kept.clone();
            purge.version += 1;
            purge.removed.retain(|r| r.app_id != [6; 16]);
            purge.renewed.retain(|r| r.app_id != [6; 16]);
            for version in [&closing, &completion, &purge] {
                assert_eq!(
                    Signer::over_limit(state, version, SizeCheck::LeaveRemovalRoom).unwrap(),
                    None
                );
                assert_eq!(
                    Signer::over_limit(state, version, SizeCheck::Growing).unwrap(),
                    None
                );
            }
        }
    }

    #[test]
    fn test_identity_headroom_holds_a_roll_over() {
        // A version measured at 99, data epoch 99, its renewal open; its closing at version
        // 100, data epoch 100 in a rotation: the delivery grows, by no more than the
        // headroom kept for it.
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let mut body = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox {
                url: "https://dispatch.example".into(),
                service_key: [5; 32],
            },
            IdentityPolicy::default(),
        );
        body.renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: [6; 16],
                cert: [7; 32],
                until: Some(0),
            });
        let measure = |version: u64, epoch: u64| {
            let mut at = body.clone();
            at.version = version;
            at.data_epoch = epoch;
            let state = SignerState::new(key.public(), [4; 16]);
            measures(&state, &at, Some([8; 32])).unwrap()
        };
        for (before, after) in [(9, 10), (99, 100), (999, 1000), (9_999, 10_000)] {
            for (measured, closing) in measure(before, before)
                .into_iter()
                .zip(measure(after, after))
            {
                assert!(closing.bytes > measured.bytes);
                assert!(
                    closing.bytes - measured.bytes <= CAP_HEADROOM,
                    "{before}: {measured:?} to {closing:?}"
                );
            }
        }
    }

    #[test]
    fn test_identity_measures_are_the_bodies_as_sent() {
        // The sizes `next_version` checks before signing: the delivery's, byte for byte, and a
        // move's enrollment's at the longest origin a Dispatch may have, with every App ID
        // revoked, those of the records and of `removed`, and those of the listed apps, as if
        // revoked already. So it is never below a real move's, and above it by those IDs.
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let mut body = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox {
                url: "https://dispatch.example".into(),
                service_key: [5; 32],
            },
            IdentityPolicy::default(),
        );
        // A departed app the records don't hold yet, beside one they do.
        for app_id in [[9; 16], [11; 16]] {
            body.removed.push(pubky_dispatch_core::records::RemovedApp {
                app_id,
                distrust_from: 0,
            });
        }
        body.apps.push(pubky_dispatch_core::records::ListedApp {
            app_id: [12; 16],
            cert: [13; 32],
        });
        let mut state = SignerState::new(key.public(), [4; 16]);
        state.tombstones = vec![[9; 16], [10; 16]];
        let doc = IdentityDoc::sign(&key, body.clone()).unwrap();
        let delivery = IdentityDelivery {
            identity: doc.signed().clone(),
            prev: Some([6; 32]),
        };
        let host = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let origin = format!("https://{host}:65535");
        assert_eq!(origin.len(), pubky_dispatch_core::net::MAX_ORIGIN_LEN);
        let service = pubky_dispatch_core::keys::IdentityKey::from_secret([5; 32]);
        let now = pubky_dispatch_core::time::MAX_TIME_MS
            - pubky_dispatch_core::records::ACCOUNT_OBSERVATION_VALIDITY_MS;
        let mut observation_body = pubky_dispatch_core::records::AccountObservationBody {
            identity: key.public(),
            origin: origin.clone(),
            service_key: service.public(),
            store_id: [8; 16],
            association: pubky_dispatch_core::records::AccountAssociation::Mark,
            created: Some(now),
            erased_at: Some(now),
            observed_at: now,
            expires_at: pubky_dispatch_core::time::MAX_TIME_MS,
        }
        .to_json()
        .unwrap();
        observation_body.resize(
            pubky_dispatch_core::records::MAX_ACCOUNT_OBSERVATION_BYTES,
            b' ',
        );
        let path = format!("/v1/{}/account", key.id());
        let timestamp = "2026-01-01T00:00:00Z";
        let request_signature = pubky_dispatch_core::http::sign_request(
            &key,
            &pubky_dispatch_core::http::RequestTarget {
                method: "GET",
                path_and_query: &path,
                origin: &origin,
                body: b"",
            },
            &pubky_dispatch_core::http::RequestHeaders {
                identity: key.id(),
                timestamp: timestamp.into(),
                app: None,
                cert: None,
                invite_code: None,
                created: None,
            },
        );
        let signature = pubky_dispatch_core::enc::b64(&request_signature);
        let identity = key.id();
        let headers = pubky_dispatch_core::http::ReceivedHeaders::of([
            ("Dispatch-Identity", identity.as_bytes()),
            ("Dispatch-Timestamp", timestamp.as_bytes()),
            ("Dispatch-Signature", signature.as_bytes()),
        ]);
        let response_signature = pubky_dispatch_core::http::sign_response(
            &service,
            &pubky_dispatch_core::http::ResponseParts {
                status: 200,
                request: pubky_dispatch_core::http::ReceivedRequest {
                    method: "GET",
                    path_and_query: &path,
                    origin: &origin,
                    body: pubky_dispatch_core::http::BodyField::read(b""),
                    headers: &headers,
                },
                server_time: &pubky_dispatch_core::time::rfc3339(now),
                head: None,
                body: &observation_body,
            },
        );
        let observation = pubky_dispatch_core::records::CarriedAccountObservation {
            body: observation_body,
            sig: response_signature,
            request_timestamp: timestamp.into(),
            request_signature,
        }
        .verify(&key.public(), &origin)
        .unwrap();
        let request = |revoked: Vec<[u8; 16]>| {
            let enrollment = pubky_dispatch_core::records::Enrollment::sign(
                &key,
                EnrollmentBody {
                    identity: key.public(),
                    origin: origin.clone(),
                    nonce: [1; 16],
                    intent: observation.enrollment_intent().unwrap(),
                    policy: body.policy,
                    identity_doc: Some(doc.signed().clone()),
                    revoked_apps: Some(revoked),
                },
            )
            .unwrap();
            serde_json::json!({ "enrollment": enrollment.signed() }).to_string()
        };
        let real = request(vec![[9; 16], [10; 16], [11; 16]]);
        let request = request(vec![[9; 16], [10; 16], [11; 16], [12; 16]]);
        let measured = measures(&state, &body, Some([6; 32])).unwrap();
        assert!(measured[1].bytes > real.len());
        assert_eq!(
            measured,
            [
                Measure {
                    body: SizedBody::Delivery,
                    bytes: delivery.to_json().len(),
                    limit: identity_limit().unwrap(),
                },
                Measure {
                    body: SizedBody::Enrollment,
                    bytes: request.len(),
                    limit: enrollment_limit().unwrap(),
                },
            ]
        );
    }

    #[test]
    fn test_status_follows_the_signing_gate() {
        let mut state = SignerState::new([1; 32], [2; 16]);
        assert_eq!(status_of(&state), SignerStatus::Enrolling);
        // A held alarm reads as one also once a delivery confirmed the Dispatch.
        state.alert(Alert::Equivocation {
            source: Source::Homeserver,
            version: 2,
        });
        assert_eq!(status_of(&state), SignerStatus::Alarm);
        state.alerts.clear();
        state.dispatch_unconfirmed = true;
        assert_eq!(status_of(&state), SignerStatus::Alarm);
        state.records_behind = Some(9);
        assert_eq!(
            status_of(&state),
            SignerStatus::RecordsBehind { version: 9 }
        );
        state.managed_by = Some([7; 16]);
        assert_eq!(
            status_of(&state),
            SignerStatus::ManagedBy { install: [7; 16] }
        );
        let mut state = SignerState::new([1; 32], [2; 16]);
        state.taking_over = true;
        assert_eq!(status_of(&state), SignerStatus::TakingOver);
        // Also once it ended without winning, until what it received is deleted.
        state.managed_by = Some([7; 16]);
        assert_eq!(status_of(&state), SignerStatus::TakingOver);
    }

    /// Build a body padded right up to `SizeCheck::LeaveRemovalRoom` (conservatively priced
    /// delivery within `CAP_HEADROOM` of `PUT /identity`'s 256 KiB cap), starting at version 1,
    /// data_epoch 1, with two listed apps (one with an open renewal, one with no renewal
    /// history at all) and `removed` closed renewals.
    fn body_at_delivery_boundary() -> (SignerState, IdentityBody) {
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let app_a = [0x11; 16];
        let app_b = [0x22; 16];
        let mut body = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox {
                url: "https://dispatch.example".into(),
                service_key: [5; 32],
            },
            IdentityPolicy::default(),
        );
        body.apps.push(pubky_dispatch_core::records::ListedApp {
            app_id: app_a,
            cert: [0xA1; 32],
        });
        body.apps.push(pubky_dispatch_core::records::ListedApp {
            app_id: app_b,
            cert: [0xB1; 32],
        });
        // `app_a` has an open renewal; `app_b` has none.
        body.renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: app_a,
                cert: [0xA0; 32],
                until: None,
            });
        let limit = identity_limit().unwrap();
        let state = SignerState::new(key.public(), [4; 16]);
        // Binary search the maximum number of closed renewals of `app_a` that still leaves
        // removal room, then pad the inbox URL to reach within a few bytes of the exact edge.
        let with_entries = |count: u32| {
            let mut candidate = body.clone();
            for n in 0..count {
                let mut cert = [0u8; 32];
                cert[..4].copy_from_slice(&n.to_be_bytes());
                candidate
                    .renewed
                    .push(pubky_dispatch_core::records::RenewedCert {
                        app_id: app_a,
                        cert,
                        until: Some(1_700_000_000_000),
                    });
            }
            candidate
        };
        let (mut low, mut high) = (0u32, 2_000u32);
        while low < high {
            let mid = (low + high).div_ceil(2);
            let candidate = with_entries(mid);
            if Signer::over_limit(&state, &candidate, SizeCheck::LeaveRemovalRoom)
                .unwrap()
                .is_none()
            {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let mut at_edge = with_entries(low);
        // Fine-tune with inbox URL length so priced delivery sits right at `limit - CAP_HEADROOM`.
        for pad in (1..=180usize).rev() {
            let mut labels = Vec::new();
            let mut rem = pad;
            for ch in ['a', 'b', 'c'] {
                if rem == 0 {
                    break;
                }
                let len = rem.min(60);
                labels.push(ch.to_string().repeat(len));
                rem -= len;
            }
            labels.push("example".into());
            let url = format!("https://{}", labels.join("."));
            at_edge.inbox.url = url;
            let priced = priced_for_removal(&at_edge);
            let bytes = delivery_measure(&priced, FULL_PREV).unwrap().unwrap().bytes;
            if bytes + CAP_HEADROOM <= limit {
                assert!(
                    limit - (bytes + CAP_HEADROOM) <= 12,
                    "expected near exact delivery boundary, slack = {}",
                    limit - (bytes + CAP_HEADROOM)
                );
                return (state, at_edge);
            }
        }
        panic!("could not reach delivery boundary")
    }

    #[test]
    fn test_conservative_pricing_leaves_room_for_removal_at_max_counters() {
        // A non-removal version at the exact `SizeCheck::LeaveRemovalRoom` boundary (starting
        // at version 1, data_epoch 1, prev: None) still leaves enough room for a subsequent
        // removal of an app with zero renewal history, even with `version` and `data_epoch`
        // jumped all the way to `MAX_INT` and a full 43-char `prev` hash (Dispatch spec 19
        // question 26; Dispatch wire 3.3).
        let (state, at_edge) = body_at_delivery_boundary();
        assert_eq!(
            Signer::over_limit(&state, &at_edge, SizeCheck::LeaveRemovalRoom).unwrap(),
            None
        );
        // One more entry pushes conservatively priced delivery past `LeaveRemovalRoom`.
        let mut over = at_edge.clone();
        over.renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: [0x11; 16],
                cert: [0xFF; 32],
                until: Some(1_700_000_000_000),
            });
        assert!(matches!(
            Signer::over_limit(&state, &over, SizeCheck::LeaveRemovalRoom).unwrap(),
            Some(Measure {
                body: SizedBody::Delivery,
                ..
            })
        ));

        // Remove `app_b` (zero renewal history) at maximum counters and full `prev` hash.
        let mut removed = at_edge;
        removed.version = pubky_dispatch_core::json::MAX_INT;
        removed.data_epoch = pubky_dispatch_core::json::MAX_INT;
        removed.apps.retain(|a| a.app_id != [0x22; 16]);
        removed
            .removed
            .push(pubky_dispatch_core::records::RemovedApp {
                app_id: [0x22; 16],
                distrust_from: pubky_dispatch_core::time::MAX_TIME_MS,
            });
        let selected = Signer::select_removal_entries(&state, removed, [7; 32]).unwrap();
        let delivery = delivery_measure(&selected, Some([7; 32])).unwrap().unwrap();
        assert!(delivery.bytes <= delivery.limit);
        // Even with the other app's open renewal closed, delivery still leaves removal room.
        assert_eq!(
            Signer::over_limit(&state, &selected, SizeCheck::LeaveRemovalRoom).unwrap(),
            None
        );
    }

    #[test]
    fn test_boundary_every_version_kind() {
        // Exercise the exact boundary (pass vs refuse) for each version kind: approval,
        // renewal opening, renewal closing, epoch completion, at-service key recovery,
        // restore, purge, hand-over offer, provider-loss recovery, and removal (Dispatch spec
        // 12.5, 12.6, 12.8, 19 question 26; Dispatch wire 3.3, 3.7).
        let (state, at_delivery_edge) = body_at_delivery_boundary();
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret([3; 32]);
        let base_doc = IdentityDoc::sign(&key, at_delivery_edge.clone()).unwrap();

        // At the delivery edge (~256 KiB delivery), MoveEnrollment is far over 256 KiB.
        assert!(matches!(
            Signer::over_limit(&state, &at_delivery_edge, SizeCheck::Growing).unwrap(),
            Some(Measure {
                body: SizedBody::Enrollment,
                ..
            })
        ));

        // 1. Approval (Growing): refused on Enrollment when move enrollment exceeds cap.
        let mut approval = at_delivery_edge.clone();
        approval.apps.push(pubky_dispatch_core::records::ListedApp {
            app_id: [0x33; 16],
            cert: [0xC1; 32],
        });
        assert!(matches!(
            Signer::measured(&state, approval, SizeCheck::Growing),
            Err(SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Delivery,
                ..
            }))
        ));

        // 2. Renewal opening (Growing): refused when over budget.
        let mut renewal_open = at_delivery_edge.clone();
        renewal_open
            .renewed
            .push(pubky_dispatch_core::records::RenewedCert {
                app_id: [0x22; 16],
                cert: [0xB0; 32],
                until: None,
            });
        assert!(matches!(
            Signer::measured(&state, renewal_open, SizeCheck::Growing),
            Err(SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Delivery,
                ..
            }))
        ));

        // 3. Renewal closing (LeaveRemovalRoom): passes even with MoveEnrollment over cap.
        let closed = Signer::body_on(
            &state,
            &base_doc,
            |b| {
                for entry in &mut b.renewed {
                    entry.until.get_or_insert(1_800_000_000_000);
                }
            },
            SizeCheck::LeaveRemovalRoom,
        )
        .unwrap();
        assert!(closed.renewed.iter().all(|r| r.until.is_some()));

        // 4. Epoch completion (LeaveRemovalRoom): passes even with MoveEnrollment over cap.
        let epoch_done = Signer::body_on(
            &state,
            &base_doc,
            |b| b.data_epoch += 1,
            SizeCheck::LeaveRemovalRoom,
        )
        .unwrap();
        assert_eq!(epoch_done.data_epoch, 2);

        // 5. Restore & 6. At-service key recovery & 7. Hand-over sending check
        // (LeaveRemovalRoom): all pass at the delivery edge even when MoveEnrollment is over cap.
        let restored =
            Signer::body_on(&state, &base_doc, |_| {}, SizeCheck::LeaveRemovalRoom).unwrap();
        assert_eq!(restored.version, 2);
        Signer::measured(
            &state,
            at_delivery_edge.clone(),
            SizeCheck::LeaveRemovalRoom,
        )
        .unwrap();

        // 8. Removal (select_removal_entries): passes at the delivery edge even when
        // MoveEnrollment is over cap and `app_b` has zero renewal history to drop.
        let removed = Signer::body_on(
            &state,
            &base_doc,
            |b| {
                b.apps.retain(|a| a.app_id != [0x22; 16]);
                b.removed.push(pubky_dispatch_core::records::RemovedApp {
                    app_id: [0x22; 16],
                    distrust_from: 1_800_000_000_000,
                });
                b.data_epoch += 1;
            },
            SizeCheck::LeaveRemovalRoom,
        )
        .unwrap();
        let removed_doc = IdentityDoc::sign(&key, removed).unwrap();

        // 9. Purge (LeaveRemovalRoom): passes after removal even while MoveEnrollment is over cap.
        let purged = Signer::body_on(
            &state,
            &removed_doc,
            |b| b.removed.retain(|r| r.app_id != [0x22; 16]),
            SizeCheck::LeaveRemovalRoom,
        )
        .unwrap();
        assert!(purged.removed.is_empty());

        // 10. Provider-loss recovery (measured_recovery): passes at delivery edge with
        // MoveEnrollment over cap and even when a longer origin uses up removal room (leaving
        // IdentityNearLimit to be raised on delivery); refuses only when its own delivery or
        // loss enrollment exceeds 256 KiB.
        let mut recovery = at_delivery_edge.clone();
        recovery.generation = 2;
        recovery.recovery_from = Some(1);
        // Same-length origin passes (delivery fits, loss enrollment is tiny).
        Signer::measured_recovery(&state, recovery.clone()).unwrap();
        // Longer origin crosses LeaveRemovalRoom (no removal room left), yet its own
        // `PUT /identity` delivery (`prev: None`) still fits 256 KiB -> passes!
        let mut tighter_recovery = recovery.clone();
        let mut len = 1usize;
        loop {
            tighter_recovery.inbox.url = format!("https://{}.example", "z".repeat(len));
            if Signer::over_limit(&state, &tighter_recovery, SizeCheck::LeaveRemovalRoom)
                .unwrap()
                .is_some()
            {
                break;
            }
            len += 1;
            assert!(len < 240, "expected LeaveRemovalRoom to trip below 256 KiB");
        }
        Signer::measured_recovery(&state, tighter_recovery).unwrap();
        // Origin long enough to push its own `PUT /identity` delivery past 256 KiB -> refused.
        let mut over_own_cap = recovery.clone();
        over_own_cap.inbox.url = format!("https://{}.example", "z".repeat(len + 200));
        assert!(matches!(
            Signer::measured_recovery(&state, over_own_cap),
            Err(SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Delivery,
                ..
            }))
        ));
        // Too many tombstones pushes loss enrollment past 256 KiB -> refused on Enrollment.
        let mut huge_tombstones = state;
        for n in 0..7_000u128 {
            huge_tombstones.tombstones.push((10_000 + n).to_be_bytes());
        }
        assert!(matches!(
            Signer::measured_recovery(&huge_tombstones, recovery),
            Err(SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Enrollment,
                ..
            }))
        ));
    }
}
