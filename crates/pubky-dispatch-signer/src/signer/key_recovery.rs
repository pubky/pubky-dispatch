//! Recovering with the identity key alone (Dispatch spec 12.8 "Recovering with the key alone";
//! Dispatch wire 3.13 "Restoring").
//!
//! When the signer backup is missing, doesn't open, or is stale, a holder of the identity key
//! still takes the identity back: the install rebuilds the records from what the key verifies
//! and signs the next version on the copy of `identity.json` the account's service holds,
//! naming itself, with the same content. The service's compare-and-swap decides between it
//! and any other install, as for every racing delivery.
//!
//! First a read-only survey ([`Signer::survey_key_recovery`], [`Signer::survey_key_recovery_new`])
//! shows the user what the recovery does: the service, the version it builds on and the install
//! that version names, each listed app's fate, and what the backup held. The user confirms
//! that survey, as a whole: a recovery whose survey reads otherwise when it signs is refused
//! ([`KeyRecoveryStop::SurveyChanged`]).
//!
//! It goes ahead only when:
//!
//! 1. the service the newest copy the key signed names (on the Homeserver, in a backup that
//!    opens, in this install's records) serves the account: an authenticated account read
//!    shows it, and `GET /apps` answers `200`;
//! 2. the service's copy verifies, and names that origin and the key that signed its answers,
//!    which the recovery keeps as the account's key;
//! 3. nothing shows a newer copy than the service's: not the Homeserver's copy, not this
//!    install's own records, nor a backup above it.
//!
//! What it takes:
//!
//! - the App IDs revoked for good, from the copies' `removed`, every backup that opens, this
//!   install's records, and what `GET /apps` shows revoked, departed, or kept with no record,
//!   the last as far as a move's enrollment can still carry them;
//! - the certificates from every backup that opens, whatever its age, this install's records,
//!   each app's own record on the Homeserver, and last the certificate `GET /apps` shows for
//!   the app, where it is the one the copy lists. An app whose certificate isn't found is
//!   revoked, and approved again under a new key; an earlier certificate in `renewed` that
//!   isn't found loses its entry (Dispatch wire 3.3, 3.8);
//! - for a revocation in progress, the earliest time to distrust the app from that any backup
//!   or copy shows;
//! - the limits, from an `existing` enrollment at the account, which changes nothing there
//!   (Dispatch wire 3.7), committed before it is sent and sent again with the same bytes.
//!
//! The records and the version are committed together. Its backup is written once that
//! delivery has won, as for every racing delivery; while the version names a certificate
//! this install doesn't hold, none can be sealed, and the version after it, which removes
//! those apps and drops those entries, comes before every other one.
//!
//! Where that recovery can't go ahead, or the user prefers, the key alone also declares a
//! provider loss at a service the user picks, from whatever the store holds
//! ([`Signer::survey_provider_loss_with_key`], [`Signer::declare_provider_loss_with_key`]):
//! it builds on the highest copy the key signed that any source shows, and starts the next
//! generation there (Dispatch spec 12.6, 12.8).

mod cancellation;
mod first_enrollment;
pub use first_enrollment::FirstEnrollmentRestore;

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::store::OwnedStoreHandle;
use pubky_dispatch_core::enc::{hash, lp, random_bytes, u64be};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, AppCert, AppClient, AppRecord, CLOCK_TOLERANCE_MS,
    Enrollment, EnrollmentAnswer, EnrollmentBody, IdentityBody, IdentityDoc, IdentityPolicy,
    Limits, ListedApp, RemovedApp, RenewedCert, SIGNER_BACKUP_PATH, app_record_path,
};
use pubky_dispatch_core::sig::SignedDoc;

use super::clients::{RequestClient, Target};
use super::restore::{
    KeptCopy, RestoreLocal, SavedTakeOver, backup_unknown, check_local_restore, local_damage,
    no_copy,
};
use super::revocation::UserConfirmed;
use super::role::check_own;
use super::{CAP_HEADROOM, Signer, SignerEnv, enrollment_limit, gate};
use crate::alert::Alert;
use crate::error::{KeyRecoveryStop, RecordsFault, Refusal, Result, SignerError};
use crate::key::{BackupView, IdentityKeyring};
use crate::state::{
    self, DeliverStep, Flow, KeyEnrollmentStep, KeyLoss, Newest, RecoveryEnrollment, Service,
    SignerState,
};

/// What a recovery with the identity key alone would do, read before the user confirms it
/// (Dispatch spec 12.8). Reading it writes nothing.
#[derive(Clone, Debug)]
pub struct KeyRecoverySurvey {
    /// The service the recovery goes to: the one the newest copy of `identity.json` names.
    pub origin: String,
    /// The version of the service's copy, which the recovery builds on.
    pub version: u64,
    /// Its generation, which the recovery keeps.
    pub generation: u64,
    /// The install that copy names: once the recovery's version is delivered, it and every
    /// other install stop signing.
    pub signer: [u8; 16],
    /// Each app that copy lists, and what becomes of it.
    pub apps: Vec<([u8; 16], AppFate)>,
    /// The apps whose earlier certificate in `renewed` isn't found. The entry goes. A
    /// removed app's certificate then counts through its removal cutoff (Dispatch wire 3.8).
    pub renewals_dropped: Vec<[u8; 16]>,
    /// The App IDs kept revoked for good, ascending.
    pub revoked: Vec<[u8; 16]>,
    /// What the signer backup on the Homeserver holds.
    pub backup: BackupFound,
    /// What the recovery does: at the service, or a provider loss.
    pub kind: KeyRecoveryKind,
    /// Whether the user supplied the origin for this survey or for first setup when
    /// discovery found an account and no other copy named a service (Dispatch spec 12.8).
    pub origin_supplied: bool,
    /// The key the service at `origin` signs with: for a provider loss, the one its account
    /// discovery showed, which every answer there must be signed with; at the service, the
    /// one its copy names.
    pub service_key: [u8; 32],
    identity: [u8; 32],
    copy: [u8; 32],
    /// What the account discovery at `origin` showed: its association and creation.
    discovery: Vec<u8>,
    /// The earlier certificates in `renewed` that go, by document hash.
    certs_dropped: Vec<[u8; 32]>,
    /// For apps the copy removes, the earlier times picked to distrust them from, which the
    /// version signed takes.
    earlier: Vec<RemovedApp>,
    /// The highest version any source showed, which the version signed is above.
    versions: u64,
    /// For a provider loss, what it read, which the declaration acts on.
    carried: Option<Carried>,
    /// The hash of the backup's bytes when it matches the service's copy: a restore in the
    /// recovery's place takes that backup, so the confirmation binds it.
    matched_backup: Option<[u8; 32]>,
    /// With a matching backup, the hash of the Homeserver's `identity.json` the identity key
    /// signed, or none: the takeover keeps its removals and earliest times, so the
    /// confirmation binds it too.
    matched_published: Option<[u8; 32]>,
    /// The install the matching backup's version names, which `matched_backup` binds.
    matched_signer: Option<[u8; 16]>,
    digest: [u8; 32],
}

/// Whether the backup `view` matches `copy`, the copy of the service that serves the account
/// created at `created`: it holds that copy or the version after it, for that account, at
/// that service and generation (Dispatch spec 12.8). The survey shows a backup matching only
/// by this, and a restore takes only such a backup.
fn backup_matches(view: &BackupView, copy: &IdentityDoc, created: u64) -> bool {
    // A successor is a higher version than the one it builds on (Dispatch wire 7.4.2).
    let successor = view.prev == Some(copy.hash()) && view.identity_doc.version() > copy.version();
    (view.identity_doc.hash() == copy.hash() || successor)
        && view.account_created == created
        && view.identity_doc.inbox() == copy.inbox()
        && view.identity_doc.generation() == copy.generation()
}

/// What a provider loss's survey read ([`LossPlan`]), carried to the declaration with the
/// user's confirmation of it. Surveys compare by everything they show, not by what this holds.
#[derive(Clone)]
struct Carried(std::sync::Arc<LossPlan>);

impl PartialEq for KeyRecoverySurvey {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            origin,
            version,
            generation,
            signer,
            apps,
            renewals_dropped,
            revoked,
            backup,
            kind,
            origin_supplied,
            service_key,
            identity,
            copy,
            discovery,
            certs_dropped,
            earlier,
            versions,
            carried,
            matched_backup,
            matched_published,
            matched_signer,
            digest,
        } = self;
        *origin == other.origin
            && *version == other.version
            && *generation == other.generation
            && *signer == other.signer
            && *apps == other.apps
            && *renewals_dropped == other.renewals_dropped
            && *revoked == other.revoked
            && *backup == other.backup
            && *kind == other.kind
            && *origin_supplied == other.origin_supplied
            && *service_key == other.service_key
            && *identity == other.identity
            && *copy == other.copy
            && *discovery == other.discovery
            && *certs_dropped == other.certs_dropped
            && *earlier == other.earlier
            && *versions == other.versions
            && carried.is_some() == other.carried.is_some()
            && *matched_backup == other.matched_backup
            && *matched_published == other.matched_published
            && *matched_signer == other.matched_signer
            && *digest == other.digest
    }
}

impl Eq for KeyRecoverySurvey {}

impl std::fmt::Debug for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Carried")
    }
}

/// What a recovery with the identity key alone does (Dispatch spec 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRecoveryKind {
    /// At the service that serves the account, on its copy: the generation stays
    /// ([`Signer::survey_key_recovery`], [`Signer::survey_key_recovery_new`]).
    AtService,
    /// A provider loss at the service the user picked, built on the highest copy any source
    /// shows (Dispatch spec 12.6): the generation `lost` is declared lost and the next one
    /// starts there ([`Signer::survey_provider_loss_with_key`]).
    ProviderLoss {
        /// The generation declared lost. `None` when no copy was found anywhere: the first
        /// document then takes its generation and version from the time.
        lost: Option<u64>,
    },
}

/// What becomes of a listed app in a recovery with the key alone (Dispatch spec 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppFate {
    /// Its certificate was found: it stays listed, unless the user drops it.
    Stays,
    /// The service shows it revoked or departed: the version after the recovery's removes it,
    /// distrusted from `distrust_from` when a backup or a copy shows a time picked earlier.
    RemovedAtDispatch {
        /// The earliest time picked to distrust it from, in Unix milliseconds.
        distrust_from: Option<u64>,
    },
    /// A revocation asked for and not carried out, which a backup, a copy or this install's
    /// records show: it is removed, distrusted from `distrust_from` when one was picked.
    RevocationPending {
        /// The earliest time picked to distrust it from, in Unix milliseconds.
        distrust_from: Option<u64>,
    },
    /// No copy of its newest certificate was found, or the copies disagree about it: it is
    /// revoked, and approved again under a new key.
    CertificateNotFound,
}

/// What the signer backup on the Homeserver holds, for a recovery with the key alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackupFound {
    /// None.
    Missing,
    /// One that doesn't open or verify.
    Unreadable,
    /// One that opens and holds `version`, which the service's copy doesn't match, or, for a
    /// provider loss, any that opens: its certificates, revoked App IDs and picked times
    /// count.
    Stale {
        /// The version it holds.
        version: u64,
    },
    /// One the service's copy matches: the restore takes it, and loses nothing.
    Matches,
}

/// The user's confirmation of a recovery with the identity key alone, bound to the whole
/// survey, with the listed apps they chose to drop (Dispatch spec 12.8). This is the host's
/// attestation, not verification that a user interface was shown.
///
/// The user's action that started a restore (restoring the app, signing in, or starting the
/// take-over) confirms the survey too, with no app dropped, where the signer backup can't be
/// used: [`Signer::restore_own`] and [`Signer::take_over_signing`] then go on by themselves.
/// It confirms nothing after a transport, Homeserver or store failure, nor while the service
/// doesn't serve the account: those are retried.
#[derive(Clone, Debug)]
pub struct KeyRecoveryConfirmed {
    digest: [u8; 32],
    dropped: Vec<[u8; 16]>,
    /// The service a provider loss goes to, which the user picked.
    to: Option<String>,
    /// What the provider loss's survey read.
    shown: Option<Carried>,
    /// The origin the user gave for the survey, if they gave one.
    asked: Option<String>,
}

impl KeyRecoveryConfirmed {
    /// Whether it confirms a provider loss, which only
    /// [`Signer::declare_provider_loss_with_key`] carries out.
    pub(super) fn is_provider_loss(&self) -> bool {
        self.to.is_some()
    }

    /// The origin the user gave for the survey, if they gave one.
    pub(super) fn asked(&self) -> Option<&str> {
        self.asked.as_deref()
    }

    /// Made by the host only after showing `survey` and what it loses, with `dropped` the
    /// apps of the survey the user chose to revoke too, or, with none dropped, where the
    /// user's action that started a restore confirms it ([`KeyRecoveryConfirmed`]).
    #[must_use]
    pub fn shown_and_confirmed(survey: &KeyRecoverySurvey, dropped: &[[u8; 16]]) -> Self {
        Self::of(survey, dropped)
    }

    /// The confirmation bound to `survey`, also where the user's own action gives it with no
    /// survey shown ([`super::UserAction`]).
    pub(super) fn of(survey: &KeyRecoverySurvey, dropped: &[[u8; 16]]) -> Self {
        Self {
            digest: survey.digest,
            shown: survey.carried.clone(),
            dropped: dropped.to_vec(),
            to: match survey.kind {
                KeyRecoveryKind::AtService => None,
                KeyRecoveryKind::ProviderLoss { .. } => Some(survey.origin.clone()),
            },
            asked: survey.origin_supplied.then(|| survey.origin.clone()),
        }
    }
}

/// What the user confirmed for a restore: the restore from the backup ([`UserConfirmed`]),
/// or, should the backup be missing, unreadable or stale, a recovery with the key alone
/// ([`KeyRecoveryConfirmed`]).
#[derive(Clone, Debug)]
pub struct RestoreConfirmed(pub(super) Option<KeyRecoveryConfirmed>);

impl From<UserConfirmed> for RestoreConfirmed {
    fn from(_: UserConfirmed) -> Self {
        Self(None)
    }
}

impl From<KeyRecoveryConfirmed> for RestoreConfirmed {
    fn from(confirmed: KeyRecoveryConfirmed) -> Self {
        Self(Some(confirmed))
    }
}

/// Where a recovery with the key alone starts: on this install's own records, or on a store
/// that holds none or unusable ones, whose readable floors and revocations it keeps.
pub(super) enum Found {
    InPlace,
    Fresh(Option<Box<RestoreLocal>>),
}

/// Where the records a recovery with the key alone starts from are until its version is
/// signed: committed for it on a store that held none, this install's own, or, over unusable
/// records, only in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Held {
    Fresh,
    InPlace,
    Unusable,
}

/// The identity's two published files. A valid backup's exact bytes can bind a user's choice.
struct PublishedCopies {
    opened: Option<Option<BackupView>>,
    backup_hash: Option<[u8; 32]>,
    published: Option<IdentityDoc>,
}

/// A survey, with what the recovery signs on.
pub(super) struct KeyPlan {
    survey: KeyRecoverySurvey,
    observation: AccountObservation,
    created: u64,
    copy: IdentityDoc,
    answer: AppsAnswer,
    view: BackupView,
    /// The backup the survey shows matching the copy ([`backup_matches`]), which a restore
    /// takes in the recovery's place.
    matched: Option<BackupView>,
    /// The Homeserver's `identity.json` the survey read, where the identity key signed it:
    /// a restore in the recovery's place takes it as read, not read again.
    published: Option<IdentityDoc>,
    others: OtherCopies,
}

/// What becomes of each listed app, and what a recovery takes (the module's doc).
struct Fates {
    apps: Vec<([u8; 16], AppFate)>,
    renewals_dropped: Vec<[u8; 16]>,
    certs_dropped: Vec<[u8; 32]>,
    revoked: Vec<[u8; 16]>,
    picked: Vec<RemovedApp>,
    /// For apps the copy removes, the earlier times picked than its `removed` entries'.
    earlier: Vec<RemovedApp>,
    certs: Vec<AppCert>,
    /// The client IDs known of the listed apps.
    clients: Vec<AppClient>,
    not_found: Vec<[u8; 16]>,
    others: OtherCopies,
}

impl Fates {
    /// For a provider loss: the apps a service read shows revoked or departed are revoked
    /// at the new service, which doesn't know, distrusted from the earliest of a picked time
    /// and the time `answer` shows.
    fn removed_elsewhere(&mut self, answer: &AppsAnswer) {
        for (app_id, fate) in &mut self.apps {
            let AppFate::RemovedAtDispatch { distrust_from } = fate else {
                continue;
            };
            let at_dispatch = answer
                .apps
                .iter()
                .filter(|status| status.app_id == *app_id)
                .flat_map(|status| status.revoked_at.into_iter().chain(status.departed_at))
                .min();
            let earliest = match (*distrust_from, at_dispatch) {
                (Some(picked), Some(shown)) => Some(picked.min(shown)),
                (picked, shown) => picked.or(shown),
            };
            *distrust_from = earliest;
            self.revoked.push(*app_id);
            if let Some(time) = earliest {
                self.picked.retain(|p| p.app_id != *app_id);
                self.picked.push(RemovedApp {
                    app_id: *app_id,
                    distrust_from: time,
                });
            }
        }
        self.revoked.sort_unstable();
        self.revoked.dedup();
    }

    /// The records a recovery takes on `copy`, as a backup would hold them, with `created`
    /// the account creation and `limits` its limits: every App ID revoked for good, a listed
    /// app whose certificate wasn't found among them.
    fn view(&self, copy: &IdentityDoc, created: u64, limits: Limits) -> BackupView {
        let mut revoked_apps = self.revoked.clone();
        revoked_apps.extend(&self.not_found);
        BackupView {
            identity_doc: copy.clone(),
            account_created: created,
            revoked_apps,
            certs: self.certs.clone(),
            limits,
            bundle_parts: Vec::new(),
            clients: self.clients.clone(),
            prev: None,
            pending_distrust: self.picked.clone(),
            file: None,
        }
    }
}

impl KeyRecoverySurvey {
    /// The survey of a recovery `kind` at `origin` on `copy`, with its digest, with
    /// `observation` the account discovery there and `versions` the highest version seen.
    fn of(
        origin: String,
        copy: &IdentityDoc,
        fates: &Fates,
        backup: BackupFound,
        kind: KeyRecoveryKind,
        observation: &AccountObservation,
        versions: u64,
    ) -> Self {
        let mut survey = Self {
            origin,
            version: copy.version(),
            generation: copy.generation(),
            signer: copy.body().signer,
            apps: fates.apps.clone(),
            renewals_dropped: fates.renewals_dropped.clone(),
            revoked: fates.revoked.clone(),
            backup,
            kind,
            origin_supplied: false,
            service_key: observation.body().service_key,
            identity: copy.body().identity,
            copy: copy.hash(),
            discovery: discovery_of(observation),
            certs_dropped: fates.certs_dropped.clone(),
            earlier: fates.earlier.clone(),
            versions,
            carried: None,
            matched_backup: None,
            matched_published: None,
            matched_signer: None,
            digest: [0; 32],
        };
        survey.digest = digest_of(&survey);
        survey
    }

    /// The install named by the newest version this survey verified: a matching backup's,
    /// which holds the service's copy or the version after it, or that copy's.
    pub(super) fn goes_on_from(&self) -> [u8; 16] {
        self.matched_signer.unwrap_or(self.signer)
    }
}

fn stop(stop: KeyRecoveryStop) -> SignerError {
    Refusal::KeyRecovery(stop).into()
}

/// Whether the service wasn't reached, or answered `503 unavailable`, as it answers every
/// request while it has no trusted time, or a code this signer doesn't know whose status asks
/// to try again later (Dispatch wire 7.3, 7.6): the same call is made again. It is never a
/// [`KeyRecoveryStop`], which can lead the user to declare the provider lost.
fn unavailable(error: &ClientError) -> bool {
    matches!(error, ClientError::Transport(_))
        || error.code() == Some(ErrorCode::Unavailable)
        || matches!(error, ClientError::UnknownCode { .. } if error.retry().is_some())
}

/// Whether an account discovery or an enrollment got no answer for now ([`unavailable`]). The
/// service signs both with its newest key, so a server error the signer can't check is the
/// same there, also with an earlier key pinned (Dispatch spec 12.5). At `GET /apps` it isn't:
/// see [`Signer::apps_refused`].
fn no_answer_for_now(error: &ClientError) -> bool {
    unavailable(error) || matches!(error, ClientError::BadServiceSignature { status: 500.. })
}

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
    pub(super) async fn survey_held_records(&self) -> Result<KeyRecoverySurvey> {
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
    pub(super) async fn survey_pending(&mut self) -> Result<KeyRecoverySurvey> {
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
    pub(super) async fn survey_over(&self, local: &RestoreLocal) -> Result<KeyRecoverySurvey> {
        let kept = fresh_records(self.new_records().await?, local);
        let first = local.first_account_origin.as_deref();
        let plan = self
            .key_plan(&kept, &copies_of(local), None, first, None)
            .await?;
        Ok(plan.survey)
    }

    /// Go on with the recovery with the key alone a crash left on a store that held no
    /// records, under the user's confirmation `confirmed`.
    pub(super) async fn continue_fresh(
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
    pub(super) async fn restore_or_key_recovery(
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
    pub(super) async fn recover_with_key(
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

    async fn start_key_recovery(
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
    pub(super) async fn key_recover(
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
            super::SizeCheck::LeaveRemovalRoom,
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

    async fn key_plan_from(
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
    async fn read_published(&self) -> Result<PublishedCopies> {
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
    async fn fates(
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

/// What the copies seen show beside the one a recovery builds on, which it takes only to trust
/// an app less (Dispatch spec 12.8).
#[derive(Clone, Debug, Default)]
struct OtherCopies {
    /// The listed apps for which a copy shows another certificate that isn't surely older.
    disputed: Vec<[u8; 16]>,
    /// The earlier certificates the copy built on names, with each end a copy shows for one.
    ends: Vec<RenewedCert>,
    /// The highest data epoch a copy shows. An app removed may hold its keys.
    epochs: u64,
}

impl OtherCopies {
    /// What `docs`, every copy seen, show beside `base`, the one built on, with `certs` the
    /// certificates found.
    fn of(base: &IdentityDoc, docs: &[&IdentityDoc], certs: &[AppCert]) -> Self {
        let issued = |cert: [u8; 32]| {
            let found = certs.iter().find(|found| found.hash() == cert);
            found.map(AppCert::issued_at)
        };
        // Issued by devices whose clocks may differ: only one older by more than the tolerance
        // was surely replaced by the listed one. One nobody holds has no time: it counts where
        // its copy isn't surely older.
        let may_be_newer = |doc: &IdentityDoc, other: [u8; 32], listed: [u8; 32]| match (
            issued(other),
            issued(listed),
        ) {
            (Some(other), Some(listed)) => other.saturating_add(CLOCK_TOLERANCE_MS) >= listed,
            _ => doc.version() >= base.version() || doc.data_epoch() > base.data_epoch(),
        };
        let disputed = base.body().apps.iter().filter(|listed| {
            docs.iter().any(|doc| {
                doc.listed_cert(&listed.app_id)
                    .is_some_and(|cert| cert != listed.cert && may_be_newer(doc, cert, listed.cert))
            })
        });
        let ends = docs.iter().flat_map(|doc| &doc.body().renewed);
        Self {
            disputed: disputed.map(|listed| listed.app_id).collect(),
            ends: ends.filter(|end| end.until.is_some()).copied().collect(),
            epochs: docs.iter().map(|doc| doc.data_epoch()).max().unwrap_or(0),
        }
    }
}

/// End each earlier certificate `body` names at the earliest of its own end and those `ends`
/// show for it (Dispatch spec 12.8), as a removed app is distrusted from the earliest time.
pub(super) fn take_earliest_ends(body: &mut IdentityBody, ends: &[RenewedCert]) {
    for entry in &mut body.renewed {
        let shown = ends
            .iter()
            .filter(|end| end.app_id == entry.app_id && end.cert == entry.cert)
            .filter_map(|end| end.until);
        entry.until = entry.until.into_iter().chain(shown).min();
    }
}

/// The client IDs known of the apps `copy` lists (Dispatch wire 3.12 `clients`): from the backup
/// `backed_up`, then from the records `kept`. No copy and no service shows one, so an app that
/// neither names has none.
fn known_clients(
    copy: &IdentityDoc,
    backed_up: Option<&BackupView>,
    kept: &SignerState,
) -> Vec<AppClient> {
    let mut known: Vec<AppClient> = Vec::new();
    for client in backed_up
        .iter()
        .flat_map(|view| &view.clients)
        .chain(&kept.clients)
    {
        if copy.listed_cert(&client.app_id).is_some()
            && !known.iter().any(|k| k.app_id == client.app_id)
        {
            known.push(client.clone());
        }
    }
    known
}

/// The certificate `answer` shows for the app `listed` (Dispatch wire 7.4.12 `listed_cert`),
/// taken only where the identity key signed it and its hash is the one the copy lists: a
/// service can withhold a certificate, never plant one (Dispatch spec 12.8). Any other counts
/// as none. A provider loss's answer can hold several statuses of one app.
fn served_cert(answer: &AppsAnswer, listed: &ListedApp, identity: &[u8; 32]) -> Option<AppCert> {
    answer
        .apps
        .iter()
        .filter(|status| status.app_id == listed.app_id)
        .filter_map(|status| AppCert::verify(status.listed_cert.as_ref()?, identity).ok())
        .find(|cert| cert.hash() == listed.cert)
}

/// What a store holds for the identity, whatever its state, for a provider loss with the key
/// alone (Dispatch spec 12.8): the records it starts from, what binds them, the copies they
/// hold, and the generation a recovery they declared sent a start for.
pub(super) struct LossFound {
    kept: SignerState,
    /// A backup a delivery in flight sealed, as the store's flow holds it.
    sealed: Option<Vec<u8>>,
    local: RestoreLocal,
    marks: Vec<IdentityDoc>,
    generations: u64,
}

/// [`LossFound`] from what the store read, `records`: a state that decodes counts whatever it
/// says, and so does a version a flow that decodes signed; nothing else is kept but the
/// version that the new records `fresh` ([`state::fresh`]) sign above. Those are what it
/// starts from when no state decodes.
fn loss_found(records: state::ReadRecords, fresh: &SignerState) -> LossFound {
    let identity = fresh.identity;
    let state = records.state.ok().flatten();
    let flow = records.flow.ok().flatten();
    let mut local = RestoreLocal::from_state(state.clone(), &identity);
    let mut marks = copies_of(&local);
    // A version a flow signed may have reached a service, and spent its version and epoch.
    let signed = flow.as_ref().and_then(Flow::signed);
    // The backup a delivery sealed, and the App IDs a declared recovery's enrollment names
    // revoked, count as the records' own, whether the state decodes or not; so do those the
    // recovery held apart, in a state that decodes.
    let sealed = match &flow {
        Some(Flow::Deliver {
            backup: Some(backup),
            ..
        }) => serde_json::to_vec(backup).ok(),
        _ => None,
    };
    let enrolled_revoked = flow
        .as_ref()
        .map(|flow| flow.enrolled_revoked(&identity))
        .unwrap_or_default();
    if let Some(doc) = signed.and_then(|signed| state::stored_identity(signed, &identity).ok()) {
        local.signed_through = Some(local.signed_through.unwrap_or(0).max(doc.version()));
        local.epoch_through = Some(local.epoch_through.unwrap_or(0).max(doc.data_epoch()));
        marks.push(doc);
    }
    let mut kept = state.unwrap_or_else(|| fresh.clone());
    let withheld = std::mem::take(&mut kept.revocation.withheld_removals);
    for app in enrolled_revoked.into_iter().chain(withheld) {
        if !kept.revocation.tombstones.contains(&app) {
            kept.revocation.tombstones.push(app);
        }
    }
    kept.signed_through = local
        .signed_through
        .unwrap_or(0)
        .max(fresh.signed_through)
        .max(kept.records_behind.unwrap_or(0));
    kept.epoch_through = local.epoch_through.unwrap_or(0);
    // A hand-over in progress lets its target sign the next version, which nothing may show.
    if let Some(handed) = kept
        .handover
        .handing_over
        .as_ref()
        .and_then(|h| state::stored_identity(&h.doc, &identity).ok())
    {
        kept.signed_through = kept.signed_through.max(handed.version().saturating_add(1));
    }
    // A recovery declared already may have sent a start for the generation after the lost
    // one, and the records may have seen a version of their own at a higher one.
    let generations = kept
        .recovery
        .lost_generation
        .filter(|_| kept.recovery.recovering)
        .map_or(0, |lost| lost.saturating_add(1))
        .max(kept.generation_seen);
    LossFound {
        kept,
        sealed,
        local,
        marks,
        generations,
    }
}

/// Of the App IDs `revoked` (ascending), those a move's enrollment carrying `base` could
/// carry within seven eighths of its cap, with the headroom every version keeps (Dispatch wire
/// 3.7, 7.1), so the identity's later versions still fit. Revoked apps `base` lists or removes always stay. When
/// more were found than fit, as when disjoint sources each hold many, the others, revoked
/// apps no version lists or removes any more, go: the same loss as when no source holds
/// them, and no recovery is ever refused for their number (Dispatch spec 12.8).
fn enrollable(base: Option<&IdentityDoc>, revoked: Vec<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
    let Some(limit) = enrollment_limit() else {
        return Ok(revoked);
    };
    let named = |app: &[u8; 16]| {
        base.is_some_and(|base| {
            base.listed_cert(app).is_some() || base.body().removed.iter().any(|r| &r.app_id == app)
        })
    };
    let (kept, rest): (Vec<[u8; 16]>, Vec<[u8; 16]>) = revoked.into_iter().partition(named);
    let policy = base.map_or_else(IdentityPolicy::default, |base| base.body().policy);
    let fits = |taken: usize| -> Result<bool> {
        let ids: Vec<[u8; 16]> = kept.iter().chain(&rest[..taken]).copied().collect();
        let bytes = Enrollment::max_request_len(&policy, base.map(IdentityDoc::signed), &ids)?;
        // An eighth of the cap stays free for the content the identity adds later.
        Ok(bytes.saturating_add(CAP_HEADROOM) <= limit - limit / 8)
    };
    let (mut fitting, mut over) = (0, rest.len());
    if !fits(over)? {
        while over - fitting > 1 {
            let middle = fitting + (over - fitting) / 2;
            if fits(middle)? {
                fitting = middle;
            } else {
                over = middle;
            }
        }
    } else {
        fitting = over;
    }
    let mut taken: Vec<[u8; 16]> = kept
        .into_iter()
        .chain(rest.into_iter().take(fitting))
        .collect();
    taken.sort_unstable();
    Ok(taken)
}

/// The backup on the Homeserver, `found`, and one the store's flow sealed, `sealed`, as one:
/// the revoked App IDs, the certificates and the picked times of both. The Homeserver's
/// document stands, else the sealed one's.
fn merged_views(found: Option<BackupView>, sealed: Option<BackupView>) -> Option<BackupView> {
    match (found, sealed) {
        (Some(mut view), Some(other)) => {
            for app in other.revoked_apps {
                if !view.revoked_apps.contains(&app) {
                    view.revoked_apps.push(app);
                }
            }
            for cert in other.certs {
                if !view.certs.iter().any(|held| held.hash() == cert.hash()) {
                    view.certs.push(cert);
                }
            }
            view.pending_distrust.extend(other.pending_distrust);
            Some(view)
        }
        (view, other) => view.or(other),
    }
}

/// A provider loss's survey, with what it builds on.
#[derive(Clone, Debug)]
struct LossPlan {
    survey: KeyRecoverySurvey,
    observation: AccountObservation,
    base: Option<IdentityDoc>,
    lost: u64,
    versions: u64,
    answer: AppsAnswer,
    view: Option<BackupView>,
    /// The hash of the bytes of the backup on the Homeserver, for one that opened.
    backup: Option<[u8; 32]>,
    others: OtherCopies,
}

impl LossPlan {
    /// This plan, its survey carrying it.
    fn carried(mut self) -> Self {
        self.survey.carried = Some(Carried(std::sync::Arc::new(self.clone())));
        self
    }

    /// The plan the declaration acts on: `shown`, the one the user confirmed, with what this
    /// one, read again at the declaration, adds that doesn't change what the user saw. A
    /// source that shows less now, or none, changes nothing. A copy above the one confirmed,
    /// a revocation or an earlier time not shown, or another key or account at the service
    /// picked is new to the user, and refused (Dispatch spec 12.8).
    fn settle(self, shown: &Self) -> Result<Self> {
        let changed = || stop(KeyRecoveryStop::SurveyChanged);
        let (now, then) = (&self.survey, &shown.survey);
        if now.identity != then.identity
            || now.origin != then.origin
            || now.service_key != then.service_key
            || now.discovery != then.discovery
        {
            return Err(changed());
        }
        match (&shown.base, &self.base) {
            (_, None) => {}
            (None, Some(_)) => return Err(changed()),
            (Some(confirmed), Some(read)) => {
                if read.hash() != confirmed.hash()
                    && (read.generation(), read.version())
                        >= (confirmed.generation(), confirmed.version())
                {
                    return Err(changed());
                }
            }
        }
        if now.revoked.iter().any(|app| !then.revoked.contains(app)) {
            return Err(changed());
        }
        let revoked_from = |fate: &AppFate| match fate {
            AppFate::RemovedAtDispatch { distrust_from }
            | AppFate::RevocationPending { distrust_from } => Some(*distrust_from),
            _ => None,
        };
        for (app, fate) in &now.apps {
            let Some(from_now) = revoked_from(fate) else {
                continue;
            };
            let Some((_, confirmed)) = then.apps.iter().find(|(id, _)| id == app) else {
                continue;
            };
            match revoked_from(confirmed) {
                None => return Err(changed()),
                Some(from_then) => {
                    if from_now.is_some_and(|t| from_then.is_none_or(|c| t < c)) {
                        return Err(changed());
                    }
                }
            }
        }
        // Nor did the user see that an app shown to stay will go.
        let stays = |app: &[u8; 16]| then.apps.contains(&(*app, AppFate::Stays));
        if self.others.disputed.iter().any(stays) {
            return Err(changed());
        }
        for earlier in &now.earlier {
            let known = then
                .earlier
                .iter()
                .any(|e| e.app_id == earlier.app_id && e.distrust_from <= earlier.distrust_from);
            if !known {
                return Err(changed());
            }
        }
        let mut settled = shown.clone();
        settled.survey.carried = None;
        settled.observation = self.observation;
        settled.lost = settled.lost.max(self.lost);
        settled.versions = settled.versions.max(self.versions);
        if let (Some(view), Some(read)) = (&mut settled.view, &self.view) {
            for cert in &read.certs {
                if !view.certs.iter().any(|held| held.hash() == cert.hash()) {
                    view.certs.push(cert.clone());
                }
            }
        }
        settled.answer.apps.extend(self.answer.apps);
        settled.others.epochs = settled.others.epochs.max(self.others.epochs);
        settled.others.ends.extend(self.others.ends);
        Ok(settled)
    }
}

/// The copy of the highest generation, then version, of `docs`, the first of equals: the
/// ones a service took come first.
fn highest(docs: &[IdentityDoc]) -> Option<&IdentityDoc> {
    docs.iter()
        .fold(None, |best: Option<&IdentityDoc>, doc| match best {
            Some(best)
                if (best.generation(), best.version()) >= (doc.generation(), doc.version()) =>
            {
                Some(best)
            }
            _ => Some(doc),
        })
}

impl Signer {
    /// Survey a provider loss with the identity key alone, at the service at `origin` the
    /// user picked (Dispatch spec 12.6, 12.8): from whatever the store holds for the identity
    /// but the records of another version of the signer, so from no records, usable ones in any
    /// state, or damaged ones, with no [`Signer`] open for it. It reads, and writes nothing;
    /// [`Signer::declare_provider_loss_with_key`] carries it out.
    ///
    /// It builds on the highest copy of `identity.json` the identity key signed that any
    /// source shows: the Homeserver's, one in a backup that opens, the store's records and
    /// the versions its flows signed, and the copy of every service those name, and of the
    /// one picked, where they serve the account. It declares that copy's
    /// generation lost, or a higher one a recovery the records declared sent a start for.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`.
    ///
    /// # Errors
    ///
    /// [`Refusal::KeyRecovery`] with [`KeyRecoveryStop::NotServing`] when the service at
    /// `origin` doesn't answer the account discovery (another service is the way on), or
    /// [`Refusal::WrittenByLaterVersion`]; [`RecordsFault::InvalidHeader`] for records of
    /// another version of the signer, which the updated app opens; an `origin` that isn't a
    /// Dispatch origin; the Dispatch's, the Homeserver's or the store's error.
    pub async fn survey_provider_loss_with_key(
        env: SignerEnv,
        keyring: IdentityKeyring,
        origin: &str,
    ) -> Result<KeyRecoverySurvey> {
        let (signer, found) = Self::loss_target(env, keyring).await?;
        Ok(signer.loss_plan(&found, origin, None).await?.survey)
    }

    /// Declare a provider loss with the identity key alone, once the user confirmed its
    /// survey ([`Signer::survey_provider_loss_with_key`]), and recover at the service they
    /// picked (Dispatch spec 12.6, 12.8). Like the survey, it takes whatever the store holds
    /// but the records of another version of the signer, with no [`Signer`] open for the
    /// identity: a hand-over, a take-over, an erasure or a flow in progress, another install
    /// named, records behind, an alarm or a recovery already declared, and damaged records.
    /// Returns the signer, once the recovery's version is delivered and published.
    ///
    /// Before anything is written, everything is read again. A source that shows less now,
    /// or nothing, changes nothing: the declaration acts on the survey confirmed. A copy above
    /// the one confirmed, a revocation or an earlier time it didn't show, or another key or
    /// account at the service picked is refused. The enrollment at that service is signed.
    /// Then the records it rebuilt and the declaration are committed in one write, and the
    /// provider loss goes on as one declared with [`Signer::declare_provider_loss`]: the
    /// enrollment, whose answer must name the key the discovery showed, the version naming
    /// this install at the next generation, under a new signer ID unless the records show
    /// that it signed that copy itself, built on the copy the survey showed, above every
    /// version any source or the survey showed or the records spent, and its delivery. Its
    /// backup is written once that delivery has won, over the very backup the survey read,
    /// whatever that one names.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`. Once this returns, the host
    /// saves [`Signer::install_id`] in the app's own backup.
    ///
    /// # Errors
    ///
    /// [`KeyRecoveryStop::SurveyChanged`] for something the survey didn't show, or when
    /// `confirmed` isn't a provider loss's: survey again; [`Refusal::IdentityTooLarge`] for
    /// a version the cap can't take; otherwise as [`Signer::survey_provider_loss_with_key`].
    /// With nothing written, the store is as found. Once the declaration is committed, as
    /// [`Signer::resume`]: the recovery in progress is resumed, or declared again with this
    /// entry, at that service or another, or with [`Signer::declare_provider_loss`] where it
    /// built on a copy (with no copy anywhere, this entry only).
    pub async fn declare_provider_loss_with_key(
        env: SignerEnv,
        keyring: IdentityKeyring,
        confirmed: KeyRecoveryConfirmed,
    ) -> Result<Self> {
        let Some(to) = confirmed.to.clone() else {
            return Err(stop(KeyRecoveryStop::SurveyChanged));
        };
        let Some(Carried(shown)) = confirmed.shown.clone() else {
            return Err(stop(KeyRecoveryStop::SurveyChanged));
        };
        let (mut signer, found) = Self::loss_target(env, keyring).await?;
        let plan = Box::pin(signer.loss_plan(&found, &to, Some(&shown)))
            .await?
            .settle(&shown)?;
        let identity = signer.state.identity;
        let state = signer.loss_records(&plan, &found, &to, &confirmed.dropped)?;
        // In memory until the commit below: a refusal before it leaves the store as found.
        signer.state = state;
        let until = signer.env.clock.now_ms().saturating_add(CLOCK_TOLERANCE_MS);
        let base = plan.base.as_ref();
        signer.recovery_body(base, plan.lost, &to, [0; 32], until)?;
        let mut revoked: Vec<[u8; 16]> = signer
            .state
            .revocation
            .tombstones
            .iter()
            .copied()
            .filter(|app| base.is_none_or(|base| base.listed_cert(app).is_none()))
            .collect();
        revoked.sort_unstable();
        revoked.dedup();
        let signed = {
            let key = gate::recovery_key(&signer.keyring, &signer.state, &signer.store)?;
            Enrollment::sign(
                &key,
                EnrollmentBody {
                    identity,
                    origin: to.clone(),
                    nonce: random_bytes()?,
                    intent: plan.observation.enrollment_intent()?,
                    policy: base.map_or_else(IdentityPolicy::default, |base| base.body().policy),
                    identity_doc: None,
                    revoked_apps: Some(revoked),
                },
            )?
        };
        let flow = Flow::Recover {
            origin: to,
            enrollment: RecoveryEnrollment::Ready {
                observation: plan.observation.carried().clone(),
                enrollment: signed.signed().clone(),
            },
        };
        signer.commit(signer.state.clone(), Some(flow)).await?;
        signer.resume().await?;
        Box::pin(signer.complete_listed_revocations()).await?;
        Ok(signer)
    }

    /// The signer of a provider loss with the key alone, on the store it takes over, and
    /// what that store holds ([`loss_found`]). Records of another version of the signer are
    /// refused, as every restore refuses them (Dispatch spec 12.8).
    async fn loss_target(env: SignerEnv, keyring: IdentityKeyring) -> Result<(Self, LossFound)> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let records = state::read(&store, &identity).await?;
        records.check_version()?;
        let mut signer = Self::restore_target(env, keyring, store).await?;
        let found = loss_found(records, &signer.state);
        signer.state = found.kept.clone();
        Ok((signer, found))
    }

    /// The account the service at `origin` serves for the identity, its creation and its
    /// `GET /apps` answer; `None` where it serves none or can't be read.
    async fn serving(&self, origin: &str) -> Result<Option<(u64, AppsAnswer)>> {
        if !pubky_dispatch_core::records::is_origin(origin) {
            return Ok(None);
        }
        let Ok(observation) = self.discovery(origin, None).await? else {
            return Ok(None);
        };
        Ok(self.apps_of(origin, &observation).await?.ok())
    }

    /// Read the account the service at `origin` shows for the identity (Dispatch account
    /// binding 2), under the key `pinned`, or the one its answer names. Client construction
    /// can fail in the outer result.
    pub(super) async fn discovery(
        &self,
        origin: &str,
        pinned: Option<[u8; 32]>,
    ) -> Result<std::result::Result<AccountObservation, ClientError>> {
        let target = Target {
            origin,
            pinned,
            created: None,
            identity: self.state.identity,
        };
        Ok(
            RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .observe_account()
                .await,
        )
    }

    /// What the failure `error` of `GET /apps` at `target` says, under the key the account
    /// discovery just verified with. A server error that key didn't sign may be the refusal of
    /// an account that hasn't followed a service key change, signed with the key it still has
    /// (Dispatch spec 12.5, Dispatch wire 7.3). So the account is read again under each other
    /// key one of `copies` names for the service: a refusal that key signed is the service's
    /// answer. Where none is, a discovery that still verifies under the same key shows that the
    /// service answers, and `error` stands: that answer never verifies here.
    ///
    /// # Errors
    ///
    /// `error` where the discovery doesn't verify so any more: no answer for now.
    async fn apps_refused<'a>(
        &self,
        error: ClientError,
        target: &Target<'_>,
        copies: impl Iterator<Item = &'a IdentityDoc>,
    ) -> Result<ClientError> {
        if !matches!(error, ClientError::BadServiceSignature { status: 500.. }) {
            return Ok(error);
        }
        let earlier: std::collections::BTreeSet<[u8; 32]> = copies
            .map(IdentityDoc::inbox)
            .filter(|inbox| inbox.url == target.origin)
            .map(|inbox| inbox.service_key)
            .filter(|key| Some(*key) != target.pinned)
            .collect();
        for key in earlier {
            let target = Target {
                pinned: Some(key),
                ..*target
            };
            let read = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .apps()
                .await;
            match read {
                Ok(_) | Err(ClientError::BadServiceSignature { .. }) => {}
                Err(refused) => return Ok(refused),
            }
        }
        match self.discovery(target.origin, None).await? {
            Ok(now) if Some(now.body().service_key) == target.pinned => Ok(error),
            _ => Err(error.into()),
        }
    }

    /// Read `GET /apps` at `origin` using the observed service key and account creation.
    /// Client construction can fail in the outer result. The inner result holds the creation
    /// time and app list, the request's `ClientError`, or `ClientError::Usage` if the
    /// observation identifies no account.
    async fn apps_of(
        &self,
        origin: &str,
        observation: &AccountObservation,
    ) -> Result<std::result::Result<(u64, AppsAnswer), ClientError>> {
        let body = observation.body();
        let (AccountAssociation::Account, Some(created)) = (body.association, body.created) else {
            return Ok(Err(ClientError::Usage("no account is served".into())));
        };
        let target = Target {
            origin,
            pinned: Some(body.service_key),
            created: Some(created),
            identity: self.state.identity,
        };
        Ok(
            RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .apps()
                .await
                .map(|answer| (created, answer)),
        )
    }

    /// Read each service `pending` names that isn't `visited` yet ([`Signer::serving`]),
    /// into `reads`, and the service each copy read names in turn, up to [`MAX_SERVICES`] in
    /// all.
    async fn follow(
        &self,
        pending: &mut std::collections::BTreeSet<String>,
        visited: &mut std::collections::BTreeSet<String>,
        reads: &mut Vec<(u64, AppsAnswer)>,
    ) -> Result<()> {
        let identity = self.state.identity;
        while let Some(origin) = pending.pop_first() {
            if visited.len() > MAX_SERVICES || !visited.insert(origin.clone()) {
                continue;
            }
            if let Some(read) = Box::pin(self.serving(&origin)).await? {
                if let Some(copy) = read
                    .1
                    .identity
                    .as_ref()
                    .and_then(|signed| IdentityDoc::verify(signed, &identity).ok())
                {
                    pending.insert(copy.inbox().url.clone());
                }
                reads.push(read);
            }
        }
        Ok(())
    }

    /// Read a provider loss's survey at `to` (the doc of
    /// [`Signer::survey_provider_loss_with_key`]) over what the store holds, `found`. At the
    /// declaration, the copy of `confirmed`, the plan the user confirmed, counts as read
    /// again, with the certificates found then: what the others show is judged beside it, also
    /// where its source no longer answers.
    async fn loss_plan(
        &self,
        found: &LossFound,
        to: &str,
        confirmed: Option<&LossPlan>,
    ) -> Result<LossPlan> {
        let identity = self.state.identity;
        if !pubky_dispatch_core::records::is_origin(to) {
            return Err(SignerError::InvalidData(
                pubky_dispatch_core::Error::Invalid(
                    "Dispatch wire 3.7: invalid recovery origin".into(),
                ),
            ));
        }
        let PublishedCopies {
            opened,
            backup_hash,
            published,
        } = self.read_published().await?;
        let sealed = match &found.sealed {
            Some(bytes) => self.open_backup(bytes)?,
            None => None,
        };
        let merged = merged_views(opened.clone().flatten(), sealed.clone());
        let backed_up = merged.as_ref();
        let mut held: Vec<IdentityDoc> = published
            .iter()
            .cloned()
            .chain(
                opened
                    .iter()
                    .flatten()
                    .map(|view| view.identity_doc.clone()),
            )
            .chain(sealed.iter().map(|view| view.identity_doc.clone()))
            .chain(found.marks.iter().cloned())
            .chain(confirmed.and_then(|plan| plan.base.clone()))
            .collect();
        let copy_of = |answer: &AppsAnswer| {
            answer
                .identity
                .as_ref()
                .and_then(|signed| IdentityDoc::verify(signed, &identity).ok())
        };
        // Every service a copy names, read where it serves the account, and every service
        // the copies those hold name in turn: the Homeserver can't choose which copy counts
        // as the newest by showing an older one naming another service, and a service's
        // newer copy naming the next one is followed there.
        let mut visited = std::collections::BTreeSet::from([to.to_owned()]);
        let mut pending: std::collections::BTreeSet<String> =
            held.iter().map(|doc| doc.inbox().url.clone()).collect();
        let mut reads = Vec::new();
        Box::pin(self.follow(&mut pending, &mut visited, &mut reads)).await?;
        // The service picked, which the enrollment goes to.
        let observation = match self.discovery(to, None).await? {
            Ok(observation) => observation,
            Err(error) if no_answer_for_now(&error) => return Err(error.into()),
            Err(_) => return Err(stop(KeyRecoveryStop::NotServing)),
        };
        observation.enrollment_intent()?;
        let picked = match self.apps_of(to, &observation).await? {
            Ok(answer) => Some(answer),
            Err(error) => {
                let target = Target {
                    origin: to,
                    pinned: Some(observation.body().service_key),
                    created: observation.body().created,
                    identity,
                };
                let error = self.apps_refused(error, &target, held.iter()).await?;
                if unavailable(&error) {
                    return Err(error.into());
                }
                // The service is there to enroll at. Whatever else it answers, also what the
                // signer can't check, as for an account that hasn't followed a service key
                // change, shows no copy: the loss builds on the others.
                None
            }
        };
        if let Some(copy) = picked.as_ref().and_then(|(_, answer)| copy_of(answer)) {
            pending.insert(copy.inbox().url.clone());
            Box::pin(self.follow(&mut pending, &mut visited, &mut reads)).await?;
        }
        reads.extend(picked);
        // Copies a service took come first among equals.
        let mut seen: Vec<IdentityDoc> = reads
            .iter()
            .filter_map(|(_, answer)| copy_of(answer))
            .collect();
        seen.append(&mut held);
        let base = highest(&seen).cloned();
        let versions = seen
            .iter()
            .map(IdentityDoc::version)
            .fold(found.kept.signed_through, u64::max);
        // The certificates every service shows, not only the one whose answer counts below.
        let mut kept = found.kept.clone();
        let shown = reads.iter().flat_map(|(_, answer)| &answer.apps);
        kept.certs
            .extend(shown.filter_map(|status| status.listed_cert.clone()));
        let confirmed = confirmed.and_then(|plan| plan.view.as_ref());
        kept.certs.extend(
            confirmed
                .iter()
                .flat_map(|view| &view.certs)
                .map(|cert| cert.signed().clone()),
        );
        // The answer of the service holding the base, else of the first that answered, with
        // the revocations and departures every service shows: none of them is dropped.
        let holding = reads
            .iter()
            .position(|(_, answer)| {
                copy_of(answer)
                    .is_some_and(|copy| base.as_ref().is_some_and(|b| b.hash() == copy.hash()))
            })
            .unwrap_or(0);
        let (created, mut answer) = if reads.is_empty() {
            (0, no_copy())
        } else {
            reads.swap_remove(holding)
        };
        for (_, other) in reads {
            answer.apps.extend(
                other
                    .apps
                    .into_iter()
                    .filter(|status| status.revoked_at.is_some() || status.departed_at.is_some()),
            );
        }
        let backup = match &opened {
            None => BackupFound::Missing,
            Some(None) => BackupFound::Unreadable,
            Some(Some(view)) => BackupFound::Stale {
                version: view.identity_doc.version(),
            },
        };
        let Some(base) = base else {
            // No copy anywhere: a first document in a provider loss's shape, at a generation
            // (the seconds) and a version (the milliseconds, times a thousand, plus a random
            // part, so two such recoveries in one millisecond don't sign one version twice)
            // from the time, above any a lost install could have reached (Dispatch spec 12.8).
            let time = no_copy_time(self.env.clock.now_ms(), observation.body().observed_at);
            let spread = u64::from(u16::from_be_bytes(random_bytes()?) % 1_000);
            let floor = time.saturating_mul(1_000).saturating_add(spread);
            let mut revoked: Vec<[u8; 16]> = found.kept.revoked().copied().collect();
            revoked.sort_unstable();
            revoked.dedup();
            let revoked = enrollable(None, revoked)?;
            let mut survey = KeyRecoverySurvey {
                origin: to.to_owned(),
                version: 0,
                generation: 0,
                signer: [0; 16],
                apps: Vec::new(),
                renewals_dropped: Vec::new(),
                revoked,
                backup,
                kind: KeyRecoveryKind::ProviderLoss { lost: None },
                origin_supplied: false,
                service_key: observation.body().service_key,
                identity,
                copy: [0; 32],
                discovery: discovery_of(&observation),
                certs_dropped: Vec::new(),
                earlier: Vec::new(),
                versions: versions.max(floor),
                carried: None,
                matched_backup: None,
                matched_published: None,
                matched_signer: None,
                digest: [0; 32],
            };
            survey.digest = digest_of(&survey);
            return Ok(LossPlan {
                survey,
                observation,
                base: None,
                lost: (time / 1_000).max(found.generations),
                versions: versions.max(floor),
                answer,
                view: None,
                backup: backup_hash,
                others: OtherCopies::default(),
            }
            .carried());
        };
        // Refused before the enrollment, as at the service.
        base.next_base()?;
        let lost = base.generation().max(found.generations);
        let kind = KeyRecoveryKind::ProviderLoss { lost: Some(lost) };
        let docs: Vec<&IdentityDoc> = seen.iter().collect();
        let mut fates = self
            .fates(&base, &docs, backed_up, &kept, &answer, kind)
            .await?;
        fates.removed_elsewhere(&answer);
        fates.revoked = enrollable(Some(&base), fates.revoked)?;
        let survey = KeyRecoverySurvey::of(
            to.to_owned(),
            &base,
            &fates,
            backup,
            kind,
            &observation,
            versions,
        );
        let (created, limits) = backed_up.map_or((created, Limits::default()), |view| {
            (view.account_created, view.limits)
        });
        let view = fates.view(&base, created, limits);
        Ok(LossPlan {
            survey,
            observation,
            base: Some(base),
            lost,
            versions,
            answer,
            view: Some(view),
            backup: backup_hash,
            others: fates.others,
        }
        .carried())
    }

    /// The records a provider loss with the key alone commits from `plan` over what the store
    /// held, `found`, declared to the service at `to`, with the listed apps the user
    /// `dropped` revoked: a recovery in progress, as [`Signer::declare_provider_loss`] leaves
    /// it, built on the plan's copy, which the Homeserver's copy needn't name.
    fn loss_records(
        &self,
        plan: &LossPlan,
        found: &LossFound,
        to: &str,
        dropped: &[[u8; 16]],
    ) -> Result<SignerState> {
        let mut state = match (&plan.base, &plan.view) {
            (Some(base), Some(view)) => {
                let mut view = view.clone();
                for app in dropped {
                    if base.listed_cert(app).is_some() && !view.revoked_apps.contains(app) {
                        view.revoked_apps.push(*app);
                    }
                }
                let service = Service {
                    origin: base.inbox().url.clone(),
                    service_key: base.inbox().service_key,
                    limits: view.limits,
                    created: view.account_created,
                };
                let mut state = self.rebuilt_records(
                    &view,
                    &plan.answer,
                    service.clone(),
                    Some(&found.local),
                    // The new service holds no copy yet, and the one the plan builds on may be
                    // the lost generation's: none settles a revocation (Dispatch spec 12.6).
                    None,
                    false,
                )?;
                state.newest = Some(Newest {
                    account: Some(service),
                    doc: base.signed().clone(),
                    prev: None,
                    published: false,
                    delivered_at: None,
                });
                state.recovery.base = Some(base.signed().clone());
                state
            }
            _ => {
                let kept = &found.kept;
                // With no version to build on, there is none these records show as signed here.
                let mut state = SignerState::new(kept.identity, random_bytes()?);
                state.restore_alerts(kept);
                state.revocation.tombstones.clone_from(&plan.survey.revoked);
                state
                    .revocation
                    .cleanup
                    .clone_from(&kept.revocation.cleanup);
                state.revocation.deletion_checks = state
                    .revocation
                    .tombstones
                    .iter()
                    .copied()
                    .filter(|app| !state.revocation.cleanup.contains(app))
                    .collect();
                state
            }
        };
        // The user confirmed the loss on every copy the survey read, so an alarm held about one
        // ends here. One raised later is new to them, and stays.
        state.end_signing_alarms();
        state.signed_through = state.signed_through.max(plan.versions);
        state.epoch_through = state
            .epoch_through
            .max(found.local.epoch_through.unwrap_or(0))
            .max(plan.others.epochs);
        state.recovery.key_loss = Some(KeyLoss {
            backup: plan.backup,
            ends: plan.others.ends.clone(),
        });
        state
            .revocation
            .earlier_distrust
            .clone_from(&plan.survey.earlier);
        // Only the App IDs the survey kept: the enrollment names them all (Dispatch wire 3.7).
        let listed = |app: &[u8; 16]| {
            plan.base
                .as_ref()
                .is_some_and(|base| base.listed_cert(app).is_some())
        };
        state
            .revocation
            .tombstones
            .retain(|app| listed(app) || plan.survey.revoked.contains(app));
        state.recovery.recovering = true;
        state.recovery.lost_generation = Some(plan.lost);
        state.recovery.origin = Some(to.to_owned());
        // The survey the user confirmed read the Homeserver's copy, and took it as one of the
        // copies to build on: a missing or unreadable one is no reason to stop.
        state.recovery.homeserver_copy_waived = true;
        Ok(state)
    }
}

/// The App IDs revoked for good, ascending, and the earliest time picked to distrust each
/// listed one from (Dispatch spec 12.2, 12.8): the removals [`verified_removals`] gathers,
/// and the IDs the Dispatch shows revoked, departed, or kept with no record of an app, that
/// `copy` neither lists nor removes, as many as a move's enrollment carrying `copy` can still
/// hold.
fn revoked_for_good(
    copy: &IdentityDoc,
    docs: &[&IdentityDoc],
    backed_up: Option<&BackupView>,
    kept: &SignerState,
    answer: &AppsAnswer,
    kind: KeyRecoveryKind,
) -> Result<(Vec<[u8; 16]>, Vec<RemovedApp>)> {
    let listed = |app: &[u8; 16]| copy.listed_cert(app).is_some();
    let (mut revoked, picked) = verified_removals(copy, docs, backed_up, kept);
    let mut extras: Vec<[u8; 16]> = answer
        .apps
        .iter()
        .filter(|s| !listed(&s.app_id) && !revoked.contains(&s.app_id))
        .filter(|s| {
            s.revoked_at.is_some()
                || s.departed_at.is_some()
                || (!s.current && s.record_cert.is_none() && s.last_seen.is_none())
        })
        .map(|s| s.app_id)
        .collect();
    extras.sort_unstable();
    extras.dedup();
    let mut carried: Vec<[u8; 16]> = revoked
        .iter()
        .copied()
        .chain(copy.body().apps.iter().map(|a| a.app_id))
        .collect();
    carried.sort_unstable();
    carried.dedup();
    extras.truncate(enrollment_room(copy, &carried, &extras, kind)?);
    revoked.extend(extras);
    revoked.sort_unstable();
    revoked.dedup();
    Ok((revoked, picked))
}

/// The App IDs every verified source shows revoked for good, unsorted and possibly repeated,
/// and the earliest time picked to distrust each one `copy` lists or removes from (Dispatch
/// spec 12.2, 12.8): every copy's `removed`, the backup's revoked App IDs and picked times,
/// and the records `kept`, their revocations and earlier times picked included. Each source is
/// a document the identity key signed or the install's own records: nothing else removes an
/// app.
pub(super) fn verified_removals(
    copy: &IdentityDoc,
    docs: &[&IdentityDoc],
    backed_up: Option<&BackupView>,
    kept: &SignerState,
) -> (Vec<[u8; 16]>, Vec<RemovedApp>) {
    let listed = |app: &[u8; 16]| copy.listed_cert(app).is_some();
    let mut revoked: Vec<[u8; 16]> = kept.revoked().copied().collect();
    let mut times: Vec<RemovedApp> = kept
        .revocation
        .revoking
        .iter()
        .filter_map(|r| {
            r.distrust_from.map(|distrust_from| RemovedApp {
                app_id: r.app_id,
                distrust_from,
            })
        })
        .collect();
    // Earlier times the records hold for apps a version already removes.
    revoked.extend(kept.revocation.earlier_distrust.iter().map(|r| r.app_id));
    times.extend(kept.revocation.earlier_distrust.iter().copied());
    if let Some(view) = backed_up {
        revoked.extend(view.revoked_apps.iter().copied());
        times.extend(view.pending_distrust.iter().copied());
    }
    for doc in docs {
        revoked.extend(doc.body().removed.iter().map(|r| r.app_id));
        times.extend(doc.body().removed.iter().copied());
    }
    let mut picked: Vec<RemovedApp> = Vec::new();
    // For an app the copy lists, and one it removes: an earlier time than its `removed`
    // entry's is a time the user picked, and the version signed takes it.
    let removes = |app: &[u8; 16]| copy.body().removed.iter().any(|r| &r.app_id == app);
    for time in times
        .into_iter()
        .filter(|t| listed(&t.app_id) || removes(&t.app_id))
    {
        match picked.iter_mut().find(|p| p.app_id == time.app_id) {
            Some(earlier) => earlier.distrust_from = earlier.distrust_from.min(time.distrust_from),
            None => picked.push(time),
        }
    }
    (revoked, picked)
}

/// How many of `extras`, the first ones, a move's enrollment carrying `copy` and the App IDs
/// `carried` can still hold, with the headroom every version keeps (Dispatch wire 3.7, 7.1),
/// and within an eighth of that enrollment's cap: App IDs taken on a Dispatch's word alone never
/// take the room the identity's own later versions need.
fn enrollment_room(
    copy: &IdentityDoc,
    carried: &[[u8; 16]],
    extras: &[[u8; 16]],
    kind: KeyRecoveryKind,
) -> Result<usize> {
    let Some(limit) = enrollment_limit() else {
        return Ok(extras.len());
    };
    let policy = copy.body().policy;
    let size = |taken: usize| -> Result<usize> {
        let ids: Vec<[u8; 16]> = carried.iter().chain(&extras[..taken]).copied().collect();
        Ok(Enrollment::max_request_len(
            &policy,
            Some(copy.signed()),
            &ids,
        )?)
    };
    let without = size(0)?;
    // At a serving account all previously held IDs stay, so each addition must leave room
    // for later versions. A provider loss applies its reserve to the combined sources in
    // `enrollable` (Dispatch spec 12.8).
    let available = match kind {
        KeyRecoveryKind::AtService => limit - limit / 8,
        KeyRecoveryKind::ProviderLoss { .. } => limit,
    };
    let fits = |taken: usize| -> Result<bool> {
        let bytes = size(taken)?;
        Ok(bytes.saturating_add(CAP_HEADROOM) <= available
            && bytes.saturating_sub(without) <= limit / 8)
    };
    if fits(extras.len())? {
        return Ok(extras.len());
    }
    // The size grows with every App ID taken: the most that fit, found by halving.
    let (mut fitting, mut over) = (0, extras.len());
    if !fits(0)? {
        return Ok(0);
    }
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if fits(middle)? {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    Ok(fitting)
}

/// The account's service key, and the alert for an `existing` enrollment's answer naming
/// another (Dispatch spec 12.5, 12.8): the account is served under the key its copy names, so
/// that one is kept and the other is shown, never followed.
fn account_key(origin: &str, copy: [u8; 32], answered: [u8; 32]) -> ([u8; 32], Option<Alert>) {
    let changed = (answered != copy).then(|| Alert::ServiceKeyNotFollowed {
        origin: origin.to_owned(),
        kept: copy,
        answered,
    });
    (copy, changed)
}

/// The copies the records `state` hold: the newest version and a declared recovery's base.
pub(super) fn marks_of(state: &SignerState) -> Result<Vec<IdentityDoc>> {
    let mut marks: Vec<IdentityDoc> = state.newest_doc()?.into_iter().collect();
    if let Some(base) = &state.recovery.base {
        marks.push(state::stored_identity(base, &state.identity)?);
    }
    Ok(marks)
}

/// The copies unusable records still verify.
fn copies_of(local: &RestoreLocal) -> Vec<IdentityDoc> {
    local
        .copies
        .iter()
        .filter_map(|copy| match copy {
            KeptCopy::Verified(doc) => Some(doc.as_ref().clone()),
            _ => None,
        })
        .collect()
}

/// The records a recovery with the key alone starts from over the unusable ones `local`: the
/// new ones `state` ([`state::fresh`]), with the versions and epochs `local` spent and, from a
/// state that still reads, its revocations, earlier times picked, owed deletions, client IDs and
/// the certificates that verify, which bind it as this install's own records would.
fn fresh_records(mut state: SignerState, local: &RestoreLocal) -> SignerState {
    let identity = state.identity;
    state.signed_through = state.signed_through.max(local.signed_through.unwrap_or(0));
    state.epoch_through = local.epoch_through.unwrap_or(0);
    if let Some(kept) = &local.state {
        state.records_behind = kept.records_behind;
        state.restore_alerts(kept);
        state.revocation.tombstones = kept.revoked().copied().collect();
        state
            .revocation
            .revoking
            .clone_from(&kept.revocation.revoking);
        state
            .revocation
            .cleanup
            .clone_from(&kept.revocation.cleanup);
        state
            .revocation
            .earlier_distrust
            .clone_from(&kept.revocation.earlier_distrust);
        state.clients.clone_from(&kept.clients);
        state.certs = kept
            .certs
            .iter()
            .filter(|cert| AppCert::verify(cert, &identity).is_ok())
            .cloned()
            .collect();
    }
    if local.unusable {
        state.alert(Alert::RecordsReplaced);
    }
    for app in &local.flow_revoked {
        if !state.revocation.tombstones.contains(app) {
            state.revocation.tombstones.push(*app);
        }
    }
    // The removals of a version a damaged flow or a take-over signed, kept as the records' own:
    // as removed App IDs and their times, never as a copy a service must have reached.
    if let Some(signed) = &local.flow_signed {
        for removed in &signed.body().removed {
            if !state.revocation.tombstones.contains(&removed.app_id) {
                state.revocation.tombstones.push(removed.app_id);
            }
            match state
                .revocation
                .earlier_distrust
                .iter_mut()
                .find(|r| r.app_id == removed.app_id)
            {
                Some(r) => r.distrust_from = r.distrust_from.min(removed.distrust_from),
                None => state.revocation.earlier_distrust.push(*removed),
            }
        }
    }
    state
}

/// The time a first document with no copy anywhere takes its generation and version from:
/// the later of the device's clock `now` and the picked service's trusted time `observed`,
/// which counts at most a day ahead of the device's, so neither a service's clock nor the
/// device's alone sets it below the other.
fn no_copy_time(now: u64, observed: u64) -> u64 {
    now.max(observed.min(now.saturating_add(DAY_MS)))
}

/// How many services a provider loss's survey reads at most, following the copies.
const MAX_SERVICES: usize = 32;

/// A day, in milliseconds.
const DAY_MS: u64 = 86_400_000;

/// The account binding the user confirmed (Dispatch account binding 2). A fresh observation
/// of that same binding can have a later observation time and expiry.
fn discovery_of(observation: &AccountObservation) -> Vec<u8> {
    let body = observation.body();
    let association = match body.association {
        AccountAssociation::Account => 0,
        AccountAssociation::Mark => 1,
        AccountAssociation::Absent => 2,
    };
    [
        &[association][..],
        &picked_time(body.created),
        &body.service_key,
        &body.store_id,
        &picked_time(body.erased_at),
    ]
    .concat()
}

/// A picked time or a generation as the digest takes it: none, or its eight bytes.
fn picked_time(time: Option<u64>) -> Vec<u8> {
    time.map(|time| u64be(time).to_vec()).unwrap_or_default()
}

/// The digest of the whole survey, which the user's confirmation binds (Dispatch spec 12.8).
///
/// The same digest means the same outcome. Without a matching backup, the recovery signs the
/// copy's content with what the survey shows: each app's fate, the revoked App IDs, the
/// earlier times, the certificates and renewals dropped, all bound here. With one, the
/// takeover restores from that backup, keeping the removals and earliest times of the
/// sources it verifies: the backup itself (its bytes), the service's copy and statuses (its
/// hash, each app's fate and the revoked App IDs), the Homeserver's copy (its hash, or none)
/// and the install's own records, which the pending recovery holds as they were. Every one
/// is bound, so a source that changes in between, a removal gone or a later time in place
/// of an earlier one, changes the digest ([`KeyRecoveryStop::SurveyChanged`]).
fn digest_of(survey: &KeyRecoverySurvey) -> [u8; 32] {
    // The copy's hash stands for its version, generation and signer.
    let kind = match survey.kind {
        KeyRecoveryKind::AtService => vec![0],
        KeyRecoveryKind::ProviderLoss { lost } => [&[1][..], &picked_time(lost)].concat(),
    };
    let mut parts: Vec<Vec<u8>> = vec![
        kind,
        survey.identity.to_vec(),
        survey.origin.as_bytes().to_vec(),
        survey.service_key.to_vec(),
        survey.discovery.clone(),
        survey.copy.to_vec(),
        survey.certs_dropped.concat(),
    ];
    for earlier in &survey.earlier {
        parts.push([&earlier.app_id[..], &u64be(earlier.distrust_from)].concat());
    }
    for (app, fate) in &survey.apps {
        let fate = match fate {
            AppFate::Stays => vec![0],
            AppFate::RemovedAtDispatch { distrust_from } => {
                [&[1][..], &picked_time(*distrust_from)].concat()
            }
            AppFate::RevocationPending { distrust_from } => {
                [&[2][..], &picked_time(*distrust_from)].concat()
            }
            AppFate::CertificateNotFound => vec![3],
        };
        parts.push([app.as_slice(), &fate].concat());
    }
    parts.push(survey.renewals_dropped.concat());
    parts.push(survey.revoked.concat());
    parts.push(match survey.backup {
        BackupFound::Missing => vec![0],
        BackupFound::Unreadable => vec![1],
        BackupFound::Stale { version } => [&[2][..], &u64be(version)].concat(),
        BackupFound::Matches => vec![3],
    });
    // Only a matching backup adds a part: every other survey's digest is as before.
    if let Some(matched) = survey.matched_backup {
        parts.push(matched.to_vec());
        parts.push(survey.matched_published.map(Vec::from).unwrap_or_default());
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    hash(&lp(&parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_recovery_caps_the_dispatchs_revoked_ids_at_a_moves_enrollment() {
        // However many App IDs a Dispatch shows, the recovery takes no more than an eighth of a
        // move's enrollment carrying the copy, nor more than it can still hold.
        use pubky_dispatch_core::keys::IdentityKey;
        use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};
        let key = IdentityKey::from_secret([11; 32]);
        let body = IdentityBody::first(
            key.public(),
            [1; 16],
            Inbox::new("https://dispatch.example", [2; 32]),
            IdentityPolicy::default(),
        );
        let copy = IdentityDoc::sign(&key, body).unwrap();
        let carried = [[3; 16]];
        let extras: Vec<[u8; 16]> = (0..20_000u64)
            .map(|i| {
                let mut id = [0; 16];
                id[..8].copy_from_slice(&(i + 10).to_be_bytes());
                id
            })
            .collect();
        let at_service = KeyRecoveryKind::AtService;
        let room = enrollment_room(&copy, &carried, &extras, at_service).unwrap();
        assert!(room > 0 && room < extras.len());
        let policy = copy.body().policy;
        let measure = |n: usize| {
            let ids: Vec<[u8; 16]> = carried.iter().chain(&extras[..n]).copied().collect();
            Enrollment::max_request_len(&policy, Some(copy.signed()), &ids).unwrap()
        };
        let limit = enrollment_limit().unwrap();
        // Within an eighth of the cap, and the most that fit there.
        assert!(measure(room) - measure(0) <= limit / 8);
        assert!(measure(room + 1) - measure(0) > limit / 8);
        assert!(measure(room) + CAP_HEADROOM <= limit);
        assert_eq!(
            enrollment_room(&copy, &carried, &extras[..5], at_service).unwrap(),
            5
        );
        // A serving account reserves the last eighth immediately. A provider loss still
        // gathers IDs up to the cap before choosing which fit across all its sources.
        let loss = KeyRecoveryKind::ProviderLoss { lost: Some(1) };
        for (kind, held, budget) in [
            (at_service, room * 6, limit - limit / 8),
            (loss, room * 7, limit),
        ] {
            let (carried, remaining) = extras.split_at(held);
            let near = enrollment_room(&copy, carried, remaining, kind).unwrap();
            assert!(near > 0 && near < room);
            let total = |n| {
                Enrollment::max_request_len(&policy, Some(copy.signed()), &extras[..held + n])
                    .unwrap()
                    + CAP_HEADROOM
            };
            assert!(total(near) <= budget);
            assert!(total(near + 1) > budget);
        }
    }

    #[test]
    fn test_key_recovery_digest_binds_every_member_shown() {
        // Each member the survey shows changes the digest the confirmation binds.
        let survey = KeyRecoverySurvey {
            origin: "https://dispatch.example".into(),
            version: 4,
            generation: 1,
            signer: [1; 16],
            apps: vec![
                ([2; 16], AppFate::Stays),
                (
                    [3; 16],
                    AppFate::RemovedAtDispatch {
                        distrust_from: Some(10),
                    },
                ),
                (
                    [4; 16],
                    AppFate::RevocationPending {
                        distrust_from: Some(20),
                    },
                ),
                ([5; 16], AppFate::CertificateNotFound),
            ],
            renewals_dropped: vec![[2; 16]],
            revoked: vec![[6; 16]],
            backup: BackupFound::Stale { version: 3 },
            kind: KeyRecoveryKind::AtService,
            origin_supplied: false,
            service_key: [10; 32],
            identity: [11; 32],
            copy: [7; 32],
            discovery: vec![0],
            certs_dropped: vec![[12; 32]],
            earlier: vec![RemovedApp {
                app_id: [16; 16],
                distrust_from: 7,
            }],
            versions: 4,
            carried: None,
            matched_backup: None,
            matched_published: None,
            matched_signer: None,
            digest: [0; 32],
        };
        let changes: Vec<fn(&mut KeyRecoverySurvey)> = vec![
            |s| s.copy = [8; 32],
            |s| s.apps[0].1 = AppFate::CertificateNotFound,
            |s| {
                s.apps[1].1 = AppFate::RemovedAtDispatch {
                    distrust_from: Some(11),
                };
            },
            |s| {
                s.apps[2].1 = AppFate::RevocationPending {
                    distrust_from: None,
                };
            },
            |s| s.renewals_dropped.clear(),
            |s| s.revoked.push([9; 16]),
            |s| s.backup = BackupFound::Stale { version: 2 },
            |s| s.backup = BackupFound::Missing,
            |s| s.origin = "https://other.example".into(),
            |s| s.kind = KeyRecoveryKind::ProviderLoss { lost: Some(1) },
            |s| s.kind = KeyRecoveryKind::ProviderLoss { lost: None },
            |s| s.service_key = [13; 32],
            |s| s.identity = [14; 32],
            |s| s.discovery = vec![1],
            |s| s.certs_dropped = vec![[15; 32]],
            |s| s.earlier[0].distrust_from = 6,
            |s| s.matched_backup = Some([20; 32]),
            |s| s.matched_backup = Some([21; 32]),
            |s| {
                s.matched_backup = Some([20; 32]);
                s.matched_published = Some([22; 32]);
            },
            |s| {
                s.matched_backup = Some([20; 32]);
                s.matched_published = Some([23; 32]);
            },
        ];
        let mut digests = vec![digest_of(&survey)];
        for change in changes {
            let mut changed = survey.clone();
            change(&mut changed);
            digests.push(digest_of(&changed));
        }
        let mut distinct = digests.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), digests.len());
    }

    #[test]
    fn test_key_recovery_no_copy_time_is_bound_by_the_device_clock() {
        // A service's time below the device's counts for nothing; one ahead counts at most a
        // day ahead.
        assert_eq!(no_copy_time(5_000_000, 1_000), 5_000_000);
        assert_eq!(no_copy_time(5_000_000, 6_000_000), 6_000_000);
        assert_eq!(no_copy_time(5_000_000, u64::MAX), 5_000_000 + DAY_MS);
    }

    #[test]
    fn test_key_recovery_keeps_the_copys_service_key() {
        let (kept, changed) = account_key("https://dispatch.example", [1; 32], [1; 32]);
        assert_eq!((kept, changed), ([1; 32], None));
        let (kept, changed) = account_key("https://dispatch.example", [1; 32], [2; 32]);
        assert_eq!(kept, [1; 32]);
        assert_eq!(
            changed,
            Some(Alert::ServiceKeyNotFollowed {
                origin: "https://dispatch.example".into(),
                kept: [1; 32],
                answered: [2; 32],
            })
        );
    }
}
