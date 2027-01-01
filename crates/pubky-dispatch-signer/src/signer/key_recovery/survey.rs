//! Survey types, confirmation bindings, and digest helpers for recovery with the identity key
//! alone (Dispatch spec 12.8).

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_core::enc::{hash, lp, u64be};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, AppCert, AppClient, IdentityDoc, Limits, RemovedApp,
};

use super::provider_loss::LossPlan;
use super::reconcile::OtherCopies;
use crate::error::{KeyRecoveryStop, Refusal, SignerError};
use crate::key::BackupView;
use crate::signer::restore::RestoreLocal;
use crate::signer::revocation::UserConfirmed;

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
    pub(super) identity: [u8; 32],
    pub(super) copy: [u8; 32],
    /// What the account discovery at `origin` showed: its association and creation.
    pub(super) discovery: Vec<u8>,
    /// The earlier certificates in `renewed` that go, by document hash.
    pub(super) certs_dropped: Vec<[u8; 32]>,
    /// For apps the copy removes, the earlier times picked to distrust them from, which the
    /// version signed takes.
    pub(super) earlier: Vec<RemovedApp>,
    /// The highest version any source showed, which the version signed is above.
    pub(super) versions: u64,
    /// For a provider loss, what it read, which the declaration acts on.
    pub(super) carried: Option<Carried>,
    /// The hash of the backup's bytes when it matches the service's copy: a restore in the
    /// recovery's place takes that backup, so the confirmation binds it.
    pub(super) matched_backup: Option<[u8; 32]>,
    /// With a matching backup, the hash of the Homeserver's `identity.json` the identity key
    /// signed, or none: the takeover keeps its removals and earliest times, so the
    /// confirmation binds it too.
    pub(super) matched_published: Option<[u8; 32]>,
    /// The install the matching backup's version names, which `matched_backup` binds.
    pub(super) matched_signer: Option<[u8; 16]>,
    pub(super) digest: [u8; 32],
}

/// Whether the backup `view` matches `copy`, the copy of the service that serves the account
/// created at `created`: it holds that copy or the version after it, for that account, at
/// that service and generation (Dispatch spec 12.8). The survey shows a backup matching only
/// by this, and a restore takes only such a backup.
pub(super) fn backup_matches(view: &BackupView, copy: &IdentityDoc, created: u64) -> bool {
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
pub(super) struct Carried(pub(super) std::sync::Arc<LossPlan>);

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
    /// ([`crate::Signer::survey_key_recovery`], [`crate::Signer::survey_key_recovery_new`]).
    AtService,
    /// A provider loss at the service the user picked, built on the highest copy any source
    /// shows (Dispatch spec 12.6): the generation `lost` is declared lost and the next one
    /// starts there ([`crate::Signer::survey_provider_loss_with_key`]).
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
/// used: [`crate::Signer::restore_own`] and [`crate::Signer::take_over_signing`] then go on by themselves.
/// It confirms nothing after a transport, Homeserver or store failure, nor while the service
/// doesn't serve the account: those are retried.
#[derive(Clone, Debug)]
pub struct KeyRecoveryConfirmed {
    pub(super) digest: [u8; 32],
    pub(super) dropped: Vec<[u8; 16]>,
    /// The service a provider loss goes to, which the user picked.
    pub(super) to: Option<String>,
    /// What the provider loss's survey read.
    pub(super) shown: Option<Carried>,
    /// The origin the user gave for the survey, if they gave one.
    pub(super) asked: Option<String>,
}

impl KeyRecoveryConfirmed {
    /// Whether it confirms a provider loss, which only
    /// [`crate::Signer::declare_provider_loss_with_key`] carries out.
    pub(in crate::signer) fn is_provider_loss(&self) -> bool {
        self.to.is_some()
    }

    /// The origin the user gave for the survey, if they gave one.
    pub(in crate::signer) fn asked(&self) -> Option<&str> {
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
    /// survey shown ([`crate::UserAction`]).
    pub(in crate::signer) fn of(survey: &KeyRecoverySurvey, dropped: &[[u8; 16]]) -> Self {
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
pub struct RestoreConfirmed(pub(in crate::signer) Option<KeyRecoveryConfirmed>);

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
pub(in crate::signer) enum Found {
    InPlace,
    Fresh(Option<Box<RestoreLocal>>),
}

/// Where the records a recovery with the key alone starts from are until its version is
/// signed: committed for it on a store that held none, this install's own, or, over unusable
/// records, only in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::signer) enum Held {
    Fresh,
    InPlace,
    Unusable,
}

/// The identity's two published files. A valid backup's exact bytes can bind a user's choice.
pub(super) struct PublishedCopies {
    pub(super) opened: Option<Option<BackupView>>,
    pub(super) backup_hash: Option<[u8; 32]>,
    pub(super) published: Option<IdentityDoc>,
}

/// A survey, with what the recovery signs on.
pub(in crate::signer) struct KeyPlan {
    pub(super) survey: KeyRecoverySurvey,
    pub(super) observation: AccountObservation,
    pub(super) created: u64,
    pub(super) copy: IdentityDoc,
    pub(super) answer: AppsAnswer,
    pub(super) view: BackupView,
    /// The backup the survey shows matching the copy ([`backup_matches`]), which a restore
    /// takes in the recovery's place.
    pub(super) matched: Option<BackupView>,
    /// The Homeserver's `identity.json` the survey read, where the identity key signed it:
    /// a restore in the recovery's place takes it as read, not read again.
    pub(super) published: Option<IdentityDoc>,
    pub(super) others: OtherCopies,
}

/// What becomes of each listed app, and what a recovery takes (the module's doc).
pub(super) struct Fates {
    pub(super) apps: Vec<([u8; 16], AppFate)>,
    pub(super) renewals_dropped: Vec<[u8; 16]>,
    pub(super) certs_dropped: Vec<[u8; 32]>,
    pub(super) revoked: Vec<[u8; 16]>,
    pub(super) picked: Vec<RemovedApp>,
    /// For apps the copy removes, the earlier times picked than its `removed` entries'.
    pub(super) earlier: Vec<RemovedApp>,
    pub(super) certs: Vec<AppCert>,
    /// The client IDs known of the listed apps.
    pub(super) clients: Vec<AppClient>,
    pub(super) not_found: Vec<[u8; 16]>,
    pub(super) others: OtherCopies,
}

impl Fates {
    /// For a provider loss: the apps a service read shows revoked or departed are revoked
    /// at the new service, which doesn't know, distrusted from the earliest of a picked time
    /// and the time `answer` shows.
    pub(super) fn removed_elsewhere(&mut self, answer: &AppsAnswer) {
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
    pub(super) fn view(&self, copy: &IdentityDoc, created: u64, limits: Limits) -> BackupView {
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
    pub(super) fn of(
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
    pub(in crate::signer) fn goes_on_from(&self) -> [u8; 16] {
        self.matched_signer.unwrap_or(self.signer)
    }
}

pub(super) fn stop(stop: KeyRecoveryStop) -> SignerError {
    Refusal::KeyRecovery(stop).into()
}

/// Whether the service wasn't reached, or answered `503 unavailable`, as it answers every
/// request while it has no trusted time, or a code this signer doesn't know whose status asks
/// to try again later (Dispatch wire 7.3, 7.6): the same call is made again. It is never a
/// [`KeyRecoveryStop`], which can lead the user to declare the provider lost.
pub(super) fn unavailable(error: &ClientError) -> bool {
    matches!(error, ClientError::Transport(_))
        || error.code() == Some(ErrorCode::Unavailable)
        || matches!(error, ClientError::UnknownCode { .. } if error.retry().is_some())
}

/// Whether an account discovery or an enrollment got no answer for now ([`unavailable`]). The
/// service signs both with its newest key, so a server error the signer can't check is the
/// same there, also with an earlier key pinned (Dispatch spec 12.5). At `GET /apps` it isn't:
/// see `Signer::apps_refused`.
pub(super) fn no_answer_for_now(error: &ClientError) -> bool {
    unavailable(error) || matches!(error, ClientError::BadServiceSignature { status: 500.. })
}

/// The time a first document with no copy anywhere takes its generation and version from:
/// the later of the device's clock `now` and the picked service's trusted time `observed`,
/// which counts at most a day ahead of the device's, so neither a service's clock nor the
/// device's alone sets it below the other.
pub(super) fn no_copy_time(now: u64, observed: u64) -> u64 {
    now.max(observed.min(now.saturating_add(DAY_MS)))
}

/// How many services a provider loss's survey reads at most, following the copies.
pub(super) const MAX_SERVICES: usize = 32;

/// A day, in milliseconds.
const DAY_MS: u64 = 86_400_000;

/// The account binding the user confirmed (Dispatch account binding 2). A fresh observation
/// of that same binding can have a later observation time and expiry.
pub(super) fn discovery_of(observation: &AccountObservation) -> Vec<u8> {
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
pub(super) fn digest_of(survey: &KeyRecoverySurvey) -> [u8; 32] {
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
}
