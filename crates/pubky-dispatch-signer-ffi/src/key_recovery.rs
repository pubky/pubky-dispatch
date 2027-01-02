//! Recovering with the identity key alone, when the signer backup is missing, doesn't open or
//! is stale (Dispatch spec 12.8 "Recovering with the key alone", Dispatch wire 3.13
//! "Restoring").
//!
//! Where the service can't serve the account any more, the same key declares a provider loss,
//! at that service or another (Dispatch spec 12.6).
//!
//! A survey reads what the recovery would do and writes nothing. It is held in a handle the
//! host shows the user from, and used once: the recovery the user confirms is the one that
//! handle surveyed, built from it inside the bindings, and the signer refuses it when what it
//! reads differs (`KeyRecoveryStop::SurveyChanged`).

use crate::environment::HostEnv;
use crate::signer::{
    Opener, Opening, SignerRef, SignerWork, StoreCall, Surveyed, bind_on_host, settle_after,
};
use crate::store::HostStore;
use crate::vault::VaultFailure;
use crate::{
    HostVault, IdentityDocView, RecordsDiscardedConfirmation, Signer, SignerEnvironment,
    SignerFfiError, UserConfirmation, VaultAddOutcome, runtime,
};
use pubky_dispatch_client::store::StoreHandle;
use pubky_dispatch_signer::{
    AppFate, BackupFound, IdentityKeyring, KeyRecoveryConfirmed, KeyRecoveryKind,
    KeyRecoverySurvey, RecordsDiscarded, RestoreConfirmed, Signer as NativeSigner, SignerEnv,
    UserConfirmed,
};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

/// What becomes of a listed app in a recovery with the key alone (Dispatch spec 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppFateView {
    /// Its certificate was found: it stays listed, unless the user drops it.
    Stays,
    /// The service shows it revoked or departed: the version after the recovery's removes it
    /// (Dispatch wire 7.4.12).
    RemovedAtDispatch {
        /// The earliest time picked to distrust it from, in Unix milliseconds.
        distrust_from: Option<u64>,
    },
    /// A revocation asked for and not carried out: it is removed (Dispatch spec 12.2).
    RevocationPending {
        /// The earliest time picked to distrust it from, in Unix milliseconds.
        distrust_from: Option<u64>,
    },
    /// No copy of its newest certificate was found, or the copies disagree about it: it is
    /// revoked, and approved again under a new key (Dispatch spec 12.8, wire 3.8).
    CertificateNotFound,
    /// A fate these bindings don't name (Dispatch spec 12.8).
    Unknown,
}

impl From<AppFate> for AppFateView {
    fn from(fate: AppFate) -> Self {
        match fate {
            AppFate::Stays => Self::Stays,
            AppFate::RemovedAtDispatch { distrust_from } => {
                Self::RemovedAtDispatch { distrust_from }
            }
            AppFate::RevocationPending { distrust_from } => {
                Self::RevocationPending { distrust_from }
            }
            AppFate::CertificateNotFound => Self::CertificateNotFound,
            _ => Self::Unknown,
        }
    }
}

/// A listed app and what the recovery does with it (Dispatch spec 12.8).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppFateEntry {
    /// The 16-byte App ID (Dispatch wire 1.3).
    pub app_id: Vec<u8>,
    /// What becomes of it.
    pub fate: AppFateView,
}

impl fmt::Debug for AppFateEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppFateEntry(..)")
    }
}

/// What the signer backup on the Homeserver holds, for a recovery with the key alone
/// (Dispatch wire 3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum BackupFoundView {
    /// None.
    Missing,
    /// One that doesn't open or verify.
    Unreadable,
    /// One that opens and holds `version`, which the service's copy doesn't match, or, for a
    /// provider loss, any that opens: its certificates and revoked App IDs still count.
    Stale {
        /// The version it holds.
        version: u64,
    },
    /// One the service's copy matches: the restore takes it, and loses nothing. A recovery with the
    /// key alone already in progress gives way to it too, once it may stop and its own survey, read
    /// again, is the one confirmed; `dropped` isn't applied then either.
    Matches,
    /// A finding these bindings don't name.
    Unknown,
}

impl From<BackupFound> for BackupFoundView {
    fn from(found: BackupFound) -> Self {
        match found {
            BackupFound::Missing => Self::Missing,
            BackupFound::Unreadable => Self::Unreadable,
            BackupFound::Stale { version } => Self::Stale { version },
            BackupFound::Matches => Self::Matches,
            _ => Self::Unknown,
        }
    }
}

/// What a recovery with the key alone does (Dispatch spec 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum KeyRecoveryKindView {
    /// At the service that serves the account, on its copy: the generation stays.
    AtService,
    /// A provider loss at a service the user picked (Dispatch spec 12.6).
    ProviderLoss {
        /// The generation declared lost, if any copy was found.
        lost: Option<u64>,
    },
    /// A kind these bindings don't name.
    Unknown,
}

impl From<KeyRecoveryKind> for KeyRecoveryKindView {
    fn from(kind: KeyRecoveryKind) -> Self {
        match kind {
            KeyRecoveryKind::AtService => Self::AtService,
            KeyRecoveryKind::ProviderLoss { lost } => Self::ProviderLoss { lost },
            _ => Self::Unknown,
        }
    }
}

/// What a recovery with the identity key alone would do, as the user is shown it before
/// confirming (Dispatch spec 12.8).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeyRecoverySurveyView {
    /// The service the recovery goes to.
    pub origin: String,
    /// Whether the user gave `origin` for a recovery at the service. A provider loss always
    /// goes to the service the user gave, and has false here.
    pub origin_supplied: bool,
    /// The version of the copy of `identity.json` the recovery builds on: the service's, or
    /// for a provider loss the highest one found. 0 when a provider loss found none.
    pub version: u64,
    /// Its generation, which a recovery at the service keeps. 0 when a provider loss found no
    /// copy.
    pub generation: u64,
    /// The 16-byte signer ID that copy names: once the recovery's version is delivered, it
    /// and every other install stop signing (Dispatch spec 4.3). All zero when a provider loss
    /// found no copy.
    pub signer: Vec<u8>,
    /// Each app that copy lists, and what becomes of it.
    pub apps: Vec<AppFateEntry>,
    /// The apps whose earlier certificate in `renewed` isn't found: the entry goes
    /// (Dispatch wire 3.8).
    pub renewals_dropped: Vec<Vec<u8>>,
    /// The App IDs kept revoked for good, ascending.
    pub revoked: Vec<Vec<u8>>,
    /// What the signer backup on the Homeserver holds.
    pub backup: BackupFoundView,
    /// What the recovery does.
    pub kind: KeyRecoveryKindView,
    /// The 32-byte key the service at `origin` signs with.
    pub service_key: Vec<u8>,
}

impl fmt::Debug for KeyRecoverySurveyView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyRecoverySurveyView(..)")
    }
}

impl From<&KeyRecoverySurvey> for KeyRecoverySurveyView {
    fn from(survey: &KeyRecoverySurvey) -> Self {
        Self {
            origin: survey.origin.clone(),
            origin_supplied: survey.origin_supplied,
            version: survey.version,
            generation: survey.generation,
            signer: survey.signer.to_vec(),
            apps: survey
                .apps
                .iter()
                .map(|(app_id, fate)| AppFateEntry {
                    app_id: app_id.to_vec(),
                    fate: (*fate).into(),
                })
                .collect(),
            renewals_dropped: survey
                .renewals_dropped
                .iter()
                .map(|id| id.to_vec())
                .collect(),
            revoked: survey.revoked.iter().map(|id| id.to_vec()).collect(),
            backup: survey.backup.into(),
            kind: survey.kind.into(),
            service_key: survey.service_key.to_vec(),
        }
    }
}

fn used_already() -> SignerFfiError {
    SignerFfiError::InvalidInput {
        reason: "the survey was used already".into(),
    }
}

/// The App IDs the user chose to drop, each 16 bytes (Dispatch wire 1.3).
fn dropped_ids(dropped: &[Vec<u8>]) -> Result<Vec<[u8; 16]>, SignerFfiError> {
    dropped.iter().map(|id| crate::signer::app_id(id)).collect()
}

/// The user's confirmation of `survey`, with the apps they chose to drop. Made only here,
/// from the survey a handle holds.
fn confirmed(survey: &KeyRecoverySurvey, dropped: &[[u8; 16]]) -> KeyRecoveryConfirmed {
    KeyRecoveryConfirmed::shown_and_confirmed(survey, dropped)
}

/// A survey of a recovery with the identity key alone, in place, held for the user to read
/// and confirm (Dispatch spec 12.8).
///
/// The handle holds a weak reference to its signer and doesn't keep it open: once the signer
/// is shut down, or its last handle is gone, [`Self::survey`] still reads and
/// [`Self::recover`] is refused as on a closed signer. Once [`Self::recover`] starts on an
/// open signer, the survey is used: it can't be read or recovered from again, and a recovery
/// that fails is surveyed again.
#[derive(uniffi::Object)]
pub struct KeyRecovery {
    survey: Arc<Mutex<Option<KeyRecoverySurvey>>>,
    signer: SignerRef,
}

impl fmt::Debug for KeyRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyRecovery(..)")
    }
}

#[uniffi::export]
impl Signer {
    /// Survey a recovery with the identity key alone, in place, when the restore from the
    /// backup is refused with `NoBackup`, `UnreadableBackup` or `StaleBackup` (Dispatch spec
    /// 12.8). It reads, and writes nothing; [`KeyRecovery::recover`] carries it out.
    ///
    /// Refused with `RefusalKind::KeyRecovery` and its `stop`, with
    /// `RefusalKind::WrittenByLaterVersion` where a copy or the backup is a later version's,
    /// as [`Signer::restore`] refuses first (an erased account, a flow in progress, a
    /// hand-over or a take-over), or with `SignerFfiError::Alarm` while an alarm is held. A
    /// signer call, which waits its turn behind the call the signer is running: never awaited
    /// from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn survey_key_recovery(&self) -> Result<Arc<KeyRecovery>, SignerFfiError> {
        let survey = self
            .call(|signer| Box::pin(async move { Ok(signer.survey_key_recovery().await?) }))
            .await?;
        Ok(Arc::new(KeyRecovery {
            survey: Arc::new(Mutex::new(Some(survey))),
            signer: self.weak(),
        }))
    }

    /// The service of a recovery with the key alone that this install started and that hasn't
    /// signed its version yet, if any (Dispatch spec 12.8): the host offers `resume`, or
    /// [`Signer::cancel_key_recovery`] on the user's word. A signer call, which waits its turn
    /// behind the call the signer is running.
    pub async fn pending_key_recovery(&self) -> Result<Option<String>, SignerFfiError> {
        self.call(|signer| {
            Box::pin(async move { Ok(signer.pending_key_recovery().map(str::to_owned)) })
        })
        .await
    }

    /// Stop a recovery with the key alone that hasn't signed its version yet, on the user's
    /// confirmation (Dispatch spec 12.8). Where its enrollment may have been sent, the same
    /// enrollment is sent again for its result. Where the service shows that it changed its
    /// key, or that the account the recovery selected is gone, there is no result to wait for,
    /// and the recovery stops too. Nothing is signed.
    ///
    /// Refused with `RefusalKind::NoPendingKeyRecovery` once the recovery signed its version
    /// or while another flow is pending. An answer that can't be verified, or none, leaves the
    /// recovery pending, to be cancelled again or resumed. A signer call, which waits its turn
    /// behind the call the signer is running.
    pub async fn cancel_key_recovery(
        &self,
        confirmation: UserConfirmation,
    ) -> Result<(), SignerFfiError> {
        let confirmed = UserConfirmed::from(confirmation);
        self.call(move |signer| {
            Box::pin(async move { Ok(signer.cancel_key_recovery(confirmed).await?) })
        })
        .await
    }
}

#[uniffi::export]
impl KeyRecovery {
    /// What the recovery would do (Dispatch spec 12.8). Synchronous: read from what this
    /// handle holds, on the caller's thread; it takes no turn and doesn't reach the signer.
    pub fn survey(&self) -> Result<KeyRecoverySurveyView, SignerFfiError> {
        let held = self.survey.lock().unwrap_or_else(PoisonError::into_inner);
        held.as_ref()
            .map(KeyRecoverySurveyView::from)
            .ok_or_else(used_already)
    }

    /// Recover with the identity key alone, in place, as this survey shows, once the user saw
    /// it and confirmed it, with `dropped` the 16-byte App IDs of listed apps the user chose to
    /// revoke too (Dispatch spec 12.8). Returns the version this install delivers as the
    /// signer. `confirmation` is `UserConfirmation::ShownAndConfirmed`, the host's word that
    /// the user saw this survey and confirmed it, or, with nothing dropped, that their action
    /// that started a restore with no usable backup confirmed it (Dispatch spec 12.8).
    ///
    /// A backup the service's copy matches, found by the time the recovery runs, is restored from
    /// instead, as [`Signer::restore`] does, and `dropped` isn't applied then. A recovery with the
    /// key alone already in progress on the store, as when its enrollment answer was lost, gives
    /// way to such a backup too once it may stop, its enrollment answered under the service key it
    /// selected, and its own survey, read again, is the one confirmed and shows it matching;
    /// otherwise, an answer under a rotated key included, the signer goes on with that recovery
    /// under this confirmation, which it keeps only once the recovery accepts it. `dropped` is
    /// applied only when the recovery goes on, not when the call answers that the survey changed or
    /// is refused. With `BackupFoundView::Matches`, send `dropped` empty.
    ///
    /// Uses this handle's survey once the call enters its signer's turn. Refused with
    /// `KeyRecoveryStop::SurveyChanged` when what the signer reads now differs from the
    /// survey: survey again. A call of its signer, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of that signer.
    pub async fn recover(
        &self,
        dropped: Vec<Vec<u8>>,
        confirmation: UserConfirmation,
    ) -> Result<IdentityDocView, SignerFfiError> {
        let UserConfirmation::ShownAndConfirmed = confirmation;
        let dropped = dropped_ids(&dropped)?;
        let held = Arc::clone(&self.survey);
        self.signer
            .call(move |signer| {
                Box::pin(async move {
                    let survey = held
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take()
                        .ok_or_else(used_already)?;
                    let confirmed = confirmed(&survey, &dropped);
                    Ok(Box::pin(signer.restore(confirmed)).await?.into())
                })
            })
            .await
    }
}

/// A survey with the identity key alone, on a store no signer is open on.
pub(crate) enum KeySurvey {
    /// Of a recovery at the service that serves the account, the one given if any, for a store
    /// that holds no records for the identity, unusable ones, or such a recovery a crash left
    /// (Dispatch spec 12.8).
    AtService(Option<String>),
    /// Of a provider loss at the service given, whatever the store holds for the identity
    /// (Dispatch spec 12.6).
    ProviderLoss(String),
}

impl KeySurvey {
    /// The service the user gave.
    fn given(&self) -> Option<&str> {
        match self {
            Self::AtService(origin) => origin.as_deref(),
            Self::ProviderLoss(origin) => Some(origin),
        }
    }
}

impl StoreCall for KeySurvey {
    /// The survey, with the identity it was read for.
    type Native = (KeyRecoverySurvey, [u8; 32]);
    /// The survey, with what it read that its recovery must find again.
    type Answer = (KeyRecoverySurvey, Surveyed);

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        self.given()
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        true
    }

    fn run(self, env: SignerEnv, keyring: IdentityKeyring) -> SignerWork<'static, Self::Native> {
        Box::pin(async move {
            let identity = keyring.public_key();
            let survey = match self {
                Self::AtService(None) => {
                    NativeSigner::survey_key_recovery_new(env, keyring).await?
                }
                Self::AtService(Some(origin)) => {
                    NativeSigner::survey_key_recovery_new_at(env, keyring, &origin).await?
                }
                Self::ProviderLoss(origin) => {
                    NativeSigner::survey_provider_loss_with_key(env, keyring, &origin).await?
                }
            };
            Ok((survey, identity))
        })
    }

    #[cfg(feature = "sqlite-store")]
    fn discard(_: Self::Native) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async {})
    }

    fn finish(
        opening: Opening,
        run: SignerWork<'static, Self::Native>,
    ) -> SignerWork<'static, Self::Answer> {
        let slot = opening.store_slot().clone();
        Box::pin(async move {
            let (survey, identity) = settle_after(opening, run).await?;
            Ok((survey, Surveyed { identity, slot }))
        })
    }
}

/// The recovery a survey leads to: `opener`, on the store and for the identity the survey
/// read, which [`crate::signer::keyring_for`] and [`crate::signer::same_slot`] check.
struct Recovery {
    opener: Opener,
    surveyed: Surveyed,
}

impl StoreCall for Recovery {
    type Native = NativeSigner;
    type Answer = Arc<Signer>;

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        self.opener.origin()
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        self.opener.starts_store()
    }

    fn run(self, env: SignerEnv, keyring: IdentityKeyring) -> SignerWork<'static, NativeSigner> {
        self.opener.run(env, keyring)
    }

    #[cfg(feature = "sqlite-store")]
    fn discard(
        native: NativeSigner,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Opener::discard(native)
    }

    fn finish(
        opening: Opening,
        run: SignerWork<'static, NativeSigner>,
    ) -> SignerWork<'static, Arc<Signer>> {
        Opener::finish(opening, run)
    }

    fn surveyed(&self) -> Option<&Surveyed> {
        Some(&self.surveyed)
    }
}

/// A host vault two calls use in turn: the survey's and its recovery's.
struct SharedVault(Arc<dyn HostVault>);

impl HostVault for SharedVault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
        self.0.load()
    }
    fn add(&self, secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
        self.0.add(secret)
    }
    fn delete(&self, expected: Vec<u8>) -> Result<(), VaultFailure> {
        self.0.delete(expected)
    }
}

/// A signer environment, built around the store once a call has opened it.
pub(crate) type Environment = Box<dyn FnOnce(StoreHandle) -> HostEnv + Send + 'static>;

/// The store a survey read, which its recovery takes.
enum SurveyedStore {
    Host(Arc<dyn HostStore>),
    #[cfg(feature = "sqlite-store")]
    Sqlite {
        store_dir: String,
        store_key_vault: Arc<dyn HostVault>,
    },
}

/// What the recovery a survey leads to needs, held until it is used.
struct Pending {
    survey: KeyRecoverySurvey,
    /// The identity and the store the survey read.
    surveyed: Surveyed,
    vault: Arc<dyn HostVault>,
    store: SurveyedStore,
    environment: Environment,
}

/// A survey of a recovery with the identity key alone for a store that holds no records for
/// the identity, unusable ones, or such a recovery a crash left, as on a new device, held
/// with that store and vault for the user to read and confirm (Dispatch spec 12.8).
///
/// Used once: [`Self::recover`] or [`Self::recover_over_unusable`] takes the survey as it
/// starts, and a recovery that fails is surveyed again.
#[derive(uniffi::Object)]
pub struct NewKeyRecovery {
    pending: Mutex<Option<Pending>>,
}

impl fmt::Debug for NewKeyRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewKeyRecovery(..)")
    }
}

/// A survey of a provider loss with the identity key alone, held with its store and vault for
/// the user to read and confirm (Dispatch spec 12.6, 12.8).
///
/// Used once: [`Self::declare`] takes the survey as it starts, and a declaration that is
/// refused is surveyed again.
#[derive(uniffi::Object)]
pub struct KeyProviderLoss {
    pending: Mutex<Option<Pending>>,
}

impl fmt::Debug for KeyProviderLoss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyProviderLoss(..)")
    }
}

/// What the survey `held` shows.
fn shown(held: &Mutex<Option<Pending>>) -> Result<KeyRecoverySurveyView, SignerFfiError> {
    let held = held.lock().unwrap_or_else(PoisonError::into_inner);
    held.as_ref()
        .map(|pending| KeyRecoverySurveyView::from(&pending.survey))
        .ok_or_else(used_already)
}

/// The survey `held`, used from now on.
fn take(held: &Mutex<Option<Pending>>) -> Result<Pending, SignerFfiError> {
    held.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or_else(used_already)
}

impl NewKeyRecovery {
    /// [`Pending::on_host`], for a recovery at the service that serves the account.
    pub(crate) async fn on_host(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: Option<String>,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let survey = KeySurvey::AtService(origin);
        let pending = Pending::on_host(environments, vault, store, survey).await?;
        Ok(Arc::new(Self {
            pending: Mutex::new(Some(pending)),
        }))
    }

    /// [`Pending::on_sqlite`], for a recovery at the service that serves the account.
    #[cfg(feature = "sqlite-store")]
    pub(crate) async fn on_sqlite(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        origin: Option<String>,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let survey = KeySurvey::AtService(origin);
        let pending =
            Pending::on_sqlite(environments, vault, store_dir, store_key_vault, survey).await?;
        Ok(Arc::new(Self {
            pending: Mutex::new(Some(pending)),
        }))
    }
}

impl KeyProviderLoss {
    /// [`Pending::on_host`], for a provider loss at the service at `origin`.
    pub(crate) async fn on_host(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let survey = KeySurvey::ProviderLoss(origin);
        let pending = Pending::on_host(environments, vault, store, survey).await?;
        Ok(Arc::new(Self {
            pending: Mutex::new(Some(pending)),
        }))
    }

    /// [`Pending::on_sqlite`], for a provider loss at the service at `origin`.
    #[cfg(feature = "sqlite-store")]
    pub(crate) async fn on_sqlite(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        origin: String,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let survey = KeySurvey::ProviderLoss(origin);
        let pending =
            Pending::on_sqlite(environments, vault, store_dir, store_key_vault, survey).await?;
        Ok(Arc::new(Self {
            pending: Mutex::new(Some(pending)),
        }))
    }
}

impl Pending {
    /// Survey on the host store `store`, and hold what the recovery needs.
    async fn on_host(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        survey: KeySurvey,
    ) -> Result<Self, SignerFfiError> {
        // As on the built-in store, a supplied origin is checked before the store is asked
        // anything.
        if let Some(origin) = survey.given() {
            crate::signer::validate_origin(origin)?;
        }
        let [survey_env, recovery_env] = environments;
        let vault: Arc<dyn HostVault> = Arc::from(vault);
        let store: Arc<dyn HostStore> = Arc::from(store);
        let (survey, surveyed) = bind_on_host(
            survey_env,
            Arc::clone(&store),
            Box::new(SharedVault(Arc::clone(&vault))),
            survey,
        )
        .await?;
        Ok(Self {
            survey,
            surveyed,
            vault,
            store: SurveyedStore::Host(store),
            environment: recovery_env,
        })
    }

    /// Survey on the built-in store in `store_dir`, and hold what the recovery needs.
    #[cfg(feature = "sqlite-store")]
    async fn on_sqlite(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        survey: KeySurvey,
    ) -> Result<Self, SignerFfiError> {
        let [survey_env, recovery_env] = environments;
        let vault: Arc<dyn HostVault> = Arc::from(vault);
        let store_key_vault: Arc<dyn HostVault> = Arc::from(store_key_vault);
        let (survey, surveyed) = crate::sqlite_store::bind_signer_sqlite(
            survey_env,
            store_dir.clone(),
            Box::new(SharedVault(Arc::clone(&store_key_vault))),
            Box::new(SharedVault(Arc::clone(&vault))),
            survey,
        )
        .await?;
        Ok(Self {
            survey,
            surveyed,
            vault,
            store: SurveyedStore::Sqlite {
                store_dir,
                store_key_vault,
            },
            environment: recovery_env,
        })
    }

    /// The signer `opener` gives on the surveyed store, for the surveyed identity: a vault
    /// that now holds another identity's key, or a store that now resolves elsewhere, is
    /// refused before the store is touched.
    fn bind(self, opener: Opener) -> SignerWork<'static, Arc<Signer>> {
        Box::pin(async move {
            let vault = Box::new(SharedVault(self.vault));
            let opener = Recovery {
                opener,
                surveyed: self.surveyed,
            };
            match self.store {
                SurveyedStore::Host(store) => {
                    bind_on_host(self.environment, store, vault, opener).await
                }
                #[cfg(feature = "sqlite-store")]
                SurveyedStore::Sqlite {
                    store_dir,
                    store_key_vault,
                } => {
                    crate::sqlite_store::bind_signer_sqlite(
                        self.environment,
                        store_dir,
                        Box::new(SharedVault(store_key_vault)),
                        vault,
                        opener,
                    )
                    .await
                }
            }
        })
    }
}

impl SignerEnvironment {
    /// The environments of a survey and of the recovery it leads to.
    fn environments(&self) -> [Environment; 2] {
        [
            Box::new(self.signer_env_factory()),
            Box::new(self.signer_env_factory()),
        ]
    }
}

#[uniffi::export]
impl SignerEnvironment {
    /// Survey a recovery with the identity key alone for a store that holds no records for
    /// the identity the vault holds the key of, unusable ones, or such a recovery a crash left,
    /// as on a new device (Dispatch spec 12.8). With `origin`, at the service the user gives:
    /// offer it at `KeyRecoveryStop::NoCopy`, or `NotServing` when the user knows the account
    /// moved. It reads, and writes no records; the handle's recover calls carry it out on the
    /// same store, with the same vault.
    ///
    /// Shut down an open signer for this identity on the store first: while one holds its
    /// records, this is refused with `StoreErrorKind::InUse`. Records for the identity are
    /// refused with `RefusalKind::AlreadySetUp`: usable ones, or those of a hand-over from this
    /// install that took effect, whose open finishes deleting the identity key, the vault's
    /// included. Nothing here tells the two apart without that open. Open the signer and call
    /// [`Signer::survey_key_recovery`] only when the vault's key is the one this install held
    /// all along and it sealed no hand-over; when the key was imported again for the
    /// recovery, or the host can't tell, survey on a fresh store instead, never opening the old
    /// one. Records of another version of the app are refused with
    /// `RecordsFailure::InvalidHeader`: the updated app opens them. Otherwise as
    /// [`Signer::survey_key_recovery`].
    pub async fn survey_key_recovery_new(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: Option<String>,
    ) -> Result<Arc<NewKeyRecovery>, SignerFfiError> {
        NewKeyRecovery::on_host(self.environments(), vault, store, origin).await
    }

    /// Survey a provider loss with the identity key alone, at the service at `origin` the user
    /// picked (Dispatch spec 12.6, 12.8): the same service when it can't serve the account any
    /// more, or another. It is the way on at `KeyRecoveryStop::DispatchCopy` and
    /// `ServiceBehind`, and when the account's service is gone. It reads, and writes no
    /// records; [`KeyProviderLoss::declare`] carries it out on the same store, with the same
    /// vault.
    ///
    /// It takes whatever the store holds for the identity but the records of another version of
    /// the app: no records, usable ones in any state, or damaged ones. Shut down an open signer
    /// for this identity on the store first: while one holds its records, this is refused with
    /// `StoreErrorKind::InUse`. When the key was imported again for this, or the host can't tell
    /// whether the store sealed a hand-over, use a fresh store and never open the old one:
    /// where the hand-over took effect, that open finishes deleting the identity key, the
    /// vault's included.
    ///
    /// Refused with `KeyRecoveryStop::NotServing` when the service at `origin` answers the
    /// account discovery with something else than an account state, where another service is
    /// the way on, or with `RefusalKind::WrittenByLaterVersion`, or
    /// `RecordsFailure::InvalidHeader` for the store's records of another version of the app,
    /// where the user updates the app first. A service that can't be reached is the call's own
    /// error: the same call again, or another service.
    pub async fn survey_provider_loss_with_key(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
    ) -> Result<Arc<KeyProviderLoss>, SignerFfiError> {
        KeyProviderLoss::on_host(self.environments(), vault, store, origin).await
    }
}

#[cfg(feature = "sqlite-store")]
#[uniffi::export]
impl SignerEnvironment {
    /// [`SignerEnvironment::survey_key_recovery_new`] on the built-in encrypted SQLite store
    /// in `store_dir` (Dispatch spec 12.8). The store key follows
    /// [`SignerEnvironment::create_signer_sqlite`]: a directory with no database gets a
    /// database, with the valid key `store_key_vault` already holds or else a fresh key stored
    /// into it, though the survey writes no records.
    pub async fn survey_key_recovery_new_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        origin: Option<String>,
    ) -> Result<Arc<NewKeyRecovery>, SignerFfiError> {
        NewKeyRecovery::on_sqlite(
            self.environments(),
            vault,
            store_dir,
            store_key_vault,
            origin,
        )
        .await
    }

    /// [`SignerEnvironment::survey_provider_loss_with_key`] on the built-in encrypted SQLite
    /// store in `store_dir` (Dispatch spec 12.6, 12.8), which starts as for
    /// [`SignerEnvironment::survey_key_recovery_new_sqlite`].
    pub async fn survey_provider_loss_with_key_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        origin: String,
    ) -> Result<Arc<KeyProviderLoss>, SignerFfiError> {
        KeyProviderLoss::on_sqlite(
            self.environments(),
            vault,
            store_dir,
            store_key_vault,
            origin,
        )
        .await
    }
}

#[uniffi::export]
impl KeyProviderLoss {
    /// What the provider loss would do (Dispatch spec 12.6, 12.8): its `kind` is
    /// `KeyRecoveryKindView::ProviderLoss`. Synchronous: read from what this handle holds, on
    /// the caller's thread.
    pub fn survey(&self) -> Result<KeyRecoverySurveyView, SignerFfiError> {
        shown(&self.pending)
    }

    /// Declare the provider loss this survey shows, once the user saw it and confirmed it, and
    /// recover at its service, with `dropped` the 16-byte App IDs of listed apps the user chose
    /// to revoke too (Dispatch spec 12.6, 12.8). Returns the open signer once the recovery's
    /// version is delivered and published. `confirmation` is
    /// `UserConfirmation::ShownAndConfirmed`, the host's word that the user saw this survey and
    /// confirmed it.
    ///
    /// Uses this handle's survey. Refused with `KeyRecoveryStop::SurveyChanged` when the signer
    /// reads something the survey didn't show: survey again. What only shows less than before
    /// changes nothing. A vault that now holds another identity's key, or a store that now
    /// resolves to another, is refused as [`NewKeyRecovery::recover`] refuses it.
    ///
    /// A failure after the declaration was kept, such as an answer that was lost, leaves the
    /// recovery on the store: [`SignerEnvironment::open_signer`] opens it at
    /// `SignerStatus::Recovering`, and [`Signer::resume`] goes on with it. When nothing was
    /// kept, a store that held no records answers `RefusalKind::NotSetUp` then: survey again.
    /// That open is safe on the store the survey's own rule allows.
    pub async fn declare(
        &self,
        dropped: Vec<Vec<u8>>,
        confirmation: UserConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        let UserConfirmation::ShownAndConfirmed = confirmation;
        let dropped = dropped_ids(&dropped)?;
        runtime::refuse_reentry()?;
        let pending = take(&self.pending)?;
        let opener = Opener::ProviderLoss(confirmed(&pending.survey, &dropped));
        pending.bind(opener).await
    }
}

#[uniffi::export]
impl NewKeyRecovery {
    /// What the recovery would do (Dispatch spec 12.8). Synchronous: read from what this
    /// handle holds, on the caller's thread.
    pub fn survey(&self) -> Result<KeyRecoverySurveyView, SignerFfiError> {
        shown(&self.pending)
    }

    /// Recover with the identity key alone on the surveyed store, which holds no records for
    /// the identity or such a recovery a crash left, as this survey shows, once the user saw
    /// it and confirmed it, with `dropped` the 16-byte App IDs of listed apps the user chose
    /// to revoke too (Dispatch spec 12.8). Returns the open signer. `confirmation` is
    /// `UserConfirmation::ShownAndConfirmed`, the host's word that the user saw this survey and
    /// confirmed it, or, with nothing dropped, that their action that started a restore with no
    /// usable backup confirmed it (Dispatch spec 12.8).
    ///
    /// A backup the service's copy matches, found by the time the recovery runs, is restored from
    /// instead, and `dropped` isn't applied then. A recovery with the key alone already in progress
    /// on the store, as when its enrollment answer was lost, gives way to such a backup too once it
    /// may stop, its enrollment answered under the service key it selected, and its own survey,
    /// read again, is the one confirmed and shows it matching; otherwise, an answer under a rotated
    /// key included, the signer goes on with that recovery under this confirmation, which it keeps
    /// only once the recovery accepts it. `dropped` is applied only when the recovery goes on, not
    /// when the call answers that the survey changed or is refused. With
    /// `BackupFoundView::Matches`, send `dropped` empty.
    ///
    /// The recovery is for the identity and the store the survey read. A vault that now holds
    /// another identity's key is refused with `KeyFailure::Mismatch`, and a store that now
    /// resolves to another (a directory whose link leads elsewhere) with `InvalidInput`, before
    /// the store or its key is touched; the handle is used, and the next step is a fresh
    /// survey.
    ///
    /// Uses this handle's survey. Refused with `RefusalKind::AlreadySetUp` when the store now
    /// holds usable records, with `KeyRecoveryStop::SurveyChanged` when what the signer reads
    /// differs from the survey: survey again; otherwise as
    /// [`SignerEnvironment::restore_signer`].
    pub async fn recover(
        &self,
        dropped: Vec<Vec<u8>>,
        confirmation: UserConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        let UserConfirmation::ShownAndConfirmed = confirmation;
        let dropped = dropped_ids(&dropped)?;
        runtime::refuse_reentry()?;
        let pending = take(&self.pending)?;
        let opener =
            Opener::RestoreNew(RestoreConfirmed::from(confirmed(&pending.survey, &dropped)));
        pending.bind(opener).await
    }

    /// As [`Self::recover`], over the surveyed store's records for the identity, which the
    /// call itself proves unusable, after the user also accepted what they may lose (Dispatch
    /// spec 12.8). What the readable records spent still binds it. Refused with
    /// `RefusalKind::AlreadySetUp` for usable records and `RefusalKind::NotSetUp` for none;
    /// otherwise as [`SignerEnvironment::restore_signer_over_unusable`].
    pub async fn recover_over_unusable(
        &self,
        dropped: Vec<Vec<u8>>,
        confirmation: RecordsDiscardedConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        let dropped = dropped_ids(&dropped)?;
        runtime::refuse_reentry()?;
        let pending = take(&self.pending)?;
        let discarded = RecordsDiscarded::from(confirmation)
            .and_key_recovery(confirmed(&pending.survey, &dropped));
        pending.bind(Opener::RestoreOverUnusable(discarded)).await
    }
}

#[cfg(test)]
#[cfg(feature = "test-fixtures")]
mod tests {
    use super::*;
    use crate::restore::tests::{
        CONFIRMED, DISCARDED, Home, ORIGIN, SEED, Vault, bounded, damage, enrolled, records,
        refused, stopped,
    };
    use crate::{
        AppStandingView, FixtureService, KeyFailure, KeyRecoveryStopKind, RefusalKind,
        SignerStatus, StoreErrorKind, StoreFailure, release_owed_locks, shutdown_signers,
        test_host::{LoadHook, MemoryHost, SwitchingHost},
    };
    use pubky_dispatch_client::store::{KeyValue, StateStore};
    use pubky_dispatch_core::records::{IDENTITY_PATH, IdentityDoc, SIGNER_BACKUP_PATH};
    use pubky_dispatch_signer::state::signer_namespace;

    /// The seed of a second identity.
    const SEED_B: [u8; 32] = [0x42; 32];

    /// A vault whose key the test can replace, as a host's vault can change between calls.
    #[derive(Clone)]
    struct SwapVault(Arc<Mutex<[u8; 32]>>);

    impl SwapVault {
        fn new(seed: [u8; 32]) -> Self {
            Self(Arc::new(Mutex::new(seed)))
        }

        fn hold(&self, seed: [u8; 32]) {
            *self.0.lock().unwrap() = seed;
        }
    }

    impl HostVault for SwapVault {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            Ok(Some(self.0.lock().unwrap().to_vec()))
        }
        fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            Err(VaultFailure::Locked)
        }
        fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
            Err(VaultFailure::Locked)
        }
    }

    /// The signer's records the store holds for the identity of `seed`.
    fn records_of(host: &MemoryHost, seed: [u8; 32]) -> Vec<KeyValue> {
        let identity = pubky_dispatch_core::keys::IdentityKey::from_secret(seed).public();
        host.state()
            .records
            .scan(&signer_namespace(&identity), b"", None, 1_000)
            .unwrap()
    }

    /// A second identity, signing on a store of its own, with its own service and backup.
    async fn enrolled_b(home: &Home) -> (Arc<FixtureService>, Arc<Signer>) {
        let service = FixtureService::new(SEED_B.to_vec(), Box::new(home.clone())).unwrap();
        let signer = service
            .create_signer(
                Box::new(SwapVault::new(SEED_B)),
                MemoryHost::default().boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        signer.resume().await.unwrap();
        (service, signer)
    }

    /// A survey for the test identity on `host` whose recovery runs at `recovery`'s service,
    /// as one service and Homeserver that serve both identities would: the vault is `vault`.
    async fn surveyed_for_a(
        service: &FixtureService,
        recovery: &FixtureService,
        vault: &SwapVault,
        host: &MemoryHost,
    ) -> Arc<NewKeyRecovery> {
        NewKeyRecovery::on_host(
            [
                Box::new(service.signer_env_factory()),
                Box::new(recovery.signer_env_factory()),
            ],
            Box::new(vault.clone()),
            host.boxed(),
            None,
        )
        .await
        .unwrap()
    }

    fn mismatch(result: Result<impl Sized, SignerFfiError>) -> bool {
        matches!(
            result,
            Err(SignerFfiError::Key {
                kind: KeyFailure::Mismatch
            })
        )
    }

    /// Why a key recovery stopped, for a refusal that says.
    fn stop(result: Result<impl Sized, SignerFfiError>) -> Option<KeyRecoveryStopKind> {
        match result {
            Err(SignerFfiError::Refused { stop, .. }) => stop,
            Err(other) => panic!("not a refusal: {other:?}"),
            Ok(_) => panic!("not refused"),
        }
    }

    fn used(result: Result<impl Sized, SignerFfiError>) -> bool {
        matches!(result, Err(SignerFfiError::InvalidInput { reason }) if reason.contains("used already"))
    }

    /// An install the recovery with the key alone on another store took over from, with
    /// that store's signer.
    async fn taken_over(home: &Home) -> (Arc<Signer>, Arc<Signer>) {
        let (service, old, _) = enrolled(home).await;
        home.take(SIGNER_BACKUP_PATH).unwrap();
        let recovered = service
            .survey_key_recovery_new(Box::new(Vault), MemoryHost::default().boxed(), None)
            .await
            .unwrap()
            .recover(Vec::new(), CONFIRMED)
            .await
            .unwrap();
        stopped(&old, &recovered).await;
        (old, recovered)
    }

    #[tokio::test]
    async fn test_survey_key_recovery_new_recovers_on_a_new_store_once() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let apps = old.apps().await.unwrap();
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let host = MemoryHost::default();
            assert_eq!(
                refused(
                    service
                        .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                        .await
                ),
                RefusalKind::NoBackup
            );
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap();
            // The survey writes nothing, and leaves the store free.
            assert!(records(&host).is_empty());
            assert!(!host.held());
            let shown = recovery.survey().unwrap();
            assert_eq!(shown.origin, ORIGIN);
            assert!(!shown.origin_supplied);
            assert_eq!(shown.signer, old.install_id().unwrap());
            assert_eq!(shown.backup, BackupFoundView::Missing);
            assert_eq!(shown.kind, KeyRecoveryKindView::AtService);
            let listed: Vec<_> = shown.apps.iter().map(|app| app.app_id.clone()).collect();
            let held: Vec<_> = apps.iter().map(|app| app.app_id.clone()).collect();
            assert_eq!(listed, held);
            // The sample app's certificate is in no file the survey reads.
            assert!(
                shown
                    .apps
                    .iter()
                    .all(|app| app.fate == AppFateView::CertificateNotFound)
            );
            assert_eq!(shown.service_key.len(), 32);
            // An App ID that isn't 16 bytes is refused before the survey is used.
            assert!(matches!(
                recovery.recover(vec![vec![0; 15]], CONFIRMED).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            let recovered = recovery.recover(Vec::new(), CONFIRMED).await.unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            assert_eq!(recovered.identity().unwrap(), old.identity().unwrap());
            let after: Vec<_> = recovered
                .apps()
                .await
                .unwrap()
                .into_iter()
                .map(|app| app.app_id)
                .collect();
            assert_eq!(after, held);
            // Used once.
            assert!(used(recovery.survey()));
            assert!(used(recovery.recover(Vec::new(), CONFIRMED).await));
            assert!(used(
                recovery.recover_over_unusable(Vec::new(), DISCARDED).await
            ));
            stopped(&old, &recovered).await;
            recovered.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_survey_key_recovery_new_without_a_copy_goes_on_at_a_given_service() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            let saved = home.files.lock().unwrap().clone();
            home.files.lock().unwrap().clear();
            let host = MemoryHost::default();
            assert_eq!(
                stop(
                    service
                        .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                        .await
                ),
                Some(KeyRecoveryStopKind::NoCopy)
            );
            assert!(records(&host).is_empty());
            assert!(!host.held());
            // The next call: the service the user gives.
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), Some(ORIGIN.into()))
                .await
                .unwrap();
            let shown = recovery.survey().unwrap();
            assert!(shown.origin_supplied);
            assert_eq!(shown.origin, ORIGIN);
            *home.files.lock().unwrap() = saved;
        })
        .await;
    }

    #[tokio::test]
    async fn test_survey_key_recovery_new_on_a_store_set_up_is_refused() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            // While the signer holds the records, the store refuses them to the survey.
            assert!(matches!(
                service
                    .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                    .await,
                Err(SignerFfiError::Store { .. })
            ));
            old.shutdown().await.unwrap();
            let kept = records(&host);
            assert_eq!(
                refused(
                    service
                        .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                        .await
                ),
                RefusalKind::AlreadySetUp
            );
            assert_eq!(records(&host), kept);
            assert!(!host.held());
        })
        .await;
    }

    #[tokio::test]
    async fn test_recover_over_unusable_replaces_damaged_records() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            let install = old.install_id().unwrap();
            old.shutdown().await.unwrap();
            home.take(SIGNER_BACKUP_PATH).unwrap();
            damage(&host);
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap();
            let recovered = recovery
                .recover_over_unusable(Vec::new(), DISCARDED)
                .await
                .unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            assert_ne!(recovered.install_id().unwrap(), install);
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_recover_over_unusable_on_an_empty_store_is_refused() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let host = MemoryHost::default();
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap();
            assert_eq!(
                refused(recovery.recover_over_unusable(Vec::new(), DISCARDED).await),
                RefusalKind::NotSetUp
            );
            assert!(records(&host).is_empty());
            assert!(!host.held());
            // The next call: a fresh survey, and the recovery for a new store.
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap();
            let recovered = recovery.recover(Vec::new(), CONFIRMED).await.unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            recovered.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_survey_key_recovery_in_place_takes_over_once() {
        bounded(async {
            let home = Home::default();
            let (old, recovered) = taken_over(&home).await;
            // The old install takes over again with the key alone.
            home.take(SIGNER_BACKUP_PATH).unwrap();
            assert_eq!(refused(old.restore(CONFIRMED).await), RefusalKind::NoBackup);
            let recovery = old.survey_key_recovery().await.unwrap();
            let shown = recovery.survey().unwrap();
            assert_eq!(shown.signer, recovered.install_id().unwrap());
            assert!(matches!(
                recovery.recover(vec![vec![0; 17]], CONFIRMED).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            let doc = recovery.recover(Vec::new(), CONFIRMED).await.unwrap();
            assert!(doc.version > shown.version);
            assert_eq!(old.status().unwrap(), SignerStatus::Signing);
            assert!(used(recovery.survey()));
            assert!(used(recovery.recover(Vec::new(), CONFIRMED).await));
            stopped(&recovered, &old).await;
            recovered.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_key_recovery_handle_does_not_keep_its_signer_open() {
        bounded(async {
            let home = Home::default();
            let (old, recovered) = taken_over(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let recovery = old.survey_key_recovery().await.unwrap();
            old.shutdown().await.unwrap();
            // The survey still reads; the recovery is refused as on a closed signer.
            recovery.survey().unwrap();
            assert!(matches!(
                recovery.recover(Vec::new(), CONFIRMED).await,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            // A closed signer surveys nothing.
            assert!(matches!(
                old.survey_key_recovery().await,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_cancel_key_recovery_stops_a_pending_recovery() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let host = MemoryHost::default();
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap();
            service.lose_next_enroll_answer();
            assert!(matches!(
                recovery.recover(Vec::new(), CONFIRMED).await,
                Err(SignerFfiError::Service {
                    kind: crate::ServiceFailure::Transport,
                    ..
                })
            ));
            let pending = service
                .open_signer(Box::new(Vault), host.boxed())
                .await
                .unwrap();
            assert_eq!(
                pending.pending_key_recovery().await.unwrap().as_deref(),
                Some(ORIGIN)
            );
            pending.cancel_key_recovery(CONFIRMED).await.unwrap();
            pending.shutdown().await.unwrap();
            // The records the recovery made are gone: a fresh survey goes on.
            assert!(records(&host).is_empty());
            let recovered = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap()
                .recover(Vec::new(), CONFIRMED)
                .await
                .unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_cancel_key_recovery_with_none_pending_is_refused() {
        bounded(async {
            let home = Home::default();
            let (_, signer, _) = enrolled(&home).await;
            assert_eq!(signer.pending_key_recovery().await.unwrap(), None);
            assert_eq!(
                refused(signer.cancel_key_recovery(CONFIRMED).await),
                RefusalKind::NoPendingKeyRecovery
            );
            assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
            signer.shutdown().await.unwrap();
            assert!(matches!(
                signer.pending_key_recovery().await,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
        })
        .await;
    }

    /// A provider loss surveyed at the test service, on `host`, with the key in `vault`.
    async fn loss_surveyed(
        service: &FixtureService,
        vault: impl HostVault + 'static,
        host: &MemoryHost,
    ) -> Result<Arc<KeyProviderLoss>, SignerFfiError> {
        service
            .survey_provider_loss_with_key(Box::new(vault), host.boxed(), ORIGIN.into())
            .await
    }

    #[tokio::test]
    async fn test_provider_loss_with_key_goes_on_where_a_key_recovery_stops() {
        bounded(async {
            // The service lost the account's document, so nothing can be recovered there.
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let lost = old.identity_doc().await.unwrap().unwrap();
            let install = old.install_id().unwrap();
            old.shutdown().await.unwrap();
            home.take(SIGNER_BACKUP_PATH).unwrap();
            service.lose_identity();
            let host = MemoryHost::default();
            let survey = service.survey_key_recovery_new(Box::new(Vault), host.boxed(), None);
            assert_eq!(stop(survey.await), Some(KeyRecoveryStopKind::DispatchCopy));

            let loss = loss_surveyed(&service, Vault, &host).await.unwrap();
            // The survey writes nothing, and leaves the store free.
            assert!(records(&host).is_empty());
            assert!(!host.held());
            let shown = loss.survey().unwrap();
            let kind = KeyRecoveryKindView::ProviderLoss {
                lost: Some(lost.generation),
            };
            assert_eq!((shown.kind, shown.origin.as_str()), (kind, ORIGIN));
            assert_eq!(
                (shown.version, shown.generation, &shown.signer),
                (lost.version, lost.generation, &install)
            );
            assert_eq!(shown.apps.len(), 1);
            assert_eq!(shown.service_key.len(), 32);
            // An App ID that isn't 16 bytes is refused before the survey is used.
            assert!(matches!(
                loss.declare(vec![vec![0; 15]], CONFIRMED).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            let recovered = loss.declare(Vec::new(), CONFIRMED).await.unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            let doc = recovered.identity_doc().await.unwrap().unwrap();
            assert_eq!(doc.generation, lost.generation + 1);
            assert!(doc.version > lost.version);
            // Used once.
            assert!(used(loss.survey()));
            assert!(used(loss.declare(Vec::new(), CONFIRMED).await));
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_provider_loss_with_key_revokes_the_apps_the_user_drops() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            let loss = loss_surveyed(&service, Vault, &MemoryHost::default())
                .await
                .unwrap();
            let app = loss.survey().unwrap().apps[0].app_id.clone();
            let recovered = loss.declare(vec![app.clone()], CONFIRMED).await.unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            let apps = recovered.apps().await.unwrap();
            let dropped = apps.iter().find(|view| view.app_id == app).unwrap();
            assert_eq!(dropped.standing, AppStandingView::Removed);
            // The published version no longer lists it, and names it in `removed`.
            let published = home.files.lock().unwrap().get(IDENTITY_PATH).cloned();
            let signed = serde_json::from_slice(&published.unwrap()).unwrap();
            let doc = IdentityDoc::verify_named(&signed).unwrap();
            let id = app.try_into().unwrap();
            assert!(doc.listed_cert(&id).is_none() && doc.lists_removed(&id));
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_provider_loss_with_key_with_no_copy_shows_none() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            home.files.lock().unwrap().clear();
            service.lose_identity();
            let loss = loss_surveyed(&service, Vault, &MemoryHost::default())
                .await
                .unwrap();
            let shown = loss.survey().unwrap();
            assert_eq!(shown.kind, KeyRecoveryKindView::ProviderLoss { lost: None });
            assert_eq!((shown.version, shown.generation), (0, 0));
            assert_eq!(shown.signer, vec![0; 16]);
            let recovered = loss.declare(Vec::new(), CONFIRMED).await.unwrap();
            assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_provider_loss_with_key_takes_a_store_set_up_once_it_is_free() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            assert!(matches!(
                loss_surveyed(&service, Vault, &host).await,
                Err(SignerFfiError::Store { .. })
            ));
            let install = old.install_id().unwrap();
            old.shutdown().await.unwrap();
            for damaged in [false, true] {
                if damaged {
                    damage(&host);
                }
                let loss = loss_surveyed(&service, Vault, &host).await.unwrap();
                let recovered = loss.declare(Vec::new(), CONFIRMED).await.unwrap();
                assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
                if !damaged {
                    assert_eq!(recovered.install_id().unwrap(), install);
                }
                recovered.shutdown().await.unwrap();
            }
        })
        .await;
    }

    #[tokio::test]
    async fn test_provider_loss_with_key_whose_answer_was_lost_is_resumed() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            let host = MemoryHost::default();
            let loss = loss_surveyed(&service, Vault, &host).await.unwrap();
            service.lose_next_enroll_answer();
            assert!(matches!(
                loss.declare(Vec::new(), CONFIRMED).await,
                Err(SignerFfiError::Service {
                    kind: crate::ServiceFailure::Transport,
                    ..
                })
            ));
            let pending = service
                .open_signer(Box::new(Vault), host.boxed())
                .await
                .unwrap();
            let origin = ORIGIN.to_owned();
            assert_eq!(
                pending.status().unwrap(),
                SignerStatus::Recovering { origin }
            );
            pending.resume().await.unwrap();
            assert_eq!(pending.status().unwrap(), SignerStatus::Signing);
            pending.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_provider_loss_with_key_refuses_what_its_survey_didnt_read() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let host = MemoryHost::default();
            // Another identity's key.
            let vault = SwapVault::new(SEED);
            let loss = loss_surveyed(&service, vault.clone(), &host).await.unwrap();
            vault.hold(SEED_B);
            assert!(mismatch(loss.declare(Vec::new(), CONFIRMED).await));
            assert!(records(&host).is_empty() && records_of(&host, SEED_B).is_empty());
            // A version above the one shown.
            let loss = loss_surveyed(&service, Vault, &host).await.unwrap();
            old.set_record_max_age(Some(3_600)).await.unwrap();
            assert_eq!(
                stop(loss.declare(Vec::new(), CONFIRMED).await),
                Some(KeyRecoveryStopKind::SurveyChanged)
            );
            assert!(records(&host).is_empty());
            assert!(!host.held());
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_surveys_refuse_a_malformed_origin_before_the_store() {
        // Both key-recovery and provider-loss surveys refuse a malformed origin before the
        // host store is asked anything.
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let host = MemoryHost::default();
            let origin = "not a valid origin".to_owned();
            assert!(matches!(
                service
                    .survey_provider_loss_with_key(Box::new(Vault), host.boxed(), origin.clone())
                    .await,
                Err(SignerFfiError::InvalidData {
                    kind: crate::CoreFailure::Invalid
                })
            ));
            assert!(matches!(
                service
                    .survey_key_recovery_new(Box::new(Vault), host.boxed(), Some(origin))
                    .await,
                Err(SignerFfiError::InvalidData {
                    kind: crate::CoreFailure::Invalid
                })
            ));
            {
                let state = host.state();
                assert_eq!(state.calls, 0);
                assert!(state.store_id_threads.is_empty());
            }
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_key_recovery_debug_shows_no_values() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), MemoryHost::default().boxed(), None)
                .await
                .unwrap();
            let shown = recovery.survey().unwrap();
            assert_eq!(format!("{recovery:?}"), "NewKeyRecovery(..)");
            assert_eq!(format!("{shown:?}"), "KeyRecoverySurveyView(..)");
            assert_eq!(format!("{:?}", shown.apps[0]), "AppFateEntry(..)");
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_recover_refuses_another_identitys_key_with_a_backup() {
        bounded(async {
            // The survey is of the test identity; then the vault holds another identity's
            // key, whose backup the service's copy matches.
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let home_b = Home::default();
            let (service_b, signer_b) = enrolled_b(&home_b).await;
            let host = MemoryHost::default();
            let files_b = home_b.files.lock().unwrap().clone();
            // Both recoveries, each surveyed for the test identity and run with the other's
            // key in the vault.
            let (vault, over) = (SwapVault::new(SEED), SwapVault::new(SEED));
            let recovery = surveyed_for_a(&service, &service_b, &vault, &host).await;
            let recovery_over = surveyed_for_a(&service, &service_b, &over, &host).await;
            vault.hold(SEED_B);
            over.hold(SEED_B);
            assert!(mismatch(recovery.recover(Vec::new(), CONFIRMED).await));
            assert!(mismatch(
                recovery_over
                    .recover_over_unusable(Vec::new(), DISCARDED)
                    .await
            ));
            // Nothing was restored or signed for either identity, and the store is free.
            assert!(records_of(&host, SEED_B).is_empty());
            assert!(records(&host).is_empty());
            assert!(!host.held());
            assert_eq!(*home_b.files.lock().unwrap(), files_b);
            signer_b.apps().await.unwrap();
            assert_eq!(signer_b.status().unwrap(), SignerStatus::Signing);
            // The handle was used: the next step is a fresh survey.
            assert!(used(recovery.survey()));
            signer_b.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_recover_refuses_another_identitys_key_and_keeps_its_pending_recovery() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            // Another identity's recovery with the key alone, left pending on this store.
            let home_b = Home::default();
            let (service_b, signer_b) = enrolled_b(&home_b).await;
            signer_b.shutdown().await.unwrap();
            home_b.take(SIGNER_BACKUP_PATH).unwrap();
            let host = MemoryHost::default();
            let b_recovery = service_b
                .survey_key_recovery_new(Box::new(SwapVault::new(SEED_B)), host.boxed(), None)
                .await
                .unwrap();
            service_b.lose_next_enroll_answer();
            assert!(matches!(
                b_recovery.recover(Vec::new(), CONFIRMED).await,
                Err(SignerFfiError::Service {
                    kind: crate::ServiceFailure::Transport,
                    ..
                })
            ));
            let pending_b = records_of(&host, SEED_B);
            assert!(!pending_b.is_empty());
            // The test identity's survey on the same store; then the vault holds the other
            // identity's key.
            let vault = SwapVault::new(SEED);
            let recovery = surveyed_for_a(&service, &service_b, &vault, &host).await;
            vault.hold(SEED_B);
            assert!(mismatch(recovery.recover(Vec::new(), CONFIRMED).await));
            // The other identity's pending recovery is as it was, and goes on.
            assert_eq!(records_of(&host, SEED_B), pending_b);
            assert!(records(&host).is_empty());
            assert!(!host.held());
            let pending = service_b
                .open_signer(Box::new(SwapVault::new(SEED_B)), host.boxed())
                .await
                .unwrap();
            assert_eq!(
                pending.pending_key_recovery().await.unwrap().as_deref(),
                Some(ORIGIN)
            );
            pending.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_survey_key_recovery_new_answers_a_release_that_failed() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let host = MemoryHost::default();
            host.state().fail_release = Some(StoreFailure::Unavailable);
            // The survey read, but its release failed: the store is still held, and the
            // call says so rather than answering the survey.
            assert!(matches!(
                service
                    .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                    .await,
                Err(SignerFfiError::Store {
                    kind: StoreErrorKind::Unavailable,
                    ..
                })
            ));
            assert!(host.held());
            // The release stays owed, and is retried as for any other call.
            release_owed_locks(host.boxed()).await.unwrap();
            assert!(!host.held());
            let recovery = service
                .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                .await
                .unwrap();
            assert!(!host.held());
            recovery.survey().unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_key_recovery_handle_lets_its_store_go_when_the_signer_is_dropped() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let other = MemoryHost::default();
            let recovered = service
                .survey_key_recovery_new(Box::new(Vault), other.boxed(), None)
                .await
                .unwrap()
                .recover(Vec::new(), CONFIRMED)
                .await
                .unwrap();
            stopped(&old, &recovered).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let recovery = old.survey_key_recovery().await.unwrap();
            // The last handle of the signer goes; the survey's handle doesn't keep its store.
            drop(old);
            let reopened = service
                .open_signer(Box::new(Vault), host.boxed())
                .await
                .unwrap();
            recovery.survey().unwrap();
            assert!(matches!(
                recovery.recover(Vec::new(), CONFIRMED).await,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            reopened.shutdown().await.unwrap();
            recovered.shutdown().await.unwrap();
        })
        .await;
    }

    /// A store failure of the class `kind`.
    fn store_failure(result: Result<impl Sized, SignerFfiError>, kind: StoreErrorKind) -> bool {
        matches!(result, Err(SignerFfiError::Store { kind: found, .. }) if found == kind)
    }

    #[tokio::test]
    async fn test_recover_refuses_a_store_that_answers_another_id() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            for over_unusable in [false, true] {
                // The survey reads store A; the host's active store is B by the time the
                // recovery reads the vault.
                let (a, b) = (MemoryHost::default(), MemoryHost::default());
                if over_unusable {
                    damage(&b);
                }
                let kept = records(&b);
                let host = SwitchingHost::new(&a);
                let vault = LoadHook::new(SEED);
                let recovery = service
                    .survey_key_recovery_new(vault.boxed(), host.boxed(), None)
                    .await
                    .unwrap();
                vault.then({
                    let (host, b) = (host.clone(), b.clone());
                    move || host.switch_to(&b)
                });
                let refused = if over_unusable {
                    store_failure(
                        recovery.recover_over_unusable(Vec::new(), DISCARDED).await,
                        StoreErrorKind::Other,
                    )
                } else {
                    store_failure(
                        recovery.recover(Vec::new(), CONFIRMED).await,
                        StoreErrorKind::Other,
                    )
                };
                assert!(refused, "over unusable: {over_unusable}");
                // Nothing was written to B or taken in either store, and a shutdown through
                // either answers what is so.
                assert_eq!(records(&b), kept);
                assert!(records(&a).is_empty());
                assert!(!a.held() && !b.held());
                shutdown_signers(b.boxed()).await.unwrap();
                shutdown_signers(a.boxed()).await.unwrap();
                assert!(!a.held() && !b.held());
            }
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_open_signer_refuses_a_store_that_answers_another_id() {
        bounded(async {
            let home = Home::default();
            let (service, old, a) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            let b = MemoryHost::default();
            damage(&b);
            let (kept_a, kept_b) = (records(&a), records(&b));
            // The open reads A's id; the host's active store is B by the time it reads the
            // vault.
            let host = SwitchingHost::new(&a);
            let vault = LoadHook::new(SEED);
            vault.then({
                let (host, b) = (host.clone(), b.clone());
                move || host.switch_to(&b)
            });
            assert!(store_failure(
                service.open_signer(vault.boxed(), host.boxed()).await,
                StoreErrorKind::Other,
            ));
            assert_eq!(records(&a), kept_a);
            assert_eq!(records(&b), kept_b);
            assert!(!a.held() && !b.held());
            shutdown_signers(b.boxed()).await.unwrap();
            // A opens as it was.
            let reopened = service
                .open_signer(Box::new(Vault), a.boxed())
                .await
                .unwrap();
            assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
            reopened.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_survey_key_recovery_new_answers_its_own_failure_over_a_failed_release() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            let saved = home.files.lock().unwrap().clone();
            home.files.lock().unwrap().clear();
            let host = MemoryHost::default();
            host.state().fail_release = Some(StoreFailure::Unavailable);
            // The survey's own refusal is the answer; the release it couldn't make stays owed.
            assert_eq!(
                stop(
                    service
                        .survey_key_recovery_new(Box::new(Vault), host.boxed(), None)
                        .await
                ),
                Some(KeyRecoveryStopKind::NoCopy)
            );
            assert!(host.held());
            release_owed_locks(host.boxed()).await.unwrap();
            assert!(!host.held());
            *home.files.lock().unwrap() = saved;
        })
        .await;
    }
}
