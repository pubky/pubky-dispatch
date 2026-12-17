//! Recovering with the identity key alone, when the signer backup is missing, doesn't open or
//! is stale (Dispatch spec 12.8 "Recovering with the key alone", Dispatch wire 3.13
//! "Restoring").
//!
//! A survey reads what the recovery would do and writes nothing. It is held in a handle the
//! host shows the user from, and used once: the recovery the user confirms is the one that
//! handle surveyed, built from it inside the bindings, and the signer refuses it when what it
//! reads differs (`KeyRecoveryStop::SurveyChanged`).

use crate::signer::{
    Opener, Opening, SignerRef, SignerWork, StoreCall, bind_on_host, settle_after,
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
    /// No copy of its certificate was found: it is revoked, and approved again under a new
    /// key (Dispatch wire 3.8).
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
    /// One that opens and holds `version`, which the service's copy doesn't match: its
    /// certificates and revoked App IDs still count.
    Stale {
        /// The version it holds.
        version: u64,
    },
    /// One the service's copy matches: the restore takes it, and loses nothing.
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
    /// Whether the user gave `origin` for this survey.
    pub origin_supplied: bool,
    /// The version of the service's copy of `identity.json`, which the recovery builds on.
    pub version: u64,
    /// Its generation, which the recovery keeps.
    pub generation: u64,
    /// The 16-byte signer ID that copy names: once the recovery's version is delivered, it
    /// and every other install stop signing (Dispatch spec 4.3).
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
    /// Refused with `RefusalKind::KeyRecovery` and its `stop`, or as [`Signer::restore`]
    /// refuses first (an erased account, a flow in progress, a hand-over or a take-over), or
    /// with `SignerFfiError::Alarm` while an alarm is held. A signer call, which waits its
    /// turn behind the call the signer is running: never awaited from inside a host callback
    /// of this signer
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
    /// enrollment is sent again for its result. Nothing is signed.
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
    /// signer.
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

/// A survey for a store that holds no records for the identity, unusable ones, or such a
/// recovery a crash left (Dispatch spec 12.8).
pub(crate) struct SurveyNew(pub(crate) Option<String>);

impl StoreCall for SurveyNew {
    type Native = KeyRecoverySurvey;
    type Answer = KeyRecoverySurvey;

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        None
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        true
    }

    fn run(
        self,
        env: SignerEnv,
        keyring: IdentityKeyring,
    ) -> SignerWork<'static, KeyRecoverySurvey> {
        Box::pin(async move {
            Ok(match self.0 {
                None => NativeSigner::survey_key_recovery_new(env, keyring).await?,
                Some(origin) => {
                    NativeSigner::survey_key_recovery_new_at(env, keyring, &origin).await?
                }
            })
        })
    }

    #[cfg(feature = "sqlite-store")]
    fn discard(
        _: KeyRecoverySurvey,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async {})
    }

    fn finish(
        opening: Opening,
        run: SignerWork<'static, KeyRecoverySurvey>,
    ) -> SignerWork<'static, KeyRecoverySurvey> {
        Box::pin(settle_after(opening, run))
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
pub(crate) type Environment = Box<dyn FnOnce(StoreHandle) -> SignerEnv + Send + 'static>;

/// The store a survey read, which its recovery takes.
enum Surveyed {
    Host(Arc<dyn HostStore>),
    #[cfg(feature = "sqlite-store")]
    Sqlite {
        store_dir: String,
        store_key_vault: Arc<dyn HostVault>,
    },
}

/// What a recovery on a new store needs, held until it is used.
struct Pending {
    survey: KeyRecoverySurvey,
    vault: Arc<dyn HostVault>,
    store: Surveyed,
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

impl NewKeyRecovery {
    fn take(&self) -> Result<Pending, SignerFfiError> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(used_already)
    }

    /// Survey on the host store `store`, and hold what the recovery needs.
    pub(crate) async fn on_host(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: Option<String>,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let [survey_env, recovery_env] = environments;
        let vault: Arc<dyn HostVault> = Arc::from(vault);
        let store: Arc<dyn HostStore> = Arc::from(store);
        let survey = bind_on_host(
            survey_env,
            Arc::clone(&store),
            Box::new(SharedVault(Arc::clone(&vault))),
            SurveyNew(origin),
        )
        .await?;
        Ok(Self::held(
            survey,
            vault,
            Surveyed::Host(store),
            recovery_env,
        ))
    }

    /// Survey on the built-in store in `store_dir`, and hold what the recovery needs.
    #[cfg(feature = "sqlite-store")]
    pub(crate) async fn on_sqlite(
        environments: [Environment; 2],
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        origin: Option<String>,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let [survey_env, recovery_env] = environments;
        let vault: Arc<dyn HostVault> = Arc::from(vault);
        let store_key_vault: Arc<dyn HostVault> = Arc::from(store_key_vault);
        let survey = crate::sqlite_store::bind_signer_sqlite(
            survey_env,
            store_dir.clone(),
            Box::new(SharedVault(Arc::clone(&store_key_vault))),
            Box::new(SharedVault(Arc::clone(&vault))),
            SurveyNew(origin),
        )
        .await?;
        let store = Surveyed::Sqlite {
            store_dir,
            store_key_vault,
        };
        Ok(Self::held(survey, vault, store, recovery_env))
    }

    fn held(
        survey: KeyRecoverySurvey,
        vault: Arc<dyn HostVault>,
        store: Surveyed,
        environment: Environment,
    ) -> Arc<Self> {
        Arc::new(Self {
            pending: Mutex::new(Some(Pending {
                survey,
                vault,
                store,
                environment,
            })),
        })
    }

    /// The signer `opener` restores on the surveyed store.
    fn bind(pending: Pending, opener: Opener) -> SignerWork<'static, Arc<Signer>> {
        Box::pin(async move {
            let vault = Box::new(SharedVault(pending.vault));
            match pending.store {
                Surveyed::Host(store) => {
                    bind_on_host(pending.environment, store, vault, opener).await
                }
                #[cfg(feature = "sqlite-store")]
                Surveyed::Sqlite {
                    store_dir,
                    store_key_vault,
                } => {
                    crate::sqlite_store::bind_signer_sqlite(
                        pending.environment,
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
    /// records, this is refused with `StoreErrorKind::InUse`. Usable records are refused with
    /// `RefusalKind::AlreadySetUp`: open the signer and call [`Signer::survey_key_recovery`].
    /// Otherwise as [`Signer::survey_key_recovery`].
    pub async fn survey_key_recovery_new(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: Option<String>,
    ) -> Result<Arc<NewKeyRecovery>, SignerFfiError> {
        NewKeyRecovery::on_host(self.environments(), vault, store, origin).await
    }
}

#[cfg(feature = "sqlite-store")]
#[uniffi::export]
impl SignerEnvironment {
    /// [`SignerEnvironment::survey_key_recovery_new`] on the built-in encrypted SQLite store
    /// in `store_dir` (Dispatch spec 12.8). The store key follows
    /// [`SignerEnvironment::create_signer_sqlite`]: a directory with no database gets a
    /// database and a fresh key, stored into `store_key_vault`, though the survey writes no
    /// records.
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
}

#[uniffi::export]
impl NewKeyRecovery {
    /// What the recovery would do (Dispatch spec 12.8). Synchronous: read from what this
    /// handle holds, on the caller's thread.
    pub fn survey(&self) -> Result<KeyRecoverySurveyView, SignerFfiError> {
        let held = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        held.as_ref()
            .map(|pending| KeyRecoverySurveyView::from(&pending.survey))
            .ok_or_else(used_already)
    }

    /// Recover with the identity key alone on the surveyed store, which holds no records for
    /// the identity or such a recovery a crash left, as this survey shows, once the user saw
    /// it and confirmed it, with `dropped` the 16-byte App IDs of listed apps the user chose
    /// to revoke too (Dispatch spec 12.8). A backup the service's copy matches is restored
    /// from instead. Returns the open signer.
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
        let pending = self.take()?;
        let opener =
            Opener::RestoreNew(RestoreConfirmed::from(confirmed(&pending.survey, &dropped)));
        Self::bind(pending, opener).await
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
        let pending = self.take()?;
        let discarded = RecordsDiscarded::from(confirmation)
            .and_key_recovery(confirmed(&pending.survey, &dropped));
        Self::bind(pending, Opener::RestoreOverUnusable(discarded)).await
    }
}

#[cfg(test)]
#[cfg(feature = "test-fixtures")]
mod tests {
    use super::*;
    use crate::restore::tests::{
        CONFIRMED, DISCARDED, Home, ORIGIN, Vault, bounded, damage, enrolled, records, refused,
        stopped,
    };
    use crate::{KeyRecoveryStopKind, RefusalKind, SignerStatus, test_host::MemoryHost};
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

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
            assert!(old.survey_key_recovery().await.is_err());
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
            assert!(recovery.recover(Vec::new(), CONFIRMED).await.is_err());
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
            assert!(signer.pending_key_recovery().await.is_err());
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
}
