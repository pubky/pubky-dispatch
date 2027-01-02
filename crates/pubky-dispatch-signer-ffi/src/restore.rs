//! Restoring the signer from its backup on the Homeserver (Dispatch spec 12.8, Dispatch wire
//! 3.13).
//!
//! The signer writes and reads its backup itself, through the host's Homeserver: an ordinary
//! delivery writes it first. A restore runs `resume` itself, and works the other way round:
//! it tries the backup it owes once its delivery has won, before the version is published
//! (Dispatch wire 3.13). If that write fails, `Alert::BackupNotWritten` is raised, the backup
//! stays owed, and the publication goes on. These calls take the backup's records as this
//! install's, on a new store, over unusable records, or in place.

use crate::signer::{Opener, bind_signer};
use crate::{
    HostStore, HostVault, IdentityDocView, Signer, SignerEnvironment, SignerFfiError,
    UserConfirmation,
};
use pubky_dispatch_signer::{RecordsDiscarded, RestoreConfirmed, UserConfirmed};
use std::sync::Arc;

/// The host's word that it showed the user what unusable local records may lose (claims,
/// undelivered changes, pending effects and local history) and the user chose to restore
/// over them (Dispatch spec 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RecordsDiscardedConfirmation {
    /// The host showed what the records may lose and the user confirmed the restore
    /// (Dispatch spec 12.8).
    ShownAndConfirmed,
}

impl From<RecordsDiscardedConfirmation> for RecordsDiscarded {
    fn from(confirmation: RecordsDiscardedConfirmation) -> Self {
        match confirmation {
            RecordsDiscardedConfirmation::ShownAndConfirmed => Self::shown_and_confirmed(),
        }
    }
}

/// A restore from the backup on a store that holds no records for the identity.
pub(crate) fn restore_new(confirmation: UserConfirmation) -> Opener {
    Opener::RestoreNew(RestoreConfirmed::from(UserConfirmed::from(confirmation)))
}

/// A restore from the backup over records it proves unusable.
pub(crate) fn restore_over_unusable(confirmation: RecordsDiscardedConfirmation) -> Opener {
    Opener::RestoreOverUnusable(confirmation.into())
}

#[uniffi::export]
impl SignerEnvironment {
    /// Set up this install from the signer backup on the Homeserver, for the identity whose
    /// key the vault holds and whose records the store doesn't hold, as on a new device
    /// (Dispatch spec 12.8, Dispatch wire 3.13). This install gets a signer ID of its own,
    /// delivers the next version naming itself, writes the backup it owes once that delivery
    /// has won, and publishes the version: the restore runs `resume` itself. A backup taken
    /// while a recovery was in progress restores that recovery, delivering its saved version
    /// first (Dispatch spec 12.6): when the service it names takes that version, the signer
    /// opens with `SignerStatus::Signing`; when it hasn't yet, with `Recovering`, or
    /// `RecoveryRefused` when the service refuses the version, and the host follows that
    /// status.
    ///
    /// The host calls this only from the user's own action, which is the `confirmation`:
    /// restoring the app, signing in to the identity, or starting the take-over the host
    /// offers when `identity.json` names another install than the app's own. This takes the
    /// role from whichever install signs, also from one that took over after the host last
    /// read that document: an app that restores by itself calls
    /// [`SignerEnvironment::restore_own`] (Dispatch spec 12.8). Once this returns, the host
    /// saves the signer's `install_id` in the app's own backup.
    ///
    /// Shut down an open signer for this identity on the store first: while one holds its
    /// records, this is refused with `StoreErrorKind::InUse`. A store that holds usable
    /// records for the identity is refused with `RefusalKind::AlreadySetUp` and left as it is;
    /// records that don't decode answer `SignerFfiError::Records` (`Undecodable`) first, and
    /// one that stays so is replaced only through
    /// [`SignerEnvironment::restore_signer_over_unusable`], on its own confirmation. Those of
    /// another version of the app answer `RecordsFailure::InvalidHeader`, and nothing
    /// replaces them: the updated app opens them. The records of a completed hand-over, left
    /// when their deletion was interrupted, don't count: the restore takes their place
    /// (Dispatch spec 12.8). A restore that fails after it committed the backup's records
    /// leaves them: `open_signer` and `resume` go on from them. A failure answers once the host has
    /// answered the release of the records the restore took; a release it leaves unconfirmed stays
    /// owed, and is tried again before the store's next acquisition (`release_owed_locks`). A
    /// shutdown of the store stops a restore still running, at the point it has reached, which
    /// leaves what a crash there would. The refusals of the backup itself (`NoBackup`,
    /// `UnreadableBackup`, `StaleBackup`, `WrittenByLaterVersion`) and what to do:
    /// [signer host guide, 2.13](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#213-backup-and-restore).
    pub async fn restore_signer(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        confirmation: UserConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(
            |handle| self.signer_env(handle),
            store,
            vault,
            restore_new(confirmation),
        )
        .await
    }

    /// Restore from the signer backup over the store's records for the identity, which this
    /// call itself proves unusable, after the user accepted what they may lose (Dispatch spec
    /// 12.8, Dispatch wire 3.13). What the readable records still bind (versions and epochs
    /// spent, revoked App IDs, pending revocations, flows in progress, alarms) keeps binding,
    /// and no record is deleted before the replacement is committed.
    ///
    /// Shut down an open signer for this identity on the store first: while one holds its
    /// records, this is refused with `StoreErrorKind::InUse`. Usable records are refused with
    /// `RefusalKind::AlreadySetUp`, a store with none with `RefusalKind::NotSetUp`, and
    /// records of another version of the app, which the updated app opens, with
    /// `RecordsFailure::InvalidHeader`; otherwise as [`SignerEnvironment::restore_signer`].
    pub async fn restore_signer_over_unusable(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        confirmation: RecordsDiscardedConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(
            |handle| self.signer_env(handle),
            store,
            vault,
            restore_over_unusable(confirmation),
        )
        .await
    }
}

#[cfg(feature = "sqlite-store")]
#[uniffi::export]
impl SignerEnvironment {
    /// [`SignerEnvironment::restore_signer`] on the built-in encrypted SQLite store in
    /// `store_dir` (Dispatch spec 12.8). The store key follows
    /// [`SignerEnvironment::create_signer_sqlite`]: a fresh key, stored into
    /// `store_key_vault`, only when that vault is empty and the directory holds no database
    /// with records; otherwise the key the vault holds. A restore that fails leaves the key and the database: calling this again,
    /// or `open_signer_sqlite` once the backup's records were committed, goes on.
    pub async fn restore_signer_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        confirmation: UserConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        crate::sqlite_store::bind_signer_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            restore_new(confirmation),
        )
        .await
    }

    /// [`SignerEnvironment::restore_signer_over_unusable`] on the built-in encrypted SQLite
    /// store in `store_dir` (Dispatch spec 12.8). The database and its key must exist, as for
    /// [`SignerEnvironment::open_signer_sqlite`]: a directory with no database is refused
    /// with `RefusalKind::NotSetUp`, an empty `store_key_vault` with
    /// [`SignerFfiError::StoreKey`].
    pub async fn restore_signer_over_unusable_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        confirmation: RecordsDiscardedConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        crate::sqlite_store::bind_signer_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            restore_over_unusable(confirmation),
        )
        .await
    }
}

#[uniffi::export]
impl Signer {
    /// Restore this install's records from the signer backup on the Homeserver, in place:
    /// when they are behind a newer version of its own (`SignerStatus::RecordsBehind`), or
    /// when another install signs (`SignerStatus::ManagedBy`), or set the identity up before
    /// this one's first version (`SignerStatus::FirstAccountPresent`, `FirstEnrollmentHeld`),
    /// and the user has this one take over (Dispatch spec 12.8, Dispatch wire 3.13). Returns the
    /// version this install delivers as the signer. As on a new store, the restore runs
    /// `resume` itself, and a backup taken while a recovery was in progress leaves the signer
    /// `Signing` when the service took the recovery's saved version, and otherwise
    /// `Recovering` or `RecoveryRefused`.
    ///
    /// Refused with `RefusalKind::Erased`, `FlowInProgress`, `HandingOver`, `TakingOver`,
    /// `NoBackup`, `UnreadableBackup`, `StaleBackup` or `WrittenByLaterVersion`; otherwise as
    /// `resume`. A signer call,
    /// which waits its turn behind the call the signer is running: never awaited from inside
    /// a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn restore(
        &self,
        confirmation: UserConfirmation,
    ) -> Result<IdentityDocView, SignerFfiError> {
        let confirmed = UserConfirmed::from(confirmation);
        self.call(move |signer| {
            Box::pin(async move { Ok(Box::pin(signer.restore(confirmed)).await?.into()) })
        })
        .await
    }
}

#[cfg(test)]
#[cfg(feature = "test-fixtures")]
pub(crate) mod tests {
    use super::*;
    use crate::{
        FixtureService, HomeserverFailure, HostHomeserver, RefusalKind, SignerStatus,
        VaultAddOutcome, VaultFailure, protocol, test_host::MemoryHost,
    };
    use pubky_dispatch_client::store::{KeyValue, StateStore, WriteBatch};
    use pubky_dispatch_client::testing::Fault;
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    use pubky_dispatch_signer::state::signer_namespace;
    use std::{collections::BTreeMap, sync::Mutex};

    pub(crate) const SEED: [u8; 32] = [
        0xf6, 0x98, 0x6c, 0xa5, 0x7b, 0xe7, 0x38, 0xd6, 0x81, 0x45, 0xe3, 0xc0, 0x6e, 0xf2, 0xd1,
        0xdc, 0x30, 0x25, 0x95, 0x2f, 0xc2, 0xbe, 0x9d, 0x62, 0x46, 0xc6, 0x49, 0x74, 0x10, 0x51,
        0x91, 0x42,
    ];
    pub(crate) const ORIGIN: &str = "https://dispatch.example";
    pub(crate) const CONFIRMED: UserConfirmation = UserConfirmation::ShownAndConfirmed;
    pub(crate) const DISCARDED: RecordsDiscardedConfirmation =
        RecordsDiscardedConfirmation::ShownAndConfirmed;

    pub(crate) struct Vault;

    impl HostVault for Vault {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            Ok(Some(SEED.to_vec()))
        }
        fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            Err(VaultFailure::Locked)
        }
        fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
            Err(VaultFailure::Locked)
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct Home {
        pub(crate) files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        /// What the next read or write of a path does before it answers.
        hold: Arc<Mutex<Option<(Call, String, Hold)>>>,
        /// Told once a held call has begun.
        entered: Arc<tokio::sync::Notify>,
        /// Lets a call held by [`Hold::Wait`] go on.
        release: Arc<tokio::sync::Notify>,
        /// The paths of the writes begun, in order.
        begun: Arc<Mutex<Vec<String>>>,
        /// The paths of the writes that succeeded, in order.
        written: Arc<Mutex<Vec<String>>>,
        /// The thread of a shutdown a held call asked for.
        closing: Arc<crate::signer::Closing>,
    }

    /// A Homeserver call that can be held.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Call {
        Get,
        Put,
    }

    /// What a held call does: wait until the test lets it go, shut down the store's signers
    /// from inside the callback first, or answer with a close of the store's signers.
    pub(crate) enum Hold {
        Wait,
        Shutdown(MemoryHost),
        WithTheClose(MemoryHost),
    }

    impl Home {
        /// Hold the next `call` of `path` as `hold` says.
        pub(crate) fn hold(&self, call: Call, path: &str, hold: Hold) {
            *self.hold.lock().unwrap() = Some((call, path.into(), hold));
        }

        /// Carry out the hold set for this `call` of `path`, if any.
        async fn held(&self, call: Call, path: &str) {
            let held = {
                let mut hold = self.hold.lock().unwrap();
                match hold.take() {
                    Some((on, held, how)) if on == call && held == path => Some(how),
                    other => {
                        *hold = other;
                        None
                    }
                }
            };
            match held {
                Some(Hold::Wait) => {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Some(Hold::Shutdown(host)) => {
                    self.entered.notify_one();
                    let _ = crate::shutdown_signers(host.boxed()).await;
                }
                Some(Hold::WithTheClose(host)) => {
                    let slot = crate::signer::StoreSlot::Host(host.store_id().unwrap());
                    let shutdown =
                        Box::pin(async move { crate::shutdown_signers(host.boxed()).await });
                    crate::signer::answer_with_the_close(slot, shutdown, &self.closing).await;
                }
                None => {}
            }
        }

        pub(crate) fn take(&self, path: &str) -> Option<Vec<u8>> {
            self.files.lock().unwrap().remove(path)
        }

        pub(crate) fn set(&self, path: &str, bytes: Vec<u8>) {
            self.files.lock().unwrap().insert(path.into(), bytes);
        }
    }

    #[async_trait::async_trait]
    impl HostHomeserver for Home {
        async fn get(&self, path: String, _: u64) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            self.held(Call::Get, &path).await;
            Ok(self.files.lock().unwrap().get(&path).cloned())
        }
        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            self.begun.lock().unwrap().push(path.clone());
            self.held(Call::Put, &path).await;
            self.set(&path, bytes);
            self.written.lock().unwrap().push(path);
            Ok(())
        }
        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.take(&path);
            Ok(())
        }
    }

    /// The longest a scripted test may take: one that takes longer is stuck.
    pub(crate) async fn bounded(test: impl std::future::Future<Output = ()>) {
        tokio::time::timeout(std::time::Duration::from_secs(60), test)
            .await
            .expect("the test ended within its bound");
    }

    /// A signing install without apps, on its own store.
    pub(crate) async fn signing(home: &Home) -> (Arc<FixtureService>, Arc<Signer>, MemoryHost) {
        protocol::sample().unwrap();
        let service = FixtureService::new(SEED.to_vec(), Box::new(home.clone())).unwrap();
        let host = MemoryHost::default();
        let signer = service
            .create_signer(Box::new(Vault), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
        (service, signer, host)
    }

    /// As [`signing`], with one approved app.
    pub(crate) async fn enrolled(home: &Home) -> (Arc<FixtureService>, Arc<Signer>, MemoryHost) {
        let (service, signer, host) = signing(home).await;
        signer.fixture_approve_sample_app().await.unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
        (service, signer, host)
    }

    /// The signer's records the store holds for the test identity.
    pub(crate) fn records(host: &MemoryHost) -> Vec<KeyValue> {
        let identity = pubky_dispatch_core::keys::IdentityKey::from_secret(SEED).public();
        host.state()
            .records
            .scan(&signer_namespace(&identity), b"", None, 1_000)
            .unwrap()
    }

    /// The hash of the version published on the Homeserver.
    fn published_hash(home: &Home) -> Vec<u8> {
        use pubky_dispatch_core::records::{IDENTITY_PATH, IdentityDoc};
        let bytes = home
            .files
            .lock()
            .unwrap()
            .get(IDENTITY_PATH)
            .cloned()
            .unwrap();
        let signed = serde_json::from_slice(&bytes).unwrap();
        IdentityDoc::verify_named(&signed).unwrap().hash().to_vec()
    }

    /// Replace the signer's `state` record with bytes that don't decode.
    pub(crate) fn damage(host: &MemoryHost) {
        let identity = pubky_dispatch_core::keys::IdentityKey::from_secret(SEED).public();
        let mut batch = WriteBatch::new();
        batch
            .put(
                &signer_namespace(&identity),
                b"state".to_vec(),
                b"{".to_vec(),
            )
            .unwrap();
        host.state().records.commit(batch).unwrap();
    }

    /// `old`'s next change finds the version naming `signing`, and `old` stops signing.
    pub(crate) async fn stopped(old: &Signer, signing: &Signer) {
        let install = signing.install_id().unwrap();
        assert!(matches!(
            old.set_record_max_age(Some(3_600)).await,
            Err(SignerFfiError::NotNamed { install: named }) if named == install
        ));
        assert_eq!(old.status().unwrap(), SignerStatus::ManagedBy { install });
    }

    pub(crate) fn refused(result: Result<impl Sized, SignerFfiError>) -> RefusalKind {
        match result {
            Err(SignerFfiError::Refused { kind, .. }) => kind,
            Err(other) => panic!("not a refusal: {other:?}"),
            Ok(_) => panic!("not refused"),
        }
    }

    #[tokio::test]
    async fn test_restore_signer_takes_the_backup_on_a_new_store() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let before = old.identity_doc().await.unwrap().unwrap();
            let apps = old.apps().await.unwrap();
            let host = MemoryHost::default();
            let restored = service
                .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                .await
                .unwrap();
            assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
            assert_eq!(restored.identity().unwrap(), old.identity().unwrap());
            assert_ne!(restored.install_id().unwrap(), old.install_id().unwrap());
            let doc = restored.identity_doc().await.unwrap().unwrap();
            assert_eq!(doc.version, before.version + 1);
            assert_eq!(restored.apps().await.unwrap(), apps);
            assert!(host.held());
            // The old install finds the version naming the new one, and stops signing.
            stopped(&old, &restored).await;
            restored.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_signer_without_a_backup_is_refused_and_takes_nothing() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let backup = home.take(SIGNER_BACKUP_PATH).unwrap();
            let host = MemoryHost::default();
            let result = service
                .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                .await;
            assert_eq!(refused(result), RefusalKind::NoBackup);
            assert!(records(&host).is_empty());
            assert!(!host.held());
            // With the backup back, the same call on the same store goes on.
            home.set(SIGNER_BACKUP_PATH, backup);
            let restored = service
                .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                .await
                .unwrap();
            assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
            restored.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_signer_on_a_store_set_up_is_refused_and_changes_nothing() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            let install = old.install_id().unwrap();
            // While the signer holds the records, the store refuses them to the restore.
            assert!(matches!(
                service
                    .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                    .await,
                Err(SignerFfiError::Store {
                    kind: crate::StoreErrorKind::InUse,
                    ..
                })
            ));
            old.shutdown().await.unwrap();
            let kept = records(&host);
            let requests = home.files.lock().unwrap().clone();
            let result = service
                .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                .await;
            assert_eq!(refused(result), RefusalKind::AlreadySetUp);
            assert_eq!(records(&host), kept);
            assert_eq!(*home.files.lock().unwrap(), requests);
            assert!(!host.held());
            let reopened = service
                .open_signer(Box::new(Vault), host.boxed())
                .await
                .unwrap();
            assert_eq!(reopened.install_id().unwrap(), install);
            assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
            reopened.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_signer_over_unusable_replaces_damaged_records() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            let apps = old.apps().await.unwrap();
            old.shutdown().await.unwrap();
            damage(&host);
            assert!(matches!(
                service.open_signer(Box::new(Vault), host.boxed()).await,
                Err(SignerFfiError::Records {
                    kind: crate::RecordsFailure::Undecodable,
                    ..
                })
            ));
            let restored = service
                .restore_signer_over_unusable(Box::new(Vault), host.boxed(), DISCARDED)
                .await
                .unwrap();
            assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
            assert_eq!(restored.apps().await.unwrap(), apps);
            restored.shutdown().await.unwrap();
            let reopened = service
                .open_signer(Box::new(Vault), host.boxed())
                .await
                .unwrap();
            assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
            reopened.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_signer_over_unusable_refuses_usable_and_empty_stores() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            let kept = records(&host);
            let result = service
                .restore_signer_over_unusable(Box::new(Vault), host.boxed(), DISCARDED)
                .await;
            assert_eq!(refused(result), RefusalKind::AlreadySetUp);
            assert_eq!(records(&host), kept);
            let empty = MemoryHost::default();
            let result = service
                .restore_signer_over_unusable(Box::new(Vault), empty.boxed(), DISCARDED)
                .await;
            assert_eq!(refused(result), RefusalKind::NotSetUp);
            assert!(records(&empty).is_empty());
            assert!(!host.held() && !empty.held());
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_in_place_takes_over_from_the_install_that_signs() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let other = service
                .restore_signer(Box::new(Vault), MemoryHost::default().boxed(), CONFIRMED)
                .await
                .unwrap();
            let theirs = other.identity_doc().await.unwrap().unwrap();
            stopped(&old, &other).await;
            let before = old.install_id().unwrap();
            let version = old.restore(CONFIRMED).await.unwrap();
            assert!(version.version > theirs.version);
            // The open signer answers the ID the restore gave it.
            let install = old.install_id().unwrap();
            assert_ne!(install, before);
            assert_ne!(install, other.install_id().unwrap());
            assert_eq!(old.status().unwrap(), SignerStatus::Signing);
            assert_eq!(
                old.identity_doc().await.unwrap().unwrap().version,
                version.version
            );
            stopped(&other, &old).await;
            other.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_in_place_that_fails_after_its_commit_answers_the_new_install_id() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let other = service
                .restore_signer(Box::new(Vault), MemoryHost::default().boxed(), CONFIRMED)
                .await
                .unwrap();
            stopped(&old, &other).await;
            let before = old.install_id().unwrap();
            service.fail_next(Fault::Unreachable {
                path: "/identity".into(),
                after: 0,
            });
            old.restore(CONFIRMED).await.unwrap_err();
            // The records hold the new ID already: the open signer answers it, and the version
            // delivered next names it.
            let install = old.install_id().unwrap();
            assert_ne!(install, before);
            old.resume().await.unwrap();
            assert_eq!(old.install_id().unwrap(), install);
            stopped(&other, &old).await;
            other.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_in_place_without_a_backup_is_refused() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let other = service
                .restore_signer(Box::new(Vault), MemoryHost::default().boxed(), CONFIRMED)
                .await
                .unwrap();
            stopped(&old, &other).await;
            home.take(SIGNER_BACKUP_PATH).unwrap();
            assert_eq!(refused(old.restore(CONFIRMED).await), RefusalKind::NoBackup);
            assert!(matches!(
                old.status().unwrap(),
                SignerStatus::ManagedBy { .. }
            ));
            old.shutdown().await.unwrap();
            assert!(matches!(old.restore(CONFIRMED).await,
                Err(SignerFfiError::InvalidInput { reason }) if reason == "the signer is closed"));
            other.shutdown().await.unwrap();
        })
        .await;
    }
    /// Within this a shutdown answers: well under the wait it gives a signer that doesn't
    /// close (`SHUTDOWN_WAIT`).
    const PROMPTLY: std::time::Duration = std::time::Duration::from_secs(5);

    #[tokio::test]
    async fn test_shutdown_stops_a_restore_waiting_on_the_homeserver() {
        use pubky_dispatch_core::records::IDENTITY_PATH;

        // Stopped where it reads the backup, before it committed anything; where it writes
        // the backup it owes, once its delivery won; and where it publishes the version.
        for (call, path) in [
            (Call::Get, SIGNER_BACKUP_PATH),
            (Call::Put, SIGNER_BACKUP_PATH),
            (Call::Put, IDENTITY_PATH),
        ] {
            bounded(async {
                let home = Home::default();
                let (service, old, _) = enrolled(&home).await;
                let host = MemoryHost::default();
                home.written.lock().unwrap().clear();
                home.hold(call, path, Hold::Wait);
                let restoring = tokio::spawn({
                    let (service, store) = (service.clone(), host.boxed());
                    async move {
                        service
                            .restore_signer(Box::new(Vault), store, CONFIRMED)
                            .await
                    }
                });
                home.entered.notified().await;
                assert!(host.held());
                let files = home.files.lock().unwrap().clone();
                tokio::time::timeout(PROMPTLY, crate::shutdown_signers(host.boxed()))
                    .await
                    .expect("the shutdown answered promptly")
                    .unwrap();
                assert!(!host.held());
                assert!(matches!(
                    restoring.await.unwrap(),
                    Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
                ));
                // The host's own call wasn't stopped: a write still lands, late.
                assert!(!home.written.lock().unwrap().iter().any(|p| p == path));
                home.release.notify_one();
                while call == Call::Put && !home.written.lock().unwrap().iter().any(|p| p == path) {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                if call == Call::Get {
                    // Stopped before it committed: nothing was written or delivered, and
                    // the old install signs on.
                    assert!(records(&host).is_empty());
                    assert_eq!(*home.files.lock().unwrap(), files);
                    assert_eq!(old.status().unwrap(), SignerStatus::Signing);
                }
                // The store opens again: the same restore runs to its end, or, once it had
                // committed the backup's records, an open and `resume` go on from them.
                let restored = match service
                    .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                    .await
                {
                    Ok(restored) => {
                        assert!(call == Call::Get);
                        restored
                    }
                    Err(SignerFfiError::Refused {
                        kind: RefusalKind::AlreadySetUp,
                        ..
                    }) => {
                        assert!(call == Call::Put);
                        let reopened = service
                            .open_signer(Box::new(Vault), host.boxed())
                            .await
                            .unwrap();
                        reopened.resume().await.unwrap();
                        reopened
                    }
                    Err(other) => panic!("not taken up again: {other:?}"),
                };
                assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
                // The backup the restore owes is written before the version is published,
                // and what is published is the restored signer's version.
                let written = home.written.lock().unwrap().clone();
                let at = |path: &str| written.iter().position(|written| written == path);
                assert!(
                    matches!((at(SIGNER_BACKUP_PATH), at(IDENTITY_PATH)), (Some(backup), Some(published)) if backup < published),
                    "the backup is written, then the version published: {written:?}"
                );
                assert_eq!(published_hash(&home), restored.identity_doc().await.unwrap().unwrap().hash);
                stopped(&old, &restored).await;
                restored.shutdown().await.unwrap();
                old.shutdown().await.unwrap();
            })
            .await;
        }
        // Also over unusable records: stopped before committing, leaving damaged records and
        // the Homeserver intact so the same restore can run to completion.
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            old.shutdown().await.unwrap();
            damage(&host);
            let damaged = records(&host);
            let files = home.files.lock().unwrap().clone();
            home.hold(Call::Get, SIGNER_BACKUP_PATH, Hold::Wait);
            let restoring = tokio::spawn({
                let (service, store) = (service.clone(), host.boxed());
                async move {
                    service
                        .restore_signer_over_unusable(Box::new(Vault), store, DISCARDED)
                        .await
                }
            });
            home.entered.notified().await;
            tokio::time::timeout(PROMPTLY, crate::shutdown_signers(host.boxed()))
                .await
                .expect("the shutdown answered promptly")
                .unwrap();
            assert!(!host.held());
            assert!(matches!(
                restoring.await.unwrap(),
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            home.release.notify_one();
            assert_eq!(records(&host), damaged);
            assert_eq!(*home.files.lock().unwrap(), files);
            let restored = service
                .restore_signer_over_unusable(Box::new(Vault), host.boxed(), DISCARDED)
                .await
                .unwrap();
            assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
            restored.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_shutdown_from_inside_a_homeserver_callback_of_a_restore() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let host = MemoryHost::default();
            home.hold(Call::Get, SIGNER_BACKUP_PATH, Hold::Shutdown(host.clone()));
            let restoring = service.restore_signer(Box::new(Vault), host.boxed(), CONFIRMED);
            assert!(matches!(
                tokio::time::timeout(PROMPTLY, restoring)
                    .await
                    .expect("the restore answered promptly"),
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            tokio::time::timeout(PROMPTLY, crate::shutdown_signers(host.boxed()))
                .await
                .expect("the shutdown answered promptly")
                .unwrap();
            assert!(!host.held());
            let restored = service
                .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                .await
                .unwrap();
            assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
            restored.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_shutdown_wins_over_a_homeserver_answer_ready_with_it() {
        use pubky_dispatch_core::records::IDENTITY_PATH;

        // Each Homeserver answer a restore waits for is ready on the same wake as a close of
        // the store's signers: the backup read, with the backup there and with no file, the
        // write of the backup it owes, and the publication. The close wins, on a new store
        // and over unusable records: no write begins after it, and the restore answers as
        // on a closed signer.
        for over_unusable in [false, true] {
            for (call, path, there) in [
                (Call::Get, SIGNER_BACKUP_PATH, true),
                (Call::Get, SIGNER_BACKUP_PATH, false),
                (Call::Put, SIGNER_BACKUP_PATH, true),
                (Call::Put, IDENTITY_PATH, true),
            ] {
                bounded(async {
                    let home = Home::default();
                    let (service, old, old_host) = enrolled(&home).await;
                    let host = if over_unusable {
                        old.shutdown().await.unwrap();
                        damage(&old_host);
                        old_host
                    } else {
                        MemoryHost::default()
                    };
                    if !there {
                        home.take(SIGNER_BACKUP_PATH).unwrap();
                    }
                    let before = records(&host);
                    let files = home.files.lock().unwrap().clone();
                    home.begun.lock().unwrap().clear();
                    home.hold(call, path, Hold::WithTheClose(host.clone()));
                    let restoring = async {
                        if over_unusable {
                            service
                                .restore_signer_over_unusable(
                                    Box::new(Vault),
                                    host.boxed(),
                                    DISCARDED,
                                )
                                .await
                        } else {
                            service
                                .restore_signer(Box::new(Vault), host.boxed(), CONFIRMED)
                                .await
                        }
                    };
                    let answer = tokio::time::timeout(PROMPTLY, restoring)
                        .await
                        .expect("the restore answered promptly");
                    let case = format!("over_unusable={over_unusable} {path} there={there}");
                    assert!(
                        matches!(&answer, Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")),
                        "{case}: {:?}",
                        answer.as_ref().err()
                    );
                    // The shutdown the held call asked for answers once the restore let go
                    // of the store, its own thread included.
                    let closing = tokio::time::timeout(PROMPTLY, async {
                        loop {
                            if let Some(closing) = home.closing.lock().unwrap().take() {
                                break closing;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                    })
                    .await
                    .expect("the held call asked for the shutdown");
                    tokio::task::spawn_blocking(move || closing.join().unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(!host.held());
                    // No write began after the held call.
                    let begun = home.begun.lock().unwrap().clone();
                    if call == Call::Get {
                        assert_eq!(begun, Vec::<String>::new(), "{case}");
                        // Stopped before it committed: nothing changed.
                        assert_eq!(*home.files.lock().unwrap(), files, "{case}");
                        assert_eq!(records(&host), before, "{case}");
                        if !over_unusable {
                            assert_eq!(old.status().unwrap(), SignerStatus::Signing);
                        }
                    } else {
                        assert_eq!(begun.last().map(String::as_str), Some(path), "{case}");
                    }
                    if !over_unusable {
                        old.shutdown().await.unwrap();
                    }
                })
                .await;
            }
        }
    }
}
