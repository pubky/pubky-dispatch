//! Restoring the signer from its backup on the Homeserver (Dispatch spec 12.8, Dispatch wire
//! 3.13).
//!
//! The signer writes and reads its backup itself, through the host's Homeserver: every
//! delivery writes it first, and `resume` writes the one a restore owes. These calls take
//! the backup's records as this install's, on a new store, over unusable records, or in
//! place.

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
    /// delivers the next version naming itself, and publishes it; `resume` then writes its
    /// backup.
    ///
    /// Shut down an open signer for this identity on the store first: while one holds its
    /// records, this is refused with `StoreErrorKind::InUse`. A store that holds records for
    /// the identity is refused with `RefusalKind::AlreadySetUp` and left as it is. A restore
    /// that fails after it committed the backup's records leaves them: `open_signer` and
    /// `resume` go on from them. The refusals of the backup itself (`NoBackup`,
    /// `UnreadableBackup`, `StaleBackup`) and what to do:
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
    /// `RefusalKind::AlreadySetUp`, a store with none with `RefusalKind::NotSetUp`;
    /// otherwise as [`SignerEnvironment::restore_signer`].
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
    /// [`SignerEnvironment::create_signer_sqlite`]: a directory with no database gets a
    /// fresh key, stored into `store_key_vault`, and one with a database uses the key the
    /// vault holds. A restore that fails leaves the key and the database: calling this again,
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
    /// when another install signs and the user has this one take over
    /// (`SignerStatus::ManagedBy`) (Dispatch spec 12.8, Dispatch wire 3.13). Returns the
    /// version this install delivers as the signer.
    ///
    /// Refused with `RefusalKind::Erased`, `FlowInProgress`, `HandingOver`, `TakingOver`,
    /// `NoBackup`, `UnreadableBackup` or `StaleBackup`; otherwise as `resume`. A signer call,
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
    }

    impl Home {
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
            Ok(self.files.lock().unwrap().get(&path).cloned())
        }
        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            self.set(&path, bytes);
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

    /// A signing install with one approved app, on its own store.
    pub(crate) async fn enrolled(home: &Home) -> (Arc<FixtureService>, Arc<Signer>, MemoryHost) {
        protocol::sample().unwrap();
        let service = FixtureService::new(SEED.to_vec(), Box::new(home.clone())).unwrap();
        let host = MemoryHost::default();
        let signer = service
            .create_signer(Box::new(Vault), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        signer.resume().await.unwrap();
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
                Err(SignerFfiError::Store { .. })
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
            assert!(
                service
                    .open_signer(Box::new(Vault), host.boxed())
                    .await
                    .is_err()
            );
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
            let version = old.restore(CONFIRMED).await.unwrap();
            assert!(version.version > theirs.version);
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
}
