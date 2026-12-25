//! The two calls with which an app that holds the identity key signs here (Dispatch spec 4.3,
//! 12.8): going on by itself as the signer it was, and taking over when the user starts it.
//!
//! Each restores from the signer backup, over records that don't read or verify too, and
//! goes on with the identity key alone where the backup can't be used, asking nothing more.

use crate::signer::{Opening, SignerWork, StoreCall, bind_signer, open_entry};
use crate::{HostStore, HostVault, Signer, SignerEnvironment, SignerFfiError};
use pubky_dispatch_signer::{
    IdentityKeyring, RestoredSigner, Signer as NativeSigner, SignerEnv, UserAction,
};
use std::fmt;
use std::sync::Arc;

/// The host's word that the user's own action stands for a restore, with nothing shown first:
/// restoring the app, signing in to the identity, or starting the take-over (Dispatch spec
/// 12.8). The repair of this install's own records, unusable or behind, needs no action of theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RestoreConfirmation {
    /// The user's own action started the call, or it repairs this install's own records
    /// (Dispatch spec 12.8).
    ByOwnAction,
}

impl From<RestoreConfirmation> for UserAction {
    fn from(confirmation: RestoreConfirmation) -> Self {
        match confirmation {
            RestoreConfirmation::ByOwnAction => Self::started(),
        }
    }
}

/// What [`SignerEnvironment::restore_own`] and [`SignerEnvironment::take_over_signing`] give
/// (Dispatch spec 12.8).
#[derive(uniffi::Record)]
pub struct RestoredSignerView {
    /// The open signer. The host saves its `install_id` in the app's own backup, also when it
    /// is unchanged (Dispatch spec 12.8). Its status isn't `SignerStatus::Signing` where a
    /// provider loss is still in progress: the host follows that status (Dispatch spec 12.6).
    pub signer: Arc<Signer>,
    /// The App IDs of the apps cut off, ascending, since no copy of their certificate was
    /// found: each must connect again. The host shows them now, as no later call names them (Dispatch
    /// spec 12.8).
    pub cut_off: Vec<Vec<u8>>,
    /// Whether this install's records didn't read or verify and were replaced. A removal that
    /// hasn't reached the Dispatch, an approval its app hasn't collected and an alert not seen
    /// may be lost: the host tells the user and asks nothing. The signer holds
    /// `Alert::RecordsReplaced` until it is cleared (Dispatch spec 12.8).
    pub records_replaced: bool,
}

impl fmt::Debug for RestoredSignerView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RestoredSignerView(..)")
    }
}

/// Either call, with the signer ID the app kept for the one it makes by itself.
pub(crate) struct SignHere {
    own: Option<[u8; 16]>,
    action: UserAction,
}

impl SignHere {
    /// Going on as the signer `signer_id` names. One that isn't 16 bytes is refused before the
    /// host is asked anything.
    pub(crate) fn own(
        signer_id: &[u8],
        confirmation: RestoreConfirmation,
    ) -> Result<Self, SignerFfiError> {
        let own = signer_id
            .try_into()
            .map_err(|_| SignerFfiError::InvalidInput {
                reason: "a signer ID must be 16 bytes".into(),
            })?;
        Ok(Self {
            own: Some(own),
            action: confirmation.into(),
        })
    }

    /// Taking over from whichever install signs.
    pub(crate) fn take_over(confirmation: RestoreConfirmation) -> Self {
        Self {
            own: None,
            action: confirmation.into(),
        }
    }
}

impl StoreCall for SignHere {
    type Native = RestoredSigner;
    type Answer = RestoredSignerView;

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        None
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        true
    }

    fn run(self, env: SignerEnv, keyring: IdentityKeyring) -> SignerWork<'static, RestoredSigner> {
        Box::pin(async move {
            let action = self.action;
            Ok(match self.own {
                Some(own) => NativeSigner::restore_own(env, keyring, own, action).await?,
                None => NativeSigner::take_over_signing(env, keyring, action).await?,
            })
        })
    }

    #[cfg(feature = "sqlite-store")]
    fn discard(restored: RestoredSigner) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        <crate::signer::Opener as StoreCall>::discard(restored.signer)
    }

    fn finish(
        opening: Opening,
        run: SignerWork<'static, RestoredSigner>,
    ) -> SignerWork<'static, RestoredSignerView> {
        Box::pin(async move {
            let mut told = (Vec::new(), false);
            let opened = async {
                let restored = run.await?;
                told = (restored.cut_off, restored.records_replaced);
                Ok(restored.signer)
            };
            let signer = open_entry(opening, opened).await?;
            Ok(RestoredSignerView {
                signer,
                cut_off: told.0.iter().map(|app| app.to_vec()).collect(),
                records_replaced: told.1,
            })
        })
    }
}

#[uniffi::export]
impl SignerEnvironment {
    /// Go on as the signer with the records of this app's own install, whose signer ID the app
    /// kept as `signer_id` (Dispatch spec 12.8). The host calls this by itself: as part of the
    /// user's own restore of the app or sign-in to the identity, when `open_signer` finds
    /// records that don't read or verify (`SignerFfiError::Records` or `StoredData`, but not
    /// `RecordsFailure::InvalidHeader`), and when a signer finds its records behind
    /// (`SignerStatus::RecordsBehind`). Of two copies of one install, the one restored last
    /// signs under a new signer ID, and this call on the other answers
    /// `SignerFfiError::NotNamed`. That one's records then say which install signs
    /// (`SignerStatus::ManagedBy`), unless they still hold a first setup, a provider loss whose
    /// enrollment has no answer yet, or a recovery with the key alone
    /// (`Signer::pending_key_recovery`): those stay as they are.
    ///
    /// It goes on only while the version it builds on names `signer_id` or the install the
    /// store holds, on an empty store, in place, and over records that don't read or verify.
    /// It restores from the signer backup, and with the identity key alone where the backup is
    /// missing, unreadable or stale, or its own service can't check it. After a failure, the
    /// host makes the same call again: it finishes what was left.
    ///
    /// Shut down an open signer for this identity on the store first: while one holds its
    /// records, this is refused with `StoreErrorKind::InUse`. The store's release after a
    /// failure and a shutdown of the store are as for [`SignerEnvironment::restore_signer`].
    ///
    /// Answers `SignerFfiError::NotNamed` when another install signs, one that took over
    /// during the call included: that install keeps the role, and the host offers
    /// [`SignerEnvironment::take_over_signing`]. `RefusalKind::KeyRecovery` with
    /// `KeyRecoveryStopKind::NoCopy` means that nothing shows a signer, and
    /// [`SignerEnvironment::create_signer`] sets the identity up; and with `NotServing`,
    /// as after a transport, Homeserver, store or vault failure, that the same call is made
    /// again later; with `SurveyChanged`, it is made again at once.
    /// `RecordsFailure::InvalidHeader` means that another version of the app wrote the store's
    /// records, and `RefusalKind::WrittenByLaterVersion` that a later one wrote the backup or
    /// `identity.json`: nothing is changed, and the user updates the app.
    /// `RefusalKind::FlowInProgress` and `RefusalKind::HandingOver` mean that the records hold
    /// a hand-over, a take-over that has won or a first setup, which its own call ends first. A
    /// take-over that hasn't won is replaced once this install signs, and stays as it is
    /// otherwise. Those calls, and the rest:
    /// [signer host guide, 2.13](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#213-backup-and-restore).
    pub async fn restore_own(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        signer_id: Vec<u8>,
        confirmation: RestoreConfirmation,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        let call = SignHere::own(&signer_id, confirmation)?;
        bind_signer(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// Sign for the identity from this install on, whichever install signs now (Dispatch spec
    /// 4.3, 12.8). The host calls this only when the user starts it, never by itself: two
    /// installs would take the role from each other in turns. It never hides the offer from a
    /// holder of the identity key. `SignerFfiError::NotNamed` means that another install's
    /// version won at the same time, and the user may start it again. Otherwise as
    /// [`SignerEnvironment::restore_own`].
    pub async fn take_over_signing(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        confirmation: RestoreConfirmation,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        let call = SignHere::take_over(confirmation);
        bind_signer(|handle| self.signer_env(handle), store, vault, call).await
    }
}

#[cfg(feature = "sqlite-store")]
#[uniffi::export]
impl SignerEnvironment {
    /// [`SignerEnvironment::restore_own`] on the built-in encrypted SQLite store in
    /// `store_dir` (Dispatch spec 12.8). The store key follows
    /// [`SignerEnvironment::restore_signer_sqlite`].
    pub async fn restore_own_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        signer_id: Vec<u8>,
        confirmation: RestoreConfirmation,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        let call = SignHere::own(&signer_id, confirmation)?;
        crate::sqlite_store::bind_signer_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            call,
        )
        .await
    }

    /// [`SignerEnvironment::take_over_signing`] on the built-in encrypted SQLite store in
    /// `store_dir` (Dispatch spec 12.8). The store key follows
    /// [`SignerEnvironment::restore_signer_sqlite`].
    pub async fn take_over_signing_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        confirmation: RestoreConfirmation,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        crate::sqlite_store::bind_signer_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            SignHere::take_over(confirmation),
        )
        .await
    }
}

#[cfg(test)]
#[cfg(feature = "test-fixtures")]
mod tests {
    use super::*;
    use crate::restore::tests::{
        Call, Hold, Home, Vault, bounded, damage, enrolled, records, stopped,
    };
    use crate::test_host::MemoryHost;
    use crate::{AlertFacts, FixtureService, KeyRecoveryStopKind, SignerStatus};
    use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};

    const OWN: RestoreConfirmation = RestoreConfirmation::ByOwnAction;

    async fn restore_own(
        service: &FixtureService,
        host: &MemoryHost,
        signer_id: &[u8],
    ) -> Result<RestoredSignerView, SignerFfiError> {
        service
            .restore_own(Box::new(Vault), host.boxed(), signer_id.to_vec(), OWN)
            .await
    }

    async fn take_over(
        service: &FixtureService,
        host: &MemoryHost,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        service
            .take_over_signing(Box::new(Vault), host.boxed(), OWN)
            .await
    }

    #[tokio::test]
    async fn test_restore_own_leaves_the_role_and_take_over_signing_takes_it() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let install = old.install_id().unwrap();
            let apps = old.apps().await.unwrap();
            let host = MemoryHost::default();
            let restored = restore_own(&service, &host, &install).await.unwrap();
            assert_eq!(restored.signer.status().unwrap(), SignerStatus::Signing);
            assert_eq!(restored.signer.apps().await.unwrap(), apps);
            assert!(restored.cut_off.is_empty() && !restored.records_replaced);
            let named = restored.signer.install_id().unwrap();
            assert_ne!(named, install);
            stopped(&old, &restored.signer).await;

            // With the ID kept before, on a store of its own: the other install keeps the
            // role, until the user takes it over.
            let third = MemoryHost::default();
            let files = home.files.lock().unwrap().clone();
            assert!(matches!(
                restore_own(&service, &third, &install).await,
                Err(SignerFfiError::NotNamed { install }) if install == named
            ));
            assert!(records(&third).is_empty() && !third.held());
            assert_eq!(*home.files.lock().unwrap(), files);
            let taken = take_over(&service, &third).await.unwrap();
            stopped(&restored.signer, &taken.signer).await;
            taken.signer.shutdown().await.unwrap();
            restored.signer.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_own_tells_what_a_repair_lost() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            let install = old.install_id().unwrap();
            let app = old.apps().await.unwrap().remove(0).app_id;
            old.shutdown().await.unwrap();
            damage(&host);
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let restored = restore_own(&service, &host, &install).await.unwrap();
            assert_eq!(restored.cut_off, [app]);
            assert!(restored.records_replaced);
            let mut alerts = restored.signer.alerts().await.unwrap();
            alerts.retain(|alert| matches!(alert.facts(), AlertFacts::RecordsReplaced));
            assert_eq!(alerts.len(), 1);
            alerts[0].clear().await.unwrap();
            let named = restored.signer.install_id().unwrap();
            restored.signer.shutdown().await.unwrap();
            let again = restore_own(&service, &host, &named).await.unwrap();
            assert!(again.cut_off.is_empty() && !again.records_replaced);
            again.signer.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_restore_own_keeps_its_refusals_apart() {
        bounded(async {
            let home = Home::default();
            let (service, old, host) = enrolled(&home).await;
            let install = old.install_id().unwrap();
            // An ID that isn't one is refused before the host is asked anything.
            let empty = MemoryHost::default();
            assert!(matches!(
                restore_own(&service, &empty, &install[1..]).await,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("16 bytes")
            ));
            // The signer on this store is open.
            assert!(matches!(
                restore_own(&service, &host, &install).await,
                Err(SignerFfiError::Store {
                    kind: crate::StoreErrorKind::InUse,
                    ..
                })
            ));
            // Nothing published shows a signer.
            home.take(SIGNER_BACKUP_PATH).unwrap();
            home.take(IDENTITY_PATH).unwrap();
            assert!(matches!(
                restore_own(&service, &empty, &install).await,
                Err(SignerFfiError::Refused {
                    stop: Some(KeyRecoveryStopKind::NoCopy),
                    ..
                })
            ));
            assert!(records(&empty).is_empty() && !empty.held());
            old.shutdown().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_shutdown_stops_a_take_over_that_goes_on_when_called_again() {
        bounded(async {
            let home = Home::default();
            let (service, old, _) = enrolled(&home).await;
            let host = MemoryHost::default();
            home.hold(Call::Put, SIGNER_BACKUP_PATH, Hold::Shutdown(host.clone()));
            assert!(matches!(
                take_over(&service, &host).await,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            crate::shutdown_signers(host.boxed()).await.unwrap();
            assert!(!host.held());
            let taken = take_over(&service, &host).await.unwrap();
            assert_eq!(taken.signer.status().unwrap(), SignerStatus::Signing);
            stopped(&old, &taken.signer).await;
            taken.signer.shutdown().await.unwrap();
            old.shutdown().await.unwrap();
        })
        .await;
    }
}
