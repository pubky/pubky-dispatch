//! Periodic upkeep, revocations, departures, purging and full-bundle requests (Dispatch spec
//! 3.5, 4.3, 12.2, 12.3; Dispatch wire 3.3, 3.5, 7.4.11, 7.4.12).
//!
//! Each of these is a signer call, as `resume` is: it waits its turn behind the call the
//! signer is running. None of them may be awaited from inside a host callback of the same
//! signer
//! ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
//!
//! See the [signer host guide](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md),
//! sections 2.14, 3.3 and 3.5.

use crate::{IdentityDocView, Signer, SignerFfiError};
use pubky_dispatch_signer::{RunDue, UserConfirmed};
use std::fmt;

/// What a [`Signer::run_due`] run left for the next run (Dispatch spec 4.3).
#[derive(Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct RunDueView {
    /// More certificates were due for renewal than one run renews (Dispatch spec 3.1).
    pub renewals_left: bool,
    /// More full-bundle requests were pending than one run answers (Dispatch wire 3.5).
    pub full_bundles_left: bool,
    /// More removed apps' records were owed, to check or to delete, than one run handles
    /// (Dispatch spec 12.2).
    pub deletions_left: bool,
    /// The run's time passed before all its later steps started (Dispatch spec 4.3).
    pub steps_left: bool,
    /// Whether any bound cut the run short: the host schedules another run soon, not in a
    /// tight loop (Dispatch spec 4.3).
    pub more_due: bool,
}

impl fmt::Debug for RunDueView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RunDueView(..)")
    }
}

impl From<RunDue> for RunDueView {
    fn from(due: RunDue) -> Self {
        Self {
            renewals_left: due.renewals_left,
            full_bundles_left: due.full_bundles_left,
            deletions_left: due.deletions_left,
            steps_left: due.steps_left,
            more_due: due.more_due(),
        }
    }
}

/// The host's word that it showed the user what a step does and the user confirmed it: a
/// revocation cuts an app off for good (Dispatch spec 12.2). For a restore, the user's own
/// action that starts it stands for that, with no separate question
/// (`SignerEnvironment::restore_signer`, Dispatch spec 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UserConfirmation {
    /// The host showed the consequence (including any open attempt count and distrust time)
    /// and the user confirmed it (Dispatch spec 12.2), or the user started the restore
    /// themselves (Dispatch spec 12.8).
    ShownAndConfirmed,
}

impl From<UserConfirmation> for UserConfirmed {
    fn from(confirmation: UserConfirmation) -> Self {
        match confirmation {
            UserConfirmation::ShownAndConfirmed => Self::shown_and_confirmed(),
        }
    }
}

fn app_id_16(bytes: &[u8]) -> Result<[u8; 16], SignerFfiError> {
    bytes.try_into().map_err(|_| SignerFfiError::InvalidInput {
        reason: "an app ID must be 16 bytes".into(),
    })
}

#[uniffi::export]
impl Signer {
    /// Run the signer's periodic work within its time and step budgets: resumes pending flows,
    /// completes removals and departures, closes taken-up renewals, renews expiring
    /// certificates, answers pending full-bundle requests, and deletes removed apps'
    /// Homeserver records (Dispatch spec 4.3, 12.2, 12.3).
    ///
    /// When [`RunDueView::more_due`] is true, schedule another run soon rather than in a tight
    /// loop. A signer call, which waits its turn behind the call the signer is running: never
    /// awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn run_due(&self) -> Result<RunDueView, SignerFfiError> {
        self.call(|signer| Box::pin(async move { Ok(signer.run_due().await?.into()) }))
            .await
    }

    /// How many attempts the app `app_id` owns that are open or `unknown`, as `GET /apps`
    /// lists them (Dispatch wire 7.4.12); `0` for an App ID it doesn't list. The host shows
    /// this count before the user confirms a revocation (Dispatch spec 12.2, 10.2).
    ///
    /// `app_id` must be 16 bytes. A signer call, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn open_attempts(&self, app_id: Vec<u8>) -> Result<u64, SignerFfiError> {
        let id = app_id_16(&app_id)?;
        self.call(move |signer| Box::pin(async move { Ok(signer.open_attempts(id).await?) }))
            .await
    }

    /// Revoke the listed app `app_id` (Dispatch spec 12.2): at the Dispatch first, then the
    /// data-epoch rotation and the version that removes it, delivered and published, then its
    /// Homeserver record. `distrust_from`, when given, is an earlier time (Unix milliseconds)
    /// than the revocation from which the app's messages are distrusted; a later one counts as
    /// the revocation time. Returns the version that removes it.
    ///
    /// The App ID is kept for good: it is never approved or listed again. `app_id` must be 16
    /// bytes. A signer call, which waits its turn behind the call the signer is running: never
    /// awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn revoke(
        &self,
        app_id: Vec<u8>,
        distrust_from: Option<u64>,
        confirmation: UserConfirmation,
    ) -> Result<IdentityDocView, SignerFfiError> {
        let id = app_id_16(&app_id)?;
        let confirmed: UserConfirmed = confirmation.into();
        self.call(move |signer| {
            Box::pin(async move { Ok(signer.revoke(id, distrust_from, confirmed).await?.into()) })
        })
        .await
    }

    /// Finish every pending revocation and every departure or revocation `GET /apps` shows
    /// that the newest version still lists, in one version (Dispatch spec 12.2, 12.3).
    /// Returns whether a version was delivered.
    ///
    /// A signer call, which waits its turn behind the call the signer is running: never
    /// awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn complete_removals(&self) -> Result<bool, SignerFfiError> {
        self.call(|signer| Box::pin(async move { Ok(signer.complete_removals().await?) }))
            .await
    }

    /// Purge the removed app `app_id` from `removed`, in a new version, once no more messages
    /// carrying its certificate are expected (Dispatch wire 3.3 "Purging"). Its App ID stays a
    /// tombstone, and its renewal entries go with it. Returns that version.
    ///
    /// `app_id` must be 16 bytes. A signer call, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn purge_removed(&self, app_id: Vec<u8>) -> Result<IdentityDocView, SignerFfiError> {
        let id = app_id_16(&app_id)?;
        self.call(move |signer| Box::pin(async move { Ok(signer.purge_removed(id).await?.into()) }))
            .await
    }

    /// Answer pending full-bundle requests of current apps (at most four per call, oldest
    /// first; Dispatch spec 3.5, Dispatch wire 3.5 "Full bundles on request", 7.4.11). Returns
    /// the 16-byte App IDs of the apps answered.
    ///
    /// A signer call, which waits its turn behind the call the signer is running: never
    /// awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn serve_full_bundles(&self) -> Result<Vec<Vec<u8>>, SignerFfiError> {
        self.call(|signer| {
            Box::pin(async move {
                let ids = signer.serve_full_bundles().await?;
                Ok(ids.into_iter().map(Vec::from).collect())
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_upkeep_run_due_view_fields_and_debug() {
        for renewals_left in [false, true] {
            for full_bundles_left in [false, true] {
                for deletions_left in [false, true] {
                    for steps_left in [false, true] {
                        let mut native = RunDue::default();
                        native.renewals_left = renewals_left;
                        native.full_bundles_left = full_bundles_left;
                        native.deletions_left = deletions_left;
                        native.steps_left = steps_left;
                        let view = RunDueView::from(native);
                        assert_eq!(view.renewals_left, renewals_left);
                        assert_eq!(view.full_bundles_left, full_bundles_left);
                        assert_eq!(view.deletions_left, deletions_left);
                        assert_eq!(view.steps_left, steps_left);
                        assert_eq!(view.more_due, native.more_due());
                        assert_eq!(format!("{view:?}"), "RunDueView(..)");
                    }
                }
            }
        }
    }

    #[test]
    fn test_upkeep_app_id_length_validation() {
        assert!(matches!(
            app_id_16(&[0; 15]),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert!(matches!(
            app_id_16(&[0; 17]),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert_eq!(app_id_16(&[7; 16]).unwrap(), [7; 16]);
    }

    #[cfg(feature = "test-fixtures")]
    mod scripted {
        use super::*;
        use crate::test_host::MemoryHost;
        use crate::{
            AppStandingView, FixtureService, HomeserverFailure, HostHomeserver, HostVault,
            RefusalKind, SignerStatus, VaultAddOutcome, VaultFailure, protocol,
        };
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex as StdMutex};

        const SEED: [u8; 32] = [
            0xa2, 0xd4, 0xf5, 0x03, 0x88, 0xab, 0xcd, 0xad, 0x48, 0x49, 0x9c, 0xb7, 0x79, 0x87,
            0xf5, 0xdc, 0xea, 0x0b, 0xa0, 0xb5, 0x62, 0x12, 0x48, 0xfc, 0xa2, 0x59, 0xac, 0x2f,
            0x80, 0x47, 0x87, 0x52,
        ];
        const ORIGIN: &str = "https://dispatch.example";

        struct Vault;

        impl HostVault for Vault {
            fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
                Ok(Some(SEED.to_vec()))
            }
            fn add(&self, _secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
                Ok(VaultAddOutcome::Stored)
            }
            fn delete(&self, _expected: Vec<u8>) -> Result<(), VaultFailure> {
                Ok(())
            }
        }

        #[derive(Clone, Default)]
        struct Home {
            files: Arc<StdMutex<BTreeMap<String, Vec<u8>>>>,
        }

        #[async_trait::async_trait]
        impl HostHomeserver for Home {
            async fn get(
                &self,
                path: String,
                limit: u64,
            ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
                let files = self.files.lock().unwrap();
                let bytes = files.get(&path);
                if bytes.is_some_and(|bytes| bytes.len() as u64 > limit) {
                    return Err(HomeserverFailure::TooLarge { limit });
                }
                Ok(bytes.cloned())
            }
            async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
                self.files.lock().unwrap().insert(path, bytes);
                Ok(())
            }
            async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
                self.files.lock().unwrap().remove(&path);
                Ok(())
            }
        }

        #[tokio::test]
        async fn test_upkeep_revoke_purge_depart_full_bundles_and_run_due() {
            protocol::sample().unwrap();
            let service = FixtureService::new(SEED.to_vec(), Box::new(Home::default())).unwrap();
            let signer = service
                .create_signer_with_joined_apps(
                    Box::new(Vault),
                    MemoryHost::default().boxed(),
                    ORIGIN.into(),
                    3,
                )
                .await
                .unwrap();
            assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
            let ids = service.joined_app_ids();
            assert_eq!(ids.len(), 3);
            let (first, second, third) = (ids[0].clone(), ids[1].clone(), ids[2].clone());

            // Short App IDs refused before taking a signer turn.
            assert!(matches!(
                signer.open_attempts(vec![0; 15]).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                signer
                    .revoke(vec![0; 15], None, UserConfirmation::ShownAndConfirmed)
                    .await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                signer.purge_removed(vec![0; 15]).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));

            // Open attempts, clean `complete_removals`, clean `serve_full_bundles`, clean `run_due`.
            assert_eq!(signer.open_attempts(first.clone()).await.unwrap(), 0);
            assert!(!signer.complete_removals().await.unwrap());
            assert!(signer.serve_full_bundles().await.unwrap().is_empty());
            let idle = signer.run_due().await.unwrap();
            assert!(!idle.more_due);

            // Purging a listed app is refused as `NotRemoved`.
            assert!(matches!(
                signer.purge_removed(first.clone()).await,
                Err(SignerFfiError::Refused {
                    kind: RefusalKind::NotRemoved,
                    ..
                })
            ));

            // Full-bundle request is answered by `serve_full_bundles`.
            service.request_full_bundle(third.clone()).unwrap();
            assert_eq!(
                signer.serve_full_bundles().await.unwrap(),
                vec![third.clone()]
            );
            assert!(signer.serve_full_bundles().await.unwrap().is_empty());

            // Revoke the first app with an explicit earlier distrust_from time.
            let before = signer.identity_doc().await.unwrap().unwrap();
            let earlier = 1_000_000u64;
            let revoked = signer
                .revoke(
                    first.clone(),
                    Some(earlier),
                    UserConfirmation::ShownAndConfirmed,
                )
                .await
                .unwrap();
            assert_eq!(revoked.version, before.version + 1);
            let apps = signer.apps().await.unwrap();
            let first_view = apps.iter().find(|a| a.app_id == first).unwrap();
            assert_eq!(first_view.standing, AppStandingView::Removed);
            assert_eq!(first_view.distrust_from, Some(earlier));

            // Revoking an already-removed app is refused as `NotListed`.
            assert!(matches!(
                signer
                    .revoke(first.clone(), None, UserConfirmation::ShownAndConfirmed)
                    .await,
                Err(SignerFfiError::Refused {
                    kind: RefusalKind::NotListed,
                    ..
                })
            ));

            // Purging the removed app removes it from `removed`.
            let purged = signer.purge_removed(first.clone()).await.unwrap();
            assert_eq!(purged.version, revoked.version + 1);
            assert!(
                !signer
                    .apps()
                    .await
                    .unwrap()
                    .iter()
                    .any(|a| a.app_id == first)
            );

            // A departure at the Dispatch is completed by `complete_removals`.
            service.app_leave(second.clone()).unwrap();
            assert!(signer.complete_removals().await.unwrap());
            assert!(!signer.complete_removals().await.unwrap());
            let apps = signer.apps().await.unwrap();
            let second_view = apps.iter().find(|a| a.app_id == second).unwrap();
            assert_eq!(second_view.standing, AppStandingView::Removed);

            // `run_due` answers another full-bundle request in one periodic run.
            service.request_full_bundle(third.clone()).unwrap();
            let due = signer.run_due().await.unwrap();
            assert!(!due.more_due);
            assert!(signer.serve_full_bundles().await.unwrap().is_empty());

            signer.shutdown().await.unwrap();
        }
    }
}
