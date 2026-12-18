//! Handing the identity over to another signer, and taking it over (Dispatch spec 12.8;
//! Dispatch wire 3.12, 7.4.17).
//!
//! The old signer's side is three calls of its [`Signer`]: [`Signer::hand_over_to`] seals the
//! records to the target app and stores the hand-over at the Dispatch,
//! [`Signer::abort_hand_over`] ends it while the Dispatch still holds the version handed over,
//! and [`Signer::take_back`] takes the identity back from a new signer lost before it proved
//! it holds the key. `resume` sends an unanswered hand-over again, and finds when it has taken
//! effect: the key and the records are deleted then, and every call answers
//! [`SignerFfiError::HandedOver`].
//!
//! The new signer's side binds a signer to a store as a set-up does:
//! [`SignerEnvironment::receive_hand_over`] fetches and checks the hand-over and delivers the
//! first version naming this install, and [`SignerEnvironment::resume_take_over`] goes on with
//! one a failure interrupted. The identity's vault stays empty until that delivery has won.
//! The receiving app's keys, which open the identity secret from the hand-over, are a secret:
//! they cross only as what the host's `app_keys_vault` loads, 64 bytes, the app's 32-byte
//! Ed25519 signing seed then its 32-byte X25519 bundle secret. The bindings only read that
//! vault, and wipe what it loaded once the keys are built.

use crate::signer::{
    CallKey, Opening, SignerWork, StoreCall, app_id, bind_signer, open_entry, validate_origin,
};
use crate::vault::native_vault;
use crate::{
    HostStore, HostVault, IdentityDocView, KeyFailure, SignedDocView, Signer, SignerEnvironment,
    SignerFfiError, TakeOverError, UserConfirmation, runtime,
};
use pubky_dispatch_client::store::StoreHandle;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{
    AbortOutcome, IdentityKeyring, ReceivingApp, SecretVault, Signer as NativeSigner, SignerEnv,
    UserConfirmed,
};
use std::fmt;
use std::sync::Arc;
use zeroize::Zeroizing;

/// The bytes an app-keys vault loads: the 32-byte signing seed, then the 32-byte bundle secret.
pub const APP_KEYS_BYTES: u64 = 64;

/// What an abort of a hand-over came to (Dispatch wire 3.12).
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum HandOverAbortOutcome {
    /// The abort won: this install signs for the identity again, from this version
    /// (Dispatch wire 3.12).
    Aborted {
        /// The abort's version, delivered (Dispatch wire 3.12).
        version: u64,
    },
    /// The hand-over took effect first: the Dispatch holds the version after the one handed
    /// over, naming `install`, so this install deleted the identity key and its records
    /// (Dispatch wire 3.12).
    SucceededBy {
        /// The 16-byte signer ID the Dispatch's copy names (Dispatch wire 3.12).
        install: Vec<u8>,
    },
}

impl fmt::Debug for HandOverAbortOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandOverAbortOutcome(..)")
    }
}

impl From<AbortOutcome> for HandOverAbortOutcome {
    fn from(outcome: AbortOutcome) -> Self {
        match outcome {
            AbortOutcome::Aborted { version } => Self::Aborted { version },
            AbortOutcome::SucceededBy { install } => Self::SucceededBy {
                install: install.to_vec(),
            },
        }
    }
}

/// The public facts of the app taking the identity over: what its newest `identity.json`
/// names, and the certificate it lists (Dispatch wire 3.12). Its keys cross only through the
/// host's app-keys vault.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReceivingAppInfo {
    /// The identity's 32-byte public key (Dispatch wire 3.3).
    pub identity: Vec<u8>,
    /// The app's certificate in its carrying form, which the newest `identity.json` lists
    /// (Dispatch wire 2.2, 3.1).
    pub certificate: SignedDocView,
    /// The Dispatch's origin, as `identity.json` names it (Dispatch wire 3.3).
    pub origin: String,
    /// The account's 32-byte service key, as `identity.json` names it (Dispatch wire 3.3).
    pub service_key: Vec<u8>,
}

impl fmt::Debug for ReceivingAppInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReceivingAppInfo(..)")
    }
}

/// The key a take-over runs with: the identity it takes over, and the identity's vault,
/// empty until it has won (Dispatch wire 3.12).
pub(crate) struct ReceivingKey {
    /// The identity's public key, which the built-in store's key must not be the seed of.
    #[cfg(feature = "sqlite-store")]
    pub(crate) identity: [u8; 32],
    /// The host's identity vault, as the signer's.
    vault: Arc<dyn SecretVault>,
}

/// A take-over bound to a store: a hand-over received, or one in progress resumed (Dispatch
/// wire 3.12).
pub(crate) enum Receiving {
    /// [`NativeSigner::receive_hand_over`], on a store that holds no records for the identity.
    Receive(Box<ReceivingApp>),
    /// [`NativeSigner::resume_take_over`], on the store that holds the take-over.
    Resume {
        /// The identity's public key.
        identity: [u8; 32],
        /// The receiving app's keys.
        keys: AppKeys,
    },
}

impl Receiving {
    #[cfg(feature = "sqlite-store")]
    fn identity(&self) -> [u8; 32] {
        match self {
            Self::Receive(app) => app.cert.identity(),
            Self::Resume { identity, .. } => *identity,
        }
    }
}

impl StoreCall for Receiving {
    type Native = NativeSigner;
    type Answer = Arc<Signer>;

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        match self {
            Self::Receive(app) => Some(&app.origin),
            Self::Resume { .. } => None,
        }
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        matches!(self, Self::Receive(_))
    }

    fn run(self, _: SignerEnv, _: IdentityKeyring) -> SignerWork<'static, NativeSigner> {
        // A take-over runs with its vault ([`Receiving::call_key`]), never a keyring.
        Box::pin(async {
            Err(SignerFfiError::Unknown {
                reason: "a take-over runs with its vault".into(),
            })
        })
    }

    fn call_key(&self, vault: Box<dyn HostVault>) -> Result<CallKey, SignerFfiError> {
        Ok(CallKey::Receiving(ReceivingKey {
            #[cfg(feature = "sqlite-store")]
            identity: self.identity(),
            vault: native_vault(vault),
        }))
    }

    fn run_with(self, env: SignerEnv, key: CallKey) -> SignerWork<'static, NativeSigner> {
        Box::pin(async move {
            let CallKey::Receiving(key) = key else {
                return Err(SignerFfiError::Unknown {
                    reason: "a take-over runs with its vault".into(),
                });
            };
            Ok(match self {
                Self::Receive(app) => {
                    Box::pin(NativeSigner::receive_hand_over(env, &app, key.vault)).await?
                }
                Self::Resume { identity, keys } => {
                    Box::pin(NativeSigner::resume_take_over(
                        env, identity, &keys, key.vault,
                    ))
                    .await?
                }
            })
        })
    }

    #[cfg(feature = "sqlite-store")]
    fn discard(signer: NativeSigner) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        <crate::signer::Opener as StoreCall>::discard(signer)
    }

    fn finish(
        opening: Opening,
        run: SignerWork<'static, NativeSigner>,
    ) -> SignerWork<'static, Arc<Signer>> {
        Box::pin(open_entry(opening, run))
    }
}

/// `bytes` as a 32-byte key, or `what` refused as invalid input.
fn key_32(bytes: &[u8], what: &str) -> Result<[u8; 32], SignerFfiError> {
    bytes.try_into().map_err(|_| SignerFfiError::InvalidInput {
        reason: format!("{what} must be 32 bytes"),
    })
}

/// The receiving app's checked facts, without its keys: the certificate verified for the
/// identity, and the origin a Dispatch origin (Dispatch wire 3.1, 3.12).
fn checked_app(app: &ReceivingAppInfo) -> Result<(AppCert, [u8; 32]), SignerFfiError> {
    let identity = key_32(&app.identity, "an identity")?;
    let service_key = key_32(&app.service_key, "a service key")?;
    validate_origin(&app.origin)?;
    let cert = AppCert::verify(&SignedDoc::from(app.certificate.clone()), &identity).map_err(
        |failure| SignerFfiError::InvalidData {
            kind: (&failure).into(),
        },
    )?;
    Ok((cert, service_key))
}

/// The app's keys from what its vault loaded: 64 bytes, wiped here whatever their length.
fn app_keys_from(loaded: Vec<u8>) -> Result<AppKeys, KeyFailure> {
    let loaded = Zeroizing::new(loaded);
    if u64::try_from(loaded.len()).ok() != Some(APP_KEYS_BYTES) {
        return Err(KeyFailure::Malformed);
    }
    let (signing, bundle) = loaded.split_at_checked(32).ok_or(KeyFailure::Malformed)?;
    let signing = Zeroizing::new(<[u8; 32]>::try_from(signing).map_err(|_| KeyFailure::Malformed)?);
    let bundle = Zeroizing::new(<[u8; 32]>::try_from(bundle).map_err(|_| KeyFailure::Malformed)?);
    // The core's keys wipe themselves when dropped.
    Ok(AppKeys::from_secrets(*signing, *bundle))
}

/// Read the receiving app's keys from the host's `vault`, on a blocking thread. A failure of
/// the vault, or keys it doesn't hold or holds malformed, is [`TakeOverError::AppKeys`];
/// keys that aren't `app_id`'s, when it is given, are `Mismatch`.
async fn read_app_keys(
    vault: Box<dyn HostVault>,
    app_id: Option<[u8; 16]>,
) -> Result<AppKeys, TakeOverError> {
    // The vault is let go off the workers wherever it is dropped, as on an early return.
    let vault = runtime::OffWorkers::new(vault);
    let read = runtime::run(move || async move {
        runtime::blocking(move || {
            let vault = vault.into_inner().ok_or(KeyFailure::Vault)?;
            let loaded = runtime::in_callback(|| vault.load()).map_err(|_| KeyFailure::Vault)?;
            app_keys_from(loaded.ok_or(KeyFailure::Missing)?)
        })
        .await
    })
    .await?;
    let keys = read.map_err(|kind| TakeOverError::AppKeys { kind })?;
    match app_id {
        Some(id) if keys.app_id_bytes() != id => Err(TakeOverError::AppKeys {
            kind: KeyFailure::Mismatch,
        }),
        _ => Ok(keys),
    }
}

/// A hand-over received for `app`, whose keys `app_keys_vault` holds: the checks of its
/// facts, then its keys read, before the store or the identity's vault is touched.
pub(crate) async fn receiving(
    app: ReceivingAppInfo,
    app_keys_vault: Box<dyn HostVault>,
) -> Result<Receiving, TakeOverError> {
    runtime::refuse_reentry()?;
    let (cert, service_key) = checked_app(&app)?;
    let keys = read_app_keys(app_keys_vault, Some(cert.app_id())).await?;
    Ok(Receiving::Receive(Box::new(ReceivingApp {
        keys,
        cert,
        origin: app.origin,
        service_key,
    })))
}

/// A take-over of `identity` resumed with the keys `app_keys_vault` holds, read before the
/// store or the identity's vault is touched.
pub(crate) async fn resuming(
    identity: Vec<u8>,
    app_keys_vault: Box<dyn HostVault>,
) -> Result<Receiving, TakeOverError> {
    runtime::refuse_reentry()?;
    let identity = key_32(&identity, "an identity")?;
    let keys = read_app_keys(app_keys_vault, None).await?;
    Ok(Receiving::Resume { identity, keys })
}

/// The take-over `call`, on the host's `store`.
pub(crate) async fn bind_receiving(
    environment: impl FnOnce(StoreHandle) -> SignerEnv,
    store: Box<dyn HostStore>,
    vault: Box<dyn HostVault>,
    call: Receiving,
) -> Result<Arc<Signer>, TakeOverError> {
    Ok(bind_signer(environment, store, vault, call).await?)
}

/// The take-over `call`, on the built-in store in `store_dir`.
#[cfg(feature = "sqlite-store")]
pub(crate) async fn bind_receiving_sqlite(
    environment: impl FnOnce(StoreHandle) -> SignerEnv + Send + 'static,
    store_dir: String,
    store_key_vault: Box<dyn HostVault>,
    vault: Box<dyn HostVault>,
    call: Receiving,
) -> Result<Arc<Signer>, TakeOverError> {
    Ok(crate::sqlite_store::bind_signer_sqlite(
        environment,
        store_dir,
        store_key_vault,
        vault,
        call,
    )
    .await?)
}

#[uniffi::export]
impl SignerEnvironment {
    /// Take the identity over from the hand-over the Dispatch holds for the app `app`, as
    /// the user confirmed on this device (Dispatch spec 12.8, Dispatch wire 3.12): fetch it
    /// with the app's keys and check it, then deliver the version handed over plus 1, naming
    /// this install. Once that delivery has won, the identity secret goes into `vault`, which
    /// must be empty or hold that identity's, the backup is written, then the version
    /// published. The user's prompts, before and after, are the host's.
    ///
    /// `app_keys_vault` holds the app's keys: [`APP_KEYS_BYTES`] bytes, its signing seed then
    /// its bundle secret. The bindings only read it. Its failures, and keys that aren't the
    /// certificate's app's, answer [`TakeOverError::AppKeys`] before anything else is read;
    /// every other failure is [`TakeOverError::Failed`]: `RefusalKind::AlreadySetUp` for a
    /// store that holds records for the identity, `KeyFailure::Occupied` for a vault holding
    /// another identity's secret, `InvalidData` for a hand-over that fails its checks,
    /// `RefusalKind::StaleHandOver` when the Dispatch or the Homeserver moved past the
    /// version handed over, and `RefusalKind::TakeOverCancelled` when the delivery lost.
    /// Anything else, such as a Dispatch that didn't answer, leaves the take-over in the
    /// store: [`SignerEnvironment::resume_take_over`] goes on with it. A signer call, as
    /// `open_signer` is.
    pub async fn receive_hand_over(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        app_keys_vault: Box<dyn HostVault>,
        app: ReceivingAppInfo,
    ) -> Result<Arc<Signer>, TakeOverError> {
        let call = receiving(app, app_keys_vault).await?;
        bind_receiving(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// Go on with the take-over of `identity` the store holds, interrupted after
    /// [`SignerEnvironment::receive_hand_over`] committed it (Dispatch wire 3.12): its first
    /// delivery is sent again, the same bytes, until it is decided. A take-over that has won
    /// already opens as `open_signer` would, with the key `vault` holds. `app_keys_vault` is
    /// as for `receive_hand_over`.
    ///
    /// Refused with `RefusalKind::NotSetUp` for a store with no records for the identity,
    /// and `RefusalKind::NotTakingOver` for one whose records hold no take-over; otherwise
    /// as `receive_hand_over`.
    pub async fn resume_take_over(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        app_keys_vault: Box<dyn HostVault>,
        identity: Vec<u8>,
    ) -> Result<Arc<Signer>, TakeOverError> {
        let call = resuming(identity, app_keys_vault).await?;
        bind_receiving(|handle| self.signer_env(handle), store, vault, call).await
    }
}

#[cfg(feature = "sqlite-store")]
#[uniffi::export]
impl SignerEnvironment {
    /// [`SignerEnvironment::receive_hand_over`] on the built-in encrypted SQLite store in
    /// `store_dir` (Dispatch wire 3.12). The store key follows
    /// [`SignerEnvironment::create_signer_sqlite`]: a fresh key, stored into
    /// `store_key_vault`, only when that vault is empty and the directory holds no database
    /// with records. A take-over that fails part way leaves the key and the database:
    /// [`SignerEnvironment::resume_take_over_sqlite`] goes on with it.
    pub async fn receive_hand_over_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        app_keys_vault: Box<dyn HostVault>,
        app: ReceivingAppInfo,
    ) -> Result<Arc<Signer>, TakeOverError> {
        crate::sqlite_store::validate_store_dir(&store_dir)?;
        let call = receiving(app, app_keys_vault).await?;
        bind_receiving_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            call,
        )
        .await
    }

    /// [`SignerEnvironment::resume_take_over`] on the built-in encrypted SQLite store in
    /// `store_dir` (Dispatch wire 3.12). The database and its key must exist, as for
    /// [`SignerEnvironment::open_signer_sqlite`].
    pub async fn resume_take_over_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        app_keys_vault: Box<dyn HostVault>,
        identity: Vec<u8>,
    ) -> Result<Arc<Signer>, TakeOverError> {
        crate::sqlite_store::validate_store_dir(&store_dir)?;
        let call = resuming(identity, app_keys_vault).await?;
        bind_receiving_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            call,
        )
        .await
    }
}

#[uniffi::export]
impl Signer {
    /// Hand the identity over to the app `to_app`, on the user's confirmation (Dispatch spec
    /// 12.8, Dispatch wire 3.12): seal the records, the identity secret in them, to its
    /// certified bundle key, and store the hand-over at the Dispatch. From then on this
    /// install signs nothing for the identity but the abort or a take-back, and its status is
    /// `SignerStatus::HandingOver`; `resume` sends the hand-over again until the Dispatch
    /// answers, and finds when it has taken effect. The user's prompts are the host's.
    ///
    /// Refused with `RefusalKind::ClosingOwed` while a reduction's closing delivery is owed,
    /// `RevocationOwed` while a revocation isn't delivered, `NotListed` when the newest
    /// version doesn't list the app, and `TargetNotCurrent` when the Dispatch doesn't show it
    /// current; then the Dispatch's failure, the hand-over kept and sent again by `resume`. A
    /// signer call: never awaited from inside a host callback of this signer (module docs).
    pub async fn hand_over_to(
        &self,
        to_app: Vec<u8>,
        confirmation: UserConfirmation,
    ) -> Result<(), SignerFfiError> {
        let to_app = app_id(&to_app)?;
        let confirmed = UserConfirmed::from(confirmation);
        self.call(move |signer| {
            Box::pin(async move { Ok(Box::pin(signer.hand_over_to(to_app, confirmed)).await?) })
        })
        .await
    }

    /// Abort the hand-over in progress, on the user's confirmation (Dispatch spec 12.8,
    /// Dispatch wire 3.12): sign the version handed over again at its version plus 2 and
    /// deliver it, only while the Dispatch still holds the version handed over. Sent again,
    /// the same bytes, until it is answered; once it has won, the backup is written.
    ///
    /// Answers `SucceededBy` when the hand-over took effect first, the key and the records
    /// deleted. Refused with `RefusalKind::NotHandingOver` when no hand-over is in progress,
    /// or a take-back was signed for it; otherwise as `resume`, the abort kept and sent
    /// again. A signer call: never awaited from inside a host callback of this signer.
    pub async fn abort_hand_over(
        &self,
        confirmation: UserConfirmation,
    ) -> Result<HandOverAbortOutcome, SignerFfiError> {
        let confirmed = UserConfirmed::from(confirmation);
        self.call(move |signer| {
            Box::pin(async move { Ok(Box::pin(signer.abort_hand_over(confirmed)).await?.into()) })
        })
        .await
    }

    /// Take the identity back from a new signer that is lost, on the user's confirmation
    /// (Dispatch spec 12.8, Dispatch wire 3.12): when the Dispatch's copy is at the version
    /// handed over plus 1, names another install, and no proof that install holds the key
    /// follows (`RefusalKind::SuccessorUnproven`). It delivers that copy's content naming this
    /// install, above every version this install signed; once it has won, it writes the
    /// backup and publishes, and this install signs again. Returns that version. Sent again,
    /// the same bytes, after a lost answer.
    ///
    /// Refused with `RefusalKind::NothingToTakeBack` when there is nothing to take back;
    /// [`SignerFfiError::HandedOver`] when the proof is there after all, the key deleted;
    /// [`SignerFfiError::NotNamed`] once it lost to the new signer's later version, the key
    /// and records kept; otherwise as `resume`, the take-back kept and sent again. A signer
    /// call: never awaited from inside a host callback of this signer.
    pub async fn take_back(
        &self,
        confirmation: UserConfirmation,
    ) -> Result<IdentityDocView, SignerFfiError> {
        let confirmed = UserConfirmed::from(confirmation);
        self.call(move |signer| {
            Box::pin(async move { Ok(Box::pin(signer.take_back(confirmed)).await?.into()) })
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
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// The fixed test seed the fixture service's identity has.
    pub(crate) const SEED: [u8; 32] = [0x42; 32];
    pub(crate) const ORIGIN: &str = "https://dispatch.example";
    pub(crate) const CONFIRMED: UserConfirmation = UserConfirmation::ShownAndConfirmed;

    /// A host vault in memory, which can fail every call.
    #[derive(Default)]
    pub(crate) struct TestVault {
        held: Mutex<Option<Vec<u8>>>,
        failing: Mutex<bool>,
    }

    impl TestVault {
        pub(crate) fn holding(bytes: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                held: Mutex::new(Some(bytes)),
                ..Self::default()
            })
        }

        pub(crate) fn empty() -> Arc<Self> {
            Arc::new(Self::default())
        }

        pub(crate) fn failing() -> Arc<Self> {
            Arc::new(Self {
                failing: Mutex::new(true),
                ..Self::default()
            })
        }

        pub(crate) fn held(&self) -> Option<Vec<u8>> {
            self.held.lock().unwrap().clone()
        }

        pub(crate) fn boxed(self: &Arc<Self>) -> Box<dyn HostVault> {
            Box::new(self.clone())
        }

        fn fail(&self) -> Result<(), VaultFailure> {
            if *self.failing.lock().unwrap() {
                return Err(VaultFailure::Locked);
            }
            Ok(())
        }
    }

    impl HostVault for Arc<TestVault> {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            self.fail()?;
            Ok(self.held())
        }

        fn add(&self, secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            self.fail()?;
            let mut held = self.held.lock().unwrap();
            if held.is_some() {
                return Ok(VaultAddOutcome::Occupied);
            }
            *held = Some(secret);
            Ok(VaultAddOutcome::Stored)
        }

        fn delete(&self, expected: Vec<u8>) -> Result<(), VaultFailure> {
            self.fail()?;
            let mut held = self.held.lock().unwrap();
            if held.as_deref() == Some(expected.as_slice()) {
                *held = None;
            }
            Ok(())
        }
    }

    /// A Homeserver in memory whose writes of one path can fail.
    #[derive(Default)]
    pub(crate) struct TestHome {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        pub(crate) failing_put: Mutex<Option<String>>,
    }

    #[async_trait::async_trait]
    impl HostHomeserver for Arc<TestHome> {
        async fn get(&self, path: String, _: u64) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            Ok(self.files.lock().unwrap().get(&path).cloned())
        }

        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            if self.failing_put.lock().unwrap().as_deref() == Some(path.as_str()) {
                return Err(HomeserverFailure::Other);
            }
            self.files.lock().unwrap().insert(path, bytes);
            Ok(())
        }

        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.files.lock().unwrap().remove(&path);
            Ok(())
        }
    }

    /// The 64 bytes the app-keys vault of the fixture's joined app `index` holds.
    pub(crate) fn app_keys(index: u8) -> Vec<u8> {
        let mut bytes = vec![10 + index; 32];
        bytes.extend([50 + index; 32]);
        bytes
    }

    /// The fixture service of the test seed, its Homeserver, and the old install's vault.
    pub(crate) fn world() -> (Arc<FixtureService>, Arc<TestHome>, Arc<TestVault>) {
        protocol::sample().unwrap();
        let home = Arc::new(TestHome::default());
        let service = FixtureService::new(SEED.to_vec(), Box::new(home.clone())).unwrap();
        (service, home, TestVault::holding(SEED.to_vec()))
    }

    /// An old signer on a host store with `apps` apps joined.
    async fn old_signer(
        service: &FixtureService,
        vault: &Arc<TestVault>,
        apps: u32,
    ) -> (Arc<Signer>, MemoryHost) {
        let store = MemoryHost::default();
        let signer = service
            .create_signer_with_joined_apps(vault.boxed(), store.boxed(), ORIGIN.into(), apps)
            .await
            .unwrap();
        (signer, store)
    }

    fn refusal(failure: &SignerFfiError) -> RefusalKind {
        match failure {
            SignerFfiError::Refused { kind, .. } => *kind,
            other => panic!("not a refusal: {other:?}"),
        }
    }

    fn take_over_refusal(failure: TakeOverError) -> RefusalKind {
        match failure {
            TakeOverError::Failed { error } => refusal(&error),
            other => panic!("not a refusal: {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_hand_over_takes_effect_and_the_old_signer_deletes_its_key() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let app_id = service.joined_app_ids()[0].clone();
        old.hand_over_to(app_id.clone(), CONFIRMED).await.unwrap();
        assert_eq!(
            old.status().unwrap(),
            SignerStatus::HandingOver {
                to_app: app_id.clone()
            }
        );
        let handed = old.identity_doc().await.unwrap().unwrap();

        let store = MemoryHost::default();
        let vault = TestVault::empty();
        let new = service
            .receive_hand_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        assert_eq!(vault.held(), Some(SEED.to_vec()));
        let first = new.identity_doc().await.unwrap().unwrap();
        assert_eq!(first.version, handed.version + 1);

        let install = new.install_id().unwrap();
        match old.resume().await.unwrap_err() {
            SignerFfiError::HandedOver { install: named } => assert_eq!(named, install),
            other => panic!("not handed over: {other:?}"),
        }
        assert_eq!(old_vault.held(), None, "the old install deleted the key");
        new.set_record_max_age(Some(60)).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_hand_over_lost_answer_is_sent_again_then_aborted() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let app_id = service.joined_app_ids()[0].clone();
        let handed = old.identity_doc().await.unwrap().unwrap();
        service.lose_next_hand_over_answer();
        old.hand_over_to(app_id.clone(), CONFIRMED)
            .await
            .unwrap_err();
        assert_eq!(
            old.status().unwrap(),
            SignerStatus::HandingOver {
                to_app: app_id.clone()
            },
            "the hand-over is kept"
        );
        // Nothing routine is signed meanwhile.
        let refused = old.set_record_max_age(Some(60)).await.unwrap_err();
        assert_eq!(refusal(&refused), RefusalKind::HandingOver);
        old.resume().await.unwrap();

        let outcome = old.abort_hand_over(CONFIRMED).await.unwrap();
        assert_eq!(
            outcome,
            HandOverAbortOutcome::Aborted {
                version: handed.version + 2
            }
        );
        assert_eq!(old.status().unwrap(), SignerStatus::Signing);
        old.set_record_max_age(Some(60)).await.unwrap();
        assert_eq!(old_vault.held(), Some(SEED.to_vec()));

        // Nothing is left to abort, and the Dispatch holds no hand-over to receive.
        let again = old.abort_hand_over(CONFIRMED).await.unwrap_err();
        assert_eq!(refusal(&again), RefusalKind::NotHandingOver);
        let store = MemoryHost::default();
        let vault = TestVault::empty();
        service
            .receive_hand_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(vault.held(), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_take_over_interrupted_is_resumed_and_wins() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let app_id = service.joined_app_ids()[0].clone();
        old.hand_over_to(app_id, CONFIRMED).await.unwrap();
        let identity = old.identity().unwrap();

        let store = MemoryHost::default();
        let vault = TestVault::empty();
        service.lose_next_identity_answer();
        let interrupted = service
            .receive_hand_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(interrupted, TakeOverError::Failed { .. }));
        assert_eq!(
            vault.held(),
            None,
            "not before the delivery is known to have won"
        );
        assert!(!store.held(), "the failed call let the records go");

        let new = service
            .resume_take_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                identity.clone(),
            )
            .await
            .unwrap();
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        assert_eq!(vault.held(), Some(SEED.to_vec()));
        let install = new.install_id().unwrap();
        new.shutdown().await.unwrap();

        // Resumed again once it has won, it opens as `open_signer` would.
        let again = service
            .resume_take_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                identity,
            )
            .await
            .unwrap();
        assert_eq!(again.install_id().unwrap(), install);
        assert!(matches!(
            old.resume().await.unwrap_err(),
            SignerFfiError::HandedOver { .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_take_back_from_a_new_signer_lost_before_its_backup() {
        let (service, home, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let app_id = service.joined_app_ids()[0].clone();
        old.hand_over_to(app_id, CONFIRMED).await.unwrap();
        // Nothing to take back while the new signer hasn't delivered.
        let early = old.take_back(CONFIRMED).await.unwrap_err();
        assert_eq!(refusal(&early), RefusalKind::NothingToTakeBack);

        *home.failing_put.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        let new = service
            .receive_hand_over(
                TestVault::empty().boxed(),
                MemoryHost::default().boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap();
        let won = new.identity_doc().await.unwrap().unwrap();
        let new_install = new.install_id().unwrap();
        new.shutdown().await.unwrap();
        *home.failing_put.lock().unwrap() = None;

        let unproven = old.resume().await.unwrap_err();
        assert_eq!(refusal(&unproven), RefusalKind::SuccessorUnproven);
        assert_eq!(old_vault.held(), Some(SEED.to_vec()), "the key is kept");
        let back = old.take_back(CONFIRMED).await.unwrap();
        assert!(back.version > won.version);
        assert_eq!(old.status().unwrap(), SignerStatus::Signing);
        assert_ne!(old.install_id().unwrap(), new_install);
        old.set_record_max_age(Some(60)).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_take_over_app_key_failures_touch_nothing() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 2).await;
        let app_id = service.joined_app_ids()[0].clone();
        old.hand_over_to(app_id, CONFIRMED).await.unwrap();
        let identity = old.identity().unwrap();
        let mut short = app_keys(0);
        short.pop();
        let cases = [
            (TestVault::empty(), KeyFailure::Missing),
            (TestVault::failing(), KeyFailure::Vault),
            (TestVault::holding(short), KeyFailure::Malformed),
            // The other joined app's keys aren't the certificate's app's.
            (TestVault::holding(app_keys(1)), KeyFailure::Mismatch),
        ];
        for (app_keys_vault, expected) in cases {
            let store = MemoryHost::default();
            let vault = TestVault::empty();
            let failure = service
                .receive_hand_over(
                    vault.boxed(),
                    store.boxed(),
                    app_keys_vault.boxed(),
                    service.joined_app_receiving(0).unwrap(),
                )
                .await
                .unwrap_err();
            match failure {
                TakeOverError::AppKeys { kind } => assert_eq!(kind, expected),
                other => panic!("not an app-key failure: {other:?}"),
            }
            assert_eq!(store.state().calls, 0, "the store wasn't touched");
            assert_eq!(vault.held(), None);
        }
        // Resuming reads the keys first too.
        let store = MemoryHost::default();
        let failure = service
            .resume_take_over(
                TestVault::empty().boxed(),
                store.boxed(),
                TestVault::failing().boxed(),
                identity,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            failure,
            TakeOverError::AppKeys {
                kind: KeyFailure::Vault
            }
        ));
        assert_eq!(store.state().calls, 0);
        // No description shows the keys.
        let shown = format!("{failure:?} {failure}");
        assert!(!shown.contains("10, 10") && !shown.contains("0a0a"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_take_over_refuses_invalid_facts_and_missing_records() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let identity = old.identity().unwrap();
        let good = service.joined_app_receiving(0).unwrap();
        let mut bad_identity = good.clone();
        bad_identity.identity.pop();
        let mut bad_origin = good.clone();
        bad_origin.origin = "not an origin".into();
        let mut other_identity = good.clone();
        other_identity.identity = vec![7; 32];
        for app in [bad_identity, bad_origin, other_identity] {
            let store = MemoryHost::default();
            let failure = service
                .receive_hand_over(
                    TestVault::empty().boxed(),
                    store.boxed(),
                    TestVault::holding(app_keys(0)).boxed(),
                    app,
                )
                .await
                .unwrap_err();
            assert!(matches!(
                failure,
                TakeOverError::Failed {
                    error: SignerFfiError::InvalidInput { .. } | SignerFfiError::InvalidData { .. }
                }
            ));
            assert_eq!(store.state().calls, 0);
        }
        // No hand-over in progress: no records to resume, and a hand-over to an app the
        // identity doesn't list is refused.
        let failure = service
            .resume_take_over(
                TestVault::empty().boxed(),
                MemoryHost::default().boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                identity,
            )
            .await
            .unwrap_err();
        assert_eq!(take_over_refusal(failure), RefusalKind::NotSetUp);
        let unlisted = old.hand_over_to(vec![9; 16], CONFIRMED).await.unwrap_err();
        assert_eq!(refusal(&unlisted), RefusalKind::NotListed);
        assert!(matches!(
            old.hand_over_to(vec![9; 15], CONFIRMED).await.unwrap_err(),
            SignerFfiError::InvalidInput { .. }
        ));
        assert_eq!(old.status().unwrap(), SignerStatus::Signing);
    }

    #[test]
    fn test_app_keys_from_takes_only_64_bytes() {
        assert!(app_keys_from(app_keys(0)).is_ok());
        assert_eq!(
            app_keys_from(vec![1; 32]).err(),
            Some(KeyFailure::Malformed)
        );
        assert_eq!(
            app_keys_from(vec![1; 65]).err(),
            Some(KeyFailure::Malformed)
        );
        let keys = app_keys_from(app_keys(0)).unwrap();
        assert_eq!(
            keys.app_id_bytes(),
            AppKeys::from_secrets([10; 32], [50; 32]).app_id_bytes()
        );
    }
}
