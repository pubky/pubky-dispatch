//! Handing the identity over to another signer, and taking it over (Dispatch spec 12.8;
//! Dispatch wire 3.12, 7.4.17).
//!
//! The old signer's side is three calls of its [`Signer`]: [`Signer::hand_over_to`] seals the
//! records to the one-time key the new signer's app request names and stores the hand-over at
//! the Dispatch, [`Signer::abort_hand_over`] ends it while the Dispatch still holds the version
//! handed over, and [`Signer::take_back`] takes the identity back from a new signer lost before
//! it proved it holds the key. `resume` sends an unanswered hand-over again, and finds when it has taken
//! effect: the key and the records are deleted then, and that call, and every later one that
//! runs a step, answers [`SignerFfiError::HandedOver`]. What the handle answers at once is
//! what an install another one replaced shows, which keeps its key: `status` is
//! `SignerStatus::ManagedBy` naming the new install, the identifiers still answer, and
//! `identity_doc` the last version this install knew. `HandedOver` is what tells the two
//! apart: the host keeps that the key is gone and shuts the handle down.
//!
//! The new signer's side starts with [`new_hand_over_key`]: the one-time key its app request
//! names, whose secret crosses only between the bindings and the host's `hand_over_key_vault`,
//! [`HAND_OVER_KEY_BYTES`] bytes, in storage of this device only and never in a backup. Then it
//! binds a signer to a store as a set-up does:
//! [`SignerEnvironment::receive_hand_over`] fetches and checks the hand-over and delivers the
//! first version naming this install, and [`SignerEnvironment::resume_take_over`] goes on with
//! one a failure interrupted. The identity's vault stays empty until that delivery has won.
//! The receiving app's keys, which sign and read its calls, are a secret too: they cross only
//! as what the host's `app_keys_vault` loads, 64 bytes, the app's 32-byte Ed25519 signing seed
//! then its 32-byte X25519 bundle secret. The bindings only read that vault, and wipe what it
//! loaded once the keys are built.

use crate::environment::HostEnv;
use crate::signer::{
    CallKey, Opening, SignerWork, StoreCall, bind_signer, open_entry, validate_origin,
};
use crate::vault::native_vault;
use crate::{
    HostStore, HostVault, IdentityDocView, KeyFailure, SignedDocView, Signer, SignerEnvironment,
    SignerFfiError, TakeOverError, UserConfirmation, VaultAddOutcome, runtime,
};
use pubky_dispatch_client::store::StoreHandle;
use pubky_dispatch_core::keys::{AppKeys, HandoverKey};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{
    AbortOutcome, HandoverKeyVault, IdentityKeyring, ReceivingApp, SecretVault,
    Signer as NativeSigner, SignerEnv, SignerError, UserConfirmed, VaultError,
};
use std::fmt;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// The bytes an app-keys vault loads: the 32-byte signing seed, then the 32-byte bundle secret.
pub const APP_KEYS_BYTES: u64 = 64;

/// The bytes a hand-over key vault holds: the one-time key's 32-byte secret, then its 32-byte
/// public key. The bindings read, replace and delete nothing else, so another vault passed by
/// mistake keeps what it holds.
pub const HAND_OVER_KEY_BYTES: u64 = 64;

/// Make the one-time key this app asks for a hand-over with, store it in `vault` in place of
/// an earlier one, and return its 32-byte public key: the `handover_key` of the app request
/// the user shows the current signer (Dispatch spec 12.8, Dispatch wire 3.9, 3.12). The
/// hand-over is sealed to it alone, so the app's own keys, as a backup of the app holds them,
/// don't open one.
///
/// `vault` is the host's for this key only: storage of this device, which no backup of the
/// device or the app includes, and no log or export. It holds [`HAND_OVER_KEY_BYTES`] bytes.
/// The take-over deletes the key once the identity key is in its own vault, or when it is
/// refused or cancelled; a host whose user gives up deletes it itself. A new key makes a
/// hand-over asked for with an earlier one useless: call this once for each request.
///
/// Fails with [`SignerFfiError::HandOverKey`]: `Vault` for a vault that failed or holds
/// something else, which stays, `Mismatch` for one that doesn't read back what was stored, and
/// `Crypto` when the random generator failed. The earlier key is deleted before the new one is
/// added, so a failure can leave the vault empty: call this again.
#[uniffi::export]
pub async fn new_hand_over_key(vault: Box<dyn HostVault>) -> Result<Vec<u8>, SignerFfiError> {
    runtime::run(move || async move {
        let public = runtime::blocking(move || {
            pubky_dispatch_signer::new_handover_key(&HandOverVault(vault))
        })
        .await?
        .map_err(SignerError::HandoverKey)?;
        Ok(public.to_vec())
    })
    .await
}

/// The host's vault of the one-time key as the signer's.
struct HandOverVault(Box<dyn HostVault>);

impl HandOverVault {
    /// The bytes the vault holds for `key`: its secret, then its public key.
    fn bytes(key: &HandoverKey) -> Vec<u8> {
        [key.secret().as_slice(), &key.public()].concat()
    }
}

impl HandoverKeyVault for HandOverVault {
    fn load(&self) -> Result<Option<HandoverKey>, VaultError> {
        runtime::in_callback(|| self.0.load())?
            .map(hand_over_key_from)
            .transpose()
    }

    /// Deletes the key the vault holds, then adds `key`: a [`HostVault`] has no replacement in
    /// one step. A failure between the two leaves the vault empty.
    fn replace(&self, key: &HandoverKey) -> Result<(), VaultError> {
        if let Some(held) = self.load()? {
            self.delete(&held)?;
        }
        match runtime::in_callback(|| self.0.add(Self::bytes(key)))? {
            VaultAddOutcome::Stored => Ok(()),
            VaultAddOutcome::Occupied => Err(VaultError("the vault was filled meanwhile".into())),
        }
    }

    fn delete(&self, expected: &HandoverKey) -> Result<(), VaultError> {
        runtime::in_callback(|| self.0.delete(Self::bytes(expected)))?;
        Ok(())
    }
}

/// The one-time key from what its vault loaded, wiped here whatever it is: a secret followed
/// by its public key, and nothing else.
fn hand_over_key_from(loaded: Vec<u8>) -> Result<HandoverKey, VaultError> {
    let loaded = Zeroizing::new(loaded);
    let key = loaded
        .first_chunk::<32>()
        .map(|secret| HandoverKey::from_secret(*secret));
    key.filter(|key| *Zeroizing::new(HandOverVault::bytes(key)) == *loaded)
        .ok_or_else(|| VaultError("the vault holds something other than a hand-over key".into()))
}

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

/// The key a take-over runs with: the identity it takes over, the identity's vault, empty
/// until it has won, and the vault of the one-time key its hand-over is sealed to (Dispatch
/// wire 3.12).
pub(crate) struct ReceivingKey {
    /// The identity's public key, whose files the take-over writes, and which the built-in
    /// store's key must not be the seed of.
    pub(crate) identity: [u8; 32],
    /// The host's identity vault, as the signer's.
    vault: Arc<dyn SecretVault>,
    /// The host's vault of the one-time key the hand-over is sealed to.
    hand_over_key_vault: Arc<dyn HandoverKeyVault>,
    /// The take-over, received now or resumed.
    taking: Taking,
}

/// A take-over ready to run: a hand-over received, or one in progress resumed (Dispatch wire
/// 3.12).
enum Taking {
    /// [`NativeSigner::receive_hand_over`], on a store that holds no records for the identity.
    Receive(Box<ReceivingApp>),
    /// [`NativeSigner::resume_take_over`], on the store that holds the take-over.
    Resume,
}

/// The app's facts for a hand-over received, only their form checked: the certificate is
/// verified, and the app's keys read, by the call itself ([`Receiving::call_key`]).
struct ReceivedFacts {
    /// The Dispatch's origin.
    origin: String,
    /// The app's certificate.
    certificate: SignedDoc,
    /// The account's service key.
    service_key: [u8; 32],
    /// The host's vault of the receiving app's keys, read once.
    app_keys_vault: runtime::OffWorkers<Box<dyn HostVault>>,
}

/// An app-key failure of a take-over, kept for its export to answer as
/// [`TakeOverError::AppKeys`]: the call itself answers a [`SignerFfiError`].
#[derive(Clone, Default)]
pub(crate) struct AppKeysFailure(Arc<Mutex<Option<KeyFailure>>>);

impl AppKeysFailure {
    /// Keep `kind`, and give the call's failure for it.
    fn keep(&self, kind: KeyFailure) -> SignerFfiError {
        if let Ok(mut kept) = self.0.lock() {
            *kept = Some(kind);
        }
        SignerFfiError::Key { kind }
    }

    /// The export's answer for the call's `failure`: an app-key failure the call kept, unless
    /// a shutdown answered first.
    fn answer(&self, failure: SignerFfiError) -> TakeOverError {
        let kept = self.0.lock().ok().and_then(|mut kept| kept.take());
        match (kept, failure) {
            (Some(kind), SignerFfiError::Key { .. }) => TakeOverError::AppKeys { kind },
            (_, error) => TakeOverError::Failed { error },
        }
    }
}

/// A take-over bound to a store: a hand-over received, or one in progress resumed (Dispatch
/// wire 3.12).
///
/// Registered for shutdown before anything a cancel could leave running, as every store call
/// is ([`bind_signer`]): the certificate's check and the read of the app's keys, which may
/// wait on the user, run on the call's own thread once it has its turn, and a shutdown of the
/// store stops it from then on. Both come before the store's records, its key or its
/// database are taken or made.
pub(crate) struct Receiving {
    /// The identity's public key.
    identity: [u8; 32],
    /// The app's facts for a hand-over received, none for a take-over resumed.
    received: Option<ReceivedFacts>,
    /// The host's vault of the one-time key, until the call takes it.
    hand_over_key_vault: Option<runtime::OffWorkers<Box<dyn HostVault>>>,
    /// Where an app-key failure is kept for the export.
    failure: AppKeysFailure,
}

impl Receiving {
    /// A hand-over received for `app`, whose keys `app_keys_vault` holds, with the one-time key
    /// in `hand_over_key_vault`: its facts' form checked here, on the caller's thread, with
    /// nothing read.
    pub(crate) fn receive(
        app: ReceivingAppInfo,
        app_keys_vault: Box<dyn HostVault>,
        hand_over_key_vault: Box<dyn HostVault>,
    ) -> Result<Self, SignerFfiError> {
        runtime::refuse_reentry()?;
        let identity = key_32(&app.identity, "an identity")?;
        let service_key = key_32(&app.service_key, "a service key")?;
        validate_origin(&app.origin)?;
        Ok(Self {
            identity,
            received: Some(ReceivedFacts {
                origin: app.origin,
                certificate: SignedDoc::from(app.certificate),
                service_key,
                app_keys_vault: runtime::OffWorkers::new(app_keys_vault),
            }),
            hand_over_key_vault: Some(runtime::OffWorkers::new(hand_over_key_vault)),
            failure: AppKeysFailure::default(),
        })
    }

    /// A take-over of `identity` resumed with the one-time key in `hand_over_key_vault`.
    pub(crate) fn resume(
        identity: Vec<u8>,
        hand_over_key_vault: Box<dyn HostVault>,
    ) -> Result<Self, SignerFfiError> {
        runtime::refuse_reentry()?;
        Ok(Self {
            identity: key_32(&identity, "an identity")?,
            received: None,
            hand_over_key_vault: Some(runtime::OffWorkers::new(hand_over_key_vault)),
            failure: AppKeysFailure::default(),
        })
    }

    /// Where the call keeps an app-key failure for its export.
    pub(crate) fn failure(&self) -> AppKeysFailure {
        self.failure.clone()
    }

    /// The take-over, its facts checked and the app's keys read: the certificate verified
    /// for the identity (Dispatch wire 3.1), then the keys, which must be the certificate's
    /// app's, both its signing key and its bundle key (Dispatch wire 3.12). A take-over
    /// resumed needs neither. A vault read: on the call's own thread.
    fn taking(&self) -> Result<Taking, SignerFfiError> {
        let Some(facts) = &self.received else {
            return Ok(Taking::Resume);
        };
        let cert = AppCert::verify(&facts.certificate, &self.identity).map_err(|failure| {
            SignerFfiError::InvalidData {
                kind: (&failure).into(),
            }
        })?;
        let keys =
            read_app_keys(facts.app_keys_vault.as_ref()).map_err(|kind| self.failure.keep(kind))?;
        let body = cert.body();
        if keys.signing_public() != body.signing_key || keys.bundle_public() != body.bundle_key {
            return Err(self.failure.keep(KeyFailure::Mismatch));
        }
        Ok(Taking::Receive(Box::new(ReceivingApp {
            keys,
            cert,
            origin: facts.origin.clone(),
            service_key: facts.service_key,
        })))
    }
}

impl StoreCall for Receiving {
    type Native = NativeSigner;
    type Answer = Arc<Signer>;

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        // `Receiving::receive` already validates `app.origin` synchronously before constructing
        // the call, so `bind_signer_sqlite` need not validate it again.
        None
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        self.received.is_some()
    }

    fn run(self, _: SignerEnv, _: IdentityKeyring) -> SignerWork<'static, NativeSigner> {
        // A take-over runs with its vault ([`Receiving::call_key`]), never a keyring.
        Box::pin(async {
            Err(SignerFfiError::Unknown {
                reason: "a take-over runs with its vault".into(),
            })
        })
    }

    fn call_key(&mut self, vault: Box<dyn HostVault>) -> Result<CallKey, SignerFfiError> {
        let taking = self.taking()?;
        let hand_over_key_vault = self
            .hand_over_key_vault
            .take()
            .and_then(runtime::OffWorkers::into_inner)
            .ok_or(SignerFfiError::HandOverKey {
                kind: KeyFailure::Vault,
            })?;
        Ok(CallKey::Receiving(ReceivingKey {
            identity: self.identity,
            vault: native_vault(vault),
            hand_over_key_vault: Arc::new(HandOverVault(hand_over_key_vault)),
            taking,
        }))
    }

    fn run_with(self, env: SignerEnv, key: CallKey) -> SignerWork<'static, NativeSigner> {
        Box::pin(async move {
            let CallKey::Receiving(key) = key else {
                return Err(SignerFfiError::Unknown {
                    reason: "a take-over runs with its vault".into(),
                });
            };
            let hand_over_key = key.hand_over_key_vault;
            Ok(match key.taking {
                Taking::Receive(app) => {
                    Box::pin(NativeSigner::receive_hand_over(
                        env,
                        &app,
                        hand_over_key,
                        key.vault,
                    ))
                    .await?
                }
                Taking::Resume => {
                    Box::pin(NativeSigner::resume_take_over(
                        env,
                        self.identity,
                        hand_over_key,
                        key.vault,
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

/// Read the receiving app's keys from the host's `vault`: its failure, and keys it doesn't
/// hold or holds malformed, are the [`KeyFailure`] [`TakeOverError::AppKeys`] answers. A
/// vault read: on the call's own thread.
fn read_app_keys(vault: &dyn HostVault) -> Result<AppKeys, KeyFailure> {
    let loaded = runtime::in_callback(|| vault.load()).map_err(|_| KeyFailure::Vault)?;
    app_keys_from(loaded.ok_or(KeyFailure::Missing)?)
}

/// The take-over `call`, on the host's `store`.
pub(crate) async fn bind_receiving(
    environment: impl FnOnce(StoreHandle) -> HostEnv,
    store: Box<dyn HostStore>,
    vault: Box<dyn HostVault>,
    call: Receiving,
) -> Result<Arc<Signer>, TakeOverError> {
    let failure = call.failure();
    bind_signer(environment, store, vault, call)
        .await
        .map_err(|error| failure.answer(error))
}

/// The take-over `call`, on the built-in store in `store_dir`.
#[cfg(feature = "sqlite-store")]
pub(crate) async fn bind_receiving_sqlite(
    environment: impl FnOnce(StoreHandle) -> HostEnv + Send + 'static,
    store_dir: String,
    store_key_vault: Box<dyn HostVault>,
    vault: Box<dyn HostVault>,
    call: Receiving,
) -> Result<Arc<Signer>, TakeOverError> {
    let failure = call.failure();
    crate::sqlite_store::bind_signer_sqlite(environment, store_dir, store_key_vault, vault, call)
        .await
        .map_err(|error| failure.answer(error))
}

#[uniffi::export]
impl SignerEnvironment {
    /// Take the identity over from the hand-over the Dispatch holds for the app `app`, as
    /// the user confirmed on this device (Dispatch spec 12.8, Dispatch wire 3.12): fetch it
    /// with the app's keys, open it with the one-time key and check it, then deliver the
    /// version handed over plus 1, naming this install. Once that delivery has won, the
    /// identity secret goes into `vault`, which must be empty or hold that identity's, the
    /// backup is written, then the version published. The user's prompts, before and after,
    /// are the host's.
    ///
    /// `hand_over_key_vault` is the one [`new_hand_over_key`] filled for the request the
    /// current signer was shown. The key is deleted from it once the identity secret is in
    /// `vault`, and when the take-over is refused or cancelled as below. An empty one, as on a
    /// device restored from a backup, answers [`SignerFfiError::HandOverKey`] with `Missing`,
    /// and nothing is sent: the user starts again with a new request. A failure of the vault
    /// itself, as while the device is locked, answers it with `Vault`: before anything is sent
    /// when the key can't be read, but also when it can't be deleted, once the take-over has
    /// won, or was refused or cancelled. Once the vault works, the host calls
    /// [`SignerEnvironment::resume_take_over`], or this again where that answers
    /// `RefusalKind::NotSetUp`.
    ///
    /// `app_keys_vault` holds the app's keys: [`APP_KEYS_BYTES`] bytes, its signing seed then
    /// its bundle secret. The bindings only read it, on the call's own thread once the call
    /// is registered for shutdown, as the identity's vault is read for every store call: a
    /// read that waits on the user is stopped by `shutdown_signers`. Its failures, and keys
    /// that aren't the certificate's app's, its signing key and its bundle key, answer
    /// [`TakeOverError::AppKeys`] before the store's records are taken or anything is sent;
    /// every other failure is [`TakeOverError::Failed`]: `RefusalKind::AlreadySetUp` for a
    /// store that holds records for the identity, other than a take-over's whose one-time key
    /// a new one replaced, which this one replaces too, unless it has won and `vault` holds the
    /// secret, where `resume_take_over` ends it; `KeyFailure::Occupied` for a vault holding
    /// another identity's secret, `InvalidData` for a hand-over that fails its checks, as one
    /// sealed to an earlier request's key does,
    /// `RefusalKind::WrittenByLaterVersion` for one a later version of the signer sealed,
    /// `RefusalKind::StaleHandOver` when the Dispatch or the Homeserver moved past the
    /// version handed over, or when that version isn't past every one this install signed, for
    /// an earlier take-over, kept or ended, or before it handed the identity over, which
    /// changes nothing, and `RefusalKind::TakeOverCancelled` when the delivery lost. After
    /// `StaleHandOver` the old signer calls the hand-over off, if it still stands, and hands
    /// over again, as often as it takes to be past that version. That doesn't raise a
    /// generation: where the one handed over is lower than that of a take-over kept here,
    /// whoever holds the identity key signs here with [`SignerEnvironment::take_over_signing`].
    /// The take-over is kept in the store only once the hand-over was fetched and passed
    /// checks 1 and 2: a failure before then, such as a Dispatch that didn't answer the fetch,
    /// keeps nothing, and the host calls this again, while
    /// [`SignerEnvironment::resume_take_over`] answers `RefusalKind::NotSetUp`. Once it is
    /// kept, `StaleHandOver` and `TakeOverCancelled` end it: the one-time key, the take-over
    /// and its records are deleted, but for the number of the highest version it signed, and a
    /// resume answers `NotSetUp` too, or the same refusal
    /// where a failure cut the deletion short, which that resume finishes. The attempt is over
    /// then, and if the user still wants the identity here, this install asks again, with a
    /// new key and a new request. Any other failure after the take-over is kept leaves it in the
    /// store, and `resume_take_over` goes on with it. A signer call, as `open_signer` is.
    pub async fn receive_hand_over(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        app_keys_vault: Box<dyn HostVault>,
        hand_over_key_vault: Box<dyn HostVault>,
        app: ReceivingAppInfo,
    ) -> Result<Arc<Signer>, TakeOverError> {
        let call = Receiving::receive(app, app_keys_vault, hand_over_key_vault)?;
        bind_receiving(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// Go on with the take-over of `identity` the store holds, interrupted after
    /// [`SignerEnvironment::receive_hand_over`] committed it (Dispatch wire 3.12): its first
    /// delivery is sent again, the same bytes, until it is decided. One that has won, with its
    /// key in `vault` already, needs the one-time key no more: this deletes it if it is still
    /// held, and ends the take-over. Only this goes on with a take-over: a signer
    /// [`SignerEnvironment::open_signer`] opened on one shows `SignerStatus::TakingOver` and
    /// refuses `resume` and `run_due` with `RefusalKind::TakingOver`, so shut it down and call
    /// this. `hand_over_key_vault` is as for `receive_hand_over`; no key in it is deleted but
    /// the one the take-over's hand-over is sealed to.
    ///
    /// Fails with `HandOverKey`, `Missing` or `Mismatch`, when the one-time key of the
    /// take-over is gone or was replaced before it won. It can't go on then: the user starts
    /// again with a new request, and `receive_hand_over` replaces it, or signs here with the
    /// identity key, and [`SignerEnvironment::take_over_signing`] does.
    /// Refused with `RefusalKind::NotSetUp` for a store with no records for the identity: after
    /// a receipt that failed before it kept the take-over, receive it again; after
    /// `StaleHandOver` or `TakeOverCancelled`, which end it, the attempt is over. Refused with
    /// `RefusalKind::NotTakingOver` for one whose records hold no take-over; otherwise
    /// as `receive_hand_over`.
    pub async fn resume_take_over(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        hand_over_key_vault: Box<dyn HostVault>,
        identity: Vec<u8>,
    ) -> Result<Arc<Signer>, TakeOverError> {
        let call = Receiving::resume(identity, hand_over_key_vault)?;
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
    /// with records. A take-over that fails part way leaves the key and the database. Once
    /// the take-over is kept, [`SignerEnvironment::resume_take_over_sqlite`] goes on with it,
    /// unless `StaleHandOver` or `TakeOverCancelled` ended it, as for `receive_hand_over`;
    /// before then the database holds no records for it, `resume_take_over_sqlite` answers
    /// `RefusalKind::NotSetUp`, and this is called again, with the same key.
    pub async fn receive_hand_over_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        app_keys_vault: Box<dyn HostVault>,
        hand_over_key_vault: Box<dyn HostVault>,
        app: ReceivingAppInfo,
    ) -> Result<Arc<Signer>, TakeOverError> {
        crate::sqlite_store::prevalidate_sqlite(&store_dir, None)?;
        let call = Receiving::receive(app, app_keys_vault, hand_over_key_vault)?;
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
        hand_over_key_vault: Box<dyn HostVault>,
        identity: Vec<u8>,
    ) -> Result<Arc<Signer>, TakeOverError> {
        crate::sqlite_store::prevalidate_sqlite(&store_dir, None)?;
        let call = Receiving::resume(identity, hand_over_key_vault)?;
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
    /// Hand the identity over to the app that signed `request`, on the user's confirmation
    /// (Dispatch spec 12.8, Dispatch wire 3.12): seal the records, the identity secret in them,
    /// to the one-time key the request names, and store the hand-over at the Dispatch.
    /// `request` is the app request of the link the user opened, as
    /// `AppReviewView::hand_over_request` gives it; an app that isn't listed is approved with
    /// it first. From then on this install signs nothing for the identity but the abort or a take-back, and its status is
    /// `SignerStatus::HandingOver`; `resume` sends the hand-over again until the Dispatch
    /// answers, and finds when it has taken effect. The user's prompts are the host's.
    ///
    /// Refused with `RefusalKind::NoHandOverAsked` for a request that names no `handover_key`,
    /// and `AppRequest` for one that doesn't verify or whose keys aren't the ones the newest
    /// version lists for the app; with `RefusalKind::ClosingOwed` while a reduction's closing delivery is owed,
    /// `RevocationOwed` while a revocation isn't delivered, `NotListed` when the newest
    /// version doesn't list the app, and `TargetNotCurrent` when the Dispatch doesn't show it
    /// current; then the Dispatch's failure, the hand-over kept and sent again by `resume`. A
    /// signer call: never awaited from inside a host callback of this signer (module docs).
    pub async fn hand_over_to(
        &self,
        request: SignedDocView,
        confirmation: UserConfirmation,
    ) -> Result<(), SignerFfiError> {
        let request = SignedDoc::from(request);
        let confirmed = UserConfirmed::from(confirmation);
        self.call(move |signer| {
            Box::pin(async move { Ok(Box::pin(signer.hand_over_to(&request, confirmed)).await?) })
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

    /// A host vault in memory, which can fail every call, and counts its reads.
    #[derive(Default)]
    pub(crate) struct TestVault {
        held: Mutex<Option<Vec<u8>>>,
        failing: Mutex<bool>,
        loads: std::sync::atomic::AtomicUsize,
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

        /// How many times the vault was read.
        #[cfg(feature = "sqlite-store")]
        pub(crate) fn loads(&self) -> usize {
            self.loads.load(std::sync::atomic::Ordering::SeqCst)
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
            self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
    pub(crate) async fn old_signer(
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

    /// The vault a new install filled with its one-time key, and the request with which the
    /// joined app `index` asks for the hand-over to that key.
    pub(crate) async fn asked(
        service: &FixtureService,
        index: u32,
    ) -> (Arc<TestVault>, SignedDocView) {
        let vault = TestVault::empty();
        let key = new_hand_over_key(vault.boxed()).await.unwrap();
        let request = service.joined_app_hand_over_request(index, key).unwrap();
        (vault, request)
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
        let (one_time, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap();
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
                one_time.boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        assert_eq!(vault.held(), Some(SEED.to_vec()));
        assert_eq!(one_time.held(), None, "the one-time key is deleted");
        let first = new.identity_doc().await.unwrap().unwrap();
        assert_eq!(first.version, handed.version + 1);

        let install = new.install_id().unwrap();
        match old.resume().await.unwrap_err() {
            SignerFfiError::HandedOver { install: named } => assert_eq!(named, install),
            other => panic!("not handed over: {other:?}"),
        }
        assert_eq!(old_vault.held(), None, "the old install deleted the key");
        // Until the handle is shut down, what it answers at once is what an install another
        // one replaced shows: only a call that runs a step answers `HandedOver` again.
        assert_eq!(
            old.status().unwrap(),
            SignerStatus::ManagedBy {
                install: install.clone()
            }
        );
        assert_eq!(old.identity_doc().await.unwrap().unwrap(), handed);
        assert!(matches!(
            old.resume().await.unwrap_err(),
            SignerFfiError::HandedOver { .. }
        ));
        old.shutdown().await.unwrap();
        new.set_record_max_age(Some(60)).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_hand_over_lost_answer_is_sent_again_then_aborted() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let app_id = service.joined_app_ids()[0].clone();
        let handed = old.identity_doc().await.unwrap().unwrap();
        service.lose_next_hand_over_answer();
        let (one_time, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap_err();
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
                one_time.boxed(),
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
        let (one_time, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap();
        let identity = old.identity().unwrap();

        let store = MemoryHost::default();
        let vault = TestVault::empty();
        service.lose_next_identity_answer();
        let interrupted = service
            .receive_hand_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                one_time.boxed(),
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
                one_time.boxed(),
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
            .resume_take_over(vault.boxed(), store.boxed(), one_time.boxed(), identity)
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
        let (one_time, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap();
        // Nothing to take back while the new signer hasn't delivered.
        let early = old.take_back(CONFIRMED).await.unwrap_err();
        assert_eq!(refusal(&early), RefusalKind::NothingToTakeBack);

        *home.failing_put.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        let new = service
            .receive_hand_over(
                TestVault::empty().boxed(),
                MemoryHost::default().boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                one_time.boxed(),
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
        let (one_time, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap();
        let mut short = app_keys(0);
        short.pop();
        let mut stale_bundle = app_keys(0);
        stale_bundle[63] ^= 1;
        let mut stale_signing = app_keys(0);
        stale_signing[0] ^= 1;
        let cases = [
            (TestVault::empty(), KeyFailure::Missing),
            (TestVault::failing(), KeyFailure::Vault),
            (TestVault::holding(short), KeyFailure::Malformed),
            // The other joined app's keys aren't the certificate's app's.
            (TestVault::holding(app_keys(1)), KeyFailure::Mismatch),
            // Nor is the app's signing seed with another bundle secret, or its bundle secret
            // with another signing seed: each key is compared on its own.
            (TestVault::holding(stale_bundle), KeyFailure::Mismatch),
            (TestVault::holding(stale_signing), KeyFailure::Mismatch),
        ];
        let mut shown = String::new();
        for (app_keys_vault, expected) in cases {
            let store = MemoryHost::default();
            let vault = TestVault::empty();
            let failure = service
                .receive_hand_over(
                    vault.boxed(),
                    store.boxed(),
                    app_keys_vault.boxed(),
                    one_time.boxed(),
                    service.joined_app_receiving(0).unwrap(),
                )
                .await
                .unwrap_err();
            shown.push_str(&format!("{failure:?} {failure}"));
            match failure {
                TakeOverError::AppKeys { kind } => assert_eq!(kind, expected),
                other => panic!("not an app-key failure: {other:?}"),
            }
            assert_eq!(store.state().calls, 0, "the store wasn't touched");
            assert_eq!(vault.held(), None);
        }
        // Only `load` was called on the one-time key's vault, if at all: nothing deleted it.
        assert!(one_time.held().is_some());
        // No description shows the keys.
        assert!(!shown.contains("10, 10") && !shown.contains("0a0a"));
    }

    /// A vault of the app's keys whose read waits for the test.
    pub(crate) struct HeldVault {
        entered: Arc<tokio::sync::Notify>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl HeldVault {
        /// The vault, what tells the test its read has begun, and what lets the read go.
        pub(crate) fn new() -> (Self, Arc<tokio::sync::Notify>, std::sync::mpsc::Sender<()>) {
            let entered = Arc::new(tokio::sync::Notify::new());
            let (release, held) = std::sync::mpsc::channel();
            let vault = Self {
                entered: entered.clone(),
                release: Mutex::new(held),
            };
            (vault, entered, release)
        }
    }

    impl HostVault for HeldVault {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            self.entered.notify_one();
            let release = self.release.lock().unwrap();
            let held = release.recv_timeout(std::time::Duration::from_secs(30));
            assert!(held.is_ok(), "a vault read held by a test was never let go");
            Ok(Some(app_keys(0)))
        }

        fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            Err(VaultFailure::Locked)
        }

        fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
            Err(VaultFailure::Locked)
        }
    }

    #[tokio::test]
    async fn test_take_over_shutdown_during_the_app_key_read_stops_it() {
        // The read of the app's keys may wait on the user. A shutdown of the store while it
        // waits finds the take-over, waits for the read, and stops it before the store's
        // records are taken or anything is delivered.
        let wait = std::time::Duration::from_secs(10);
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let (one_time, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap();
        let (app_keys_vault, entered, release) = HeldVault::new();
        let held_key = one_time.clone();
        let store = MemoryHost::default();
        let vault = TestVault::empty();
        let receiving = {
            let (service, store, vault) = (service.clone(), store.clone(), vault.clone());
            let app = service.joined_app_receiving(0).unwrap();
            tokio::spawn(async move {
                service
                    .receive_hand_over(
                        vault.boxed(),
                        store.boxed(),
                        Box::new(app_keys_vault),
                        held_key.boxed(),
                        app,
                    )
                    .await
            })
        };
        tokio::time::timeout(wait, entered.notified())
            .await
            .unwrap();
        let mut shutdown = {
            let store = store.clone();
            tokio::spawn(async move { crate::shutdown_signers(store.boxed()).await })
        };
        let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut shutdown);
        assert!(
            early.await.is_err(),
            "the shutdown didn't wait for the take-over"
        );
        release.send(()).unwrap();
        tokio::time::timeout(wait, shutdown)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let stopped = tokio::time::timeout(wait, receiving)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            stopped,
            Err(TakeOverError::Failed {
                error: SignerFfiError::InvalidInput { .. }
            })
        ));
        assert_eq!(store.state().calls, 0, "the store's records weren't taken");
        assert_eq!(vault.held(), None);
        // The hand-over is still the Dispatch's, and the old signer aborts it.
        assert!(matches!(
            old.abort_hand_over(CONFIRMED).await.unwrap(),
            HandOverAbortOutcome::Aborted { .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_take_over_refuses_invalid_facts_and_missing_records() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let identity = old.identity().unwrap();
        let (one_time, _) = asked(&service, 0).await;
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
                    one_time.boxed(),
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
        // No hand-over in progress: no records to resume.
        let failure = service
            .resume_take_over(
                TestVault::empty().boxed(),
                MemoryHost::default().boxed(),
                one_time.boxed(),
                identity,
            )
            .await
            .unwrap_err();
        assert_eq!(take_over_refusal(failure), RefusalKind::NotSetUp);
        assert_eq!(old.status().unwrap(), SignerStatus::Signing);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_hand_over_refuses_a_request_that_asks_for_none_or_isnt_the_apps() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let (_, good) = asked(&service, 0).await;
        // An app of the fixture's that never joined.
        let (_, unlisted) = asked(&service, 5).await;
        let mut changed = good.clone();
        changed.body = unlisted.body.clone();
        // Any other app request asks for no hand-over.
        let plain = crate::fixture_sample_app_request(false).unwrap().request;
        for (request, expected) in [
            (plain, RefusalKind::NoHandOverAsked),
            (unlisted, RefusalKind::NotListed),
            (changed, RefusalKind::AppRequest),
        ] {
            let failure = old.hand_over_to(request, CONFIRMED).await.unwrap_err();
            assert_eq!(refusal(&failure), expected);
            assert_eq!(old.status().unwrap(), SignerStatus::Signing);
        }
        old.hand_over_to(good, CONFIRMED).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_new_hand_over_key_replaces_only_a_key_of_its_own() {
        let vault = TestVault::empty();
        let first = new_hand_over_key(vault.boxed()).await.unwrap();
        let held = vault.held().unwrap();
        assert_eq!(u64::try_from(held.len()).unwrap(), HAND_OVER_KEY_BYTES);
        assert_eq!(held[32..], first, "the public key follows the secret");
        let second = new_hand_over_key(vault.boxed()).await.unwrap();
        assert_ne!(first, second);
        assert_eq!(vault.held().unwrap()[32..], second);

        // The identity's vault, the app's keys and a key cut short, passed by mistake, keep
        // what they hold.
        let mut short = vault.held().unwrap();
        short.pop();
        for held in [SEED.to_vec(), app_keys(0), short] {
            let other = TestVault::holding(held.clone());
            let failure = new_hand_over_key(other.boxed()).await.unwrap_err();
            assert!(matches!(
                failure,
                SignerFfiError::HandOverKey {
                    kind: KeyFailure::Vault
                }
            ));
            assert_eq!(other.held(), Some(held));
        }
        let failure = new_hand_over_key(TestVault::failing().boxed())
            .await
            .unwrap_err();
        assert!(matches!(
            failure,
            SignerFfiError::HandOverKey {
                kind: KeyFailure::Vault
            }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_take_over_without_its_one_time_key_starts_again() {
        let (service, _, old_vault) = world();
        let (old, _) = old_signer(&service, &old_vault, 1).await;
        let (_lost, request) = asked(&service, 0).await;
        old.hand_over_to(request, CONFIRMED).await.unwrap();

        // A device restored from a backup has the app's keys, never the one-time key: nothing
        // opens the hand-over.
        let store = MemoryHost::default();
        let vault = TestVault::empty();
        let restored = TestVault::empty();
        let failure = service
            .receive_hand_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                restored.boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            failure,
            TakeOverError::Failed {
                error: SignerFfiError::HandOverKey {
                    kind: KeyFailure::Missing
                }
            }
        ));
        assert_eq!(vault.held(), None);

        // The user aborts, and the new install asks again with a key of its own.
        old.abort_hand_over(CONFIRMED).await.unwrap();
        let key = new_hand_over_key(restored.boxed()).await.unwrap();
        let request = service.joined_app_hand_over_request(0, key).unwrap();
        old.hand_over_to(request, CONFIRMED).await.unwrap();
        let new = service
            .receive_hand_over(
                vault.boxed(),
                store.boxed(),
                TestVault::holding(app_keys(0)).boxed(),
                restored.boxed(),
                service.joined_app_receiving(0).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        assert_eq!(vault.held(), Some(SEED.to_vec()));
        assert_eq!(restored.held(), None, "the one-time key is deleted");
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

    #[test]
    fn test_hand_over_key_from_takes_only_a_secret_and_its_public_key() {
        let key = HandoverKey::from_secret([7; 32]);
        let bytes = HandOverVault::bytes(&key);
        let read = hand_over_key_from(bytes.clone()).unwrap();
        assert_eq!(read.secret(), key.secret());

        let (secret, public) = bytes.split_at(32);
        for other in [
            vec![],
            secret.to_vec(),
            [secret, &public[..31]].concat(),
            [secret, public, &[0]].concat(),
            app_keys(0),
        ] {
            assert!(matches!(hand_over_key_from(other), Err(VaultError(_))));
        }
    }
}
