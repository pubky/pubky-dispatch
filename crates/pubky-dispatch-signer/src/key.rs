//! The identity key interface (Dispatch spec 3.1, 12.8; Dispatch wire 2.1).
//!
//! The host keeps the identity's 32-byte Ed25519 secret in the device's secure storage and
//! hands it to this crate through a [`SecretVault`]: three calls that move opaque bytes, so
//! that host code never signs, derives or parses anything. Neither the iOS Secure Enclave nor
//! the Android Keystore supports Ed25519, so the key must be in software while it signs; it is
//! loaded for one operation, or one step of a flow, at a time and zeroized after.
//!
//! Every use of the key goes through an [`IdentityKeyring`], whose signing and derivation
//! entry points belong to this crate alone. The crate signs only inputs it builds itself, for
//! the identity-key formats of Dispatch wire 2.3, the approval's companion claim (Dispatch wire
//! 3.10) and Pubky's own formats for the same key, and its public API offers no signing of
//! bytes a caller supplies (Dispatch wire 2.1). The secret leaves the vault for one reason only,
//! named by an [`ExportReason`]: sealed in a hand-over to another signer's one-time key
//! (Dispatch wire 3.12).
//! The signer's own backup (Dispatch wire 3.13) holds no secret.
//!
//! # For hosts
//!
//! The vault's one storing call, [`SecretVault::add`], never replaces a secret: it stores one only
//! into an empty vault, as a single atomic step for every caller sharing the vault, so two
//! identities created at once can't both succeed. How to get that atomicity:
//!
//! - **iOS:** one keychain item, of a class ending in `ThisDeviceOnly` (Dispatch spec 3.1), with
//!   a fixed service and account and one access group for every process that uses it. `add` is
//!   `SecItemAdd`, and `errSecDuplicateItem` is [`AddOutcome::Occupied`]. Never use
//!   `SecItemUpdate`, or a delete followed by an add.
//! - **Android:** the secret encrypted under a Keystore key, in a file excluded from backups.
//!   `add` checks for the file and writes it under one lock that every handle and process of
//!   the app takes: a `FileChannel` lock on a lock file, held together with an in-process mutex,
//!   since the file lock alone doesn't exclude threads of one process. Alternatively it writes a
//!   temporary file, syncs it, and links it into place with a call that fails when the target
//!   exists (`Os.link`). A rename that replaces the target isn't a store-if-empty.
//! - **A key derived from a wallet seed:** `load` may derive it each time, and `add` then
//!   returns [`AddOutcome::Occupied`]. `delete` can't make such a key unrecoverable, and the
//!   host tells the user so before a hand-over (Dispatch spec 12.8, "The limit").

use std::sync::Arc;

use pubky_dispatch_core::enc::{kid, pubky_id};
use pubky_dispatch_core::keys::{HandoverKey, IdentityKey};
use pubky_dispatch_core::labels;
use pubky_dispatch_core::records::{
    AppCert, AppClient, AppRequest, IdentityDoc, Limits, RemovedApp, SignerBackup, SignerHandover,
    SignerRecords, StoredPart,
};
use pubky_dispatch_core::signing::{Signs, SignsRequests};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SignerError;
use crate::handover_key::HandoverKeyVault;
use crate::signer::gate::GatePassed;

/// The identity's 32-byte Ed25519 secret, its seed (Dispatch spec 13.3). Zeroized on drop, and
/// never shown by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentitySecret([u8; 32]);

impl IdentitySecret {
    /// The secret of these 32 bytes, as the host's vault keeps them.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The secret of a slice the host's vault returned.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] when `bytes` isn't 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| KeyError::Malformed)
    }

    /// The bytes, for the vault to store. Sensitive.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The core's key for one operation. The returned key zeroizes itself on drop.
    fn key(&self) -> IdentityKey {
        IdentityKey::from_secret(self.0)
    }
}

impl std::fmt::Debug for IdentitySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentitySecret(..)")
    }
}

/// What [`SecretVault::add`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddOutcome {
    /// The vault held no secret, and now holds this one.
    Stored,
    /// The vault already held a secret, and kept it unchanged.
    Occupied,
}

/// Where the host keeps the identity secret. Implemented by the host app, for example on the
/// iOS keychain or the Android Keystore (see the module's "For hosts").
///
/// The calls are synchronous, so Swift and Kotlin implement them without async callbacks.
/// "Every caller sharing the vault" means every handle, thread and process that reads or
/// writes the same stored secret.
pub trait SecretVault: Send + Sync {
    /// The secret the vault holds, or `None` when it holds none.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault can't be read, for example while the device is locked.
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError>;

    /// Store `secret` if, and only if, the vault holds none.
    ///
    /// The check and the write are one atomic step for every caller sharing the vault: of any
    /// number of `add` calls on an empty vault, exactly one returns [`AddOutcome::Stored`] and
    /// the others [`AddOutcome::Occupied`], whatever their timing. `add` never replaces a held
    /// secret, not even with the same bytes. After `Stored`, `load` returns this secret, also
    /// after a crash or a power loss.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault can't be written. It then holds what it held before.
    fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError>;

    /// Delete every copy the host keeps of `expected` if the vault holds that secret.
    /// Compare the bytes and delete in one atomic step for all callers sharing the vault.
    /// An empty vault or a different secret makes this a successful no-op.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault cannot check or delete the secret.
    fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError>;
}

/// A failure the host's vault reports. Its text is the host's, and never holds the secret.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[error("vault: {0}")]
pub struct VaultError(pub String);

/// A failure of a key the host keeps in a vault: the identity key ([`SignerError::Key`]) or
/// the one-time key of a take-over ([`SignerError::HandoverKey`]).
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The host's vault failed.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The vault holds no secret.
    #[error("the vault holds none")]
    Missing,
    /// The vault already holds a secret, so a new one isn't stored over it.
    #[error("the vault already holds one")]
    Occupied,
    /// The secret isn't the one expected: another identity's, or another take-over's.
    #[error("the secret isn't the one expected")]
    Mismatch,
    /// A secret that isn't 32 bytes.
    #[error("a secret that isn't 32 bytes")]
    Malformed,
    /// The secure random generator failed.
    #[error("{0}")]
    Crypto(String),
}

/// Why the identity secret leaves the vault (Dispatch spec 12.8). There is no other reason:
/// the signer's backup holds no secret (Dispatch wire 3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportReason {
    /// Sealed in a hand-over to the one-time key that the app with this App ID, the new
    /// signer, asked for it with (Dispatch wire 3.12).
    HandOver {
        /// The new signer's App ID.
        to_app: [u8; 16],
    },
}

/// The identity key, through the host's vault.
///
/// It holds the identity's public key and the vault, and no secret but a received one until
/// its install: each use loads the secret, checks that it is still this identity's, uses it
/// and drops it.
///
/// The received form is a new signer's while it takes over (Dispatch wire 3.12): the secret it
/// opened from the hand-over, held in memory until its first delivery has won and the secret
/// is put in the vault, read back and checked. It is made in one place only,
/// by opening the hand-over a committed take-over flow holds with the take-over's one-time
/// key, at the take-over's start and on each resume; there is no public way to make one, nor
/// one from raw bytes. It isn't `Clone`, its `Debug` shows only the identity, it is never
/// serialized, and the secret is zeroized when it goes. It signs through the gate like the
/// vault form, and the gate lets it sign only the take-over's own steps.
pub struct IdentityKeyring {
    vault: Arc<dyn SecretVault>,
    public: [u8; 32],
    held: Option<Received>,
}

/// The identity secret opened from a hand-over, and the one-time key that opened it, which the
/// take-over deletes from its vault when it ends.
struct Received {
    secret: IdentitySecret,
    handover_key: HandoverKey,
    handover_vault: Arc<dyn HandoverKeyVault>,
}

impl Received {
    /// Delete the one-time key: the hand-over it opens has done its work, or never will.
    fn forget_handover_key(&self) -> Result<(), SignerError> {
        self.handover_vault
            .delete(&self.handover_key)
            .map_err(|error| SignerError::HandoverKey(error.into()))
    }
}

impl std::fmt::Debug for IdentityKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IdentityKeyring({})", self.pubky_id())
    }
}

impl IdentityKeyring {
    /// The identity whose secret `vault` holds.
    ///
    /// # Errors
    ///
    /// [`KeyError::Missing`] when the vault holds none, or the vault's error.
    pub fn open(vault: Arc<dyn SecretVault>) -> Result<Self, KeyError> {
        let secret = vault.load()?.ok_or(KeyError::Missing)?;
        let public = secret.key().public();
        Ok(Self {
            vault,
            public,
            held: None,
        })
    }

    /// The received form: the identity secret opened from `handover`, the hand-over for the
    /// app `app_id` that a committed take-over flow holds, with the one-time key
    /// `handover_key` (checks 1 and 2 of Dispatch wire 3.12), held until
    /// [`IdentityKeyring::install_held`]; and the records it carries. Nothing is written to
    /// `vault` or `handover_vault` here. Its one caller is the take-over, at its start and on
    /// each resume, with the flow's own hand-over.
    ///
    /// # Errors
    ///
    /// The core's error of the check that fails.
    pub(crate) fn received(
        vault: Arc<dyn SecretVault>,
        handover: &SignerHandover,
        identity: &[u8; 32],
        app_id: &[u8; 16],
        handover_key: HandoverKey,
        handover_vault: Arc<dyn HandoverKeyVault>,
    ) -> Result<(Self, SignerRecords), pubky_dispatch_core::Error> {
        let records = handover.open(identity, app_id, &handover_key)?;
        let key = records.key();
        let secret = zeroize::Zeroizing::new(key.secret_bytes());
        let keyring = Self {
            vault,
            public: key.public(),
            held: Some(Received {
                secret: IdentitySecret::from_bytes(*secret),
                handover_key,
                handover_vault,
            }),
        };
        Ok((keyring, records))
    }

    /// Whether `vault` holds the secret of `identity`; `false` when it holds none, and could
    /// take it.
    ///
    /// # Errors
    ///
    /// [`KeyError::Occupied`] when it holds another secret, or the vault's error.
    pub(crate) fn vault_holds(
        vault: &dyn SecretVault,
        identity: &[u8; 32],
    ) -> Result<bool, KeyError> {
        match vault.load()? {
            Some(held) if held.key().public() != *identity => Err(KeyError::Occupied),
            held => Ok(held.is_some()),
        }
    }

    /// Whether this is the received form, its secret not yet in the vault.
    pub(crate) fn is_received(&self) -> bool {
        self.held.is_some()
    }

    /// Delete the one-time key, then drop the received secret, zeroized, as when the take-over
    /// was refused or lost. Nothing for the vault form.
    ///
    /// # Errors
    ///
    /// [`SignerError::HandoverKey`] with its vault's error; the held copies stay.
    pub(crate) fn forget_held(&mut self) -> Result<(), SignerError> {
        if let Some(held) = &self.held {
            held.forget_handover_key()?;
        }
        self.held = None;
        Ok(())
    }

    /// Put the received secret in the vault, once the new signer's delivery has won (Dispatch
    /// wire 3.12): add it, read it back and check it is the identity's, and only then delete
    /// the one-time key and drop the held copies. The vault form from then on. Nothing for the
    /// vault form.
    ///
    /// # Errors
    ///
    /// [`SignerError::Key`] as [`IdentityKeyring::install`], [`SignerError::HandoverKey`] when
    /// the one-time key can't be deleted; the held copies stay.
    pub(crate) fn install_held(&mut self) -> Result<(), SignerError> {
        let Some(held) = &self.held else {
            return Ok(());
        };
        Self::install(Arc::clone(&self.vault), &self.public, &held.secret)?;
        held.forget_handover_key()?;
        self.held = None;
        Ok(())
    }

    /// A new identity: a fresh secret from the secure random generator, added to `vault`,
    /// which must hold none. Creations that race on one vault leave exactly one identity, since
    /// the vault's [`SecretVault::add`] is atomic. The secret is read back and checked before
    /// this returns, so a vault that loses writes is found now, not at the first signature.
    ///
    /// # Errors
    ///
    /// [`KeyError::Occupied`] when the vault already holds a secret, which is kept,
    /// [`KeyError::Crypto`] when the generator fails, [`KeyError::Missing`] or
    /// [`KeyError::Mismatch`] when the vault doesn't return the secret added, or the vault's
    /// error.
    pub fn create(vault: Arc<dyn SecretVault>) -> Result<Self, KeyError> {
        let key = IdentityKey::generate().map_err(|e| KeyError::Crypto(e.to_string()))?;
        let secret = IdentitySecret::from_bytes(key.secret_bytes());
        if vault.add(&secret)? == AddOutcome::Occupied {
            return Err(KeyError::Occupied);
        }
        let keyring = Self {
            vault,
            public: key.public(),
            held: None,
        };
        keyring.load()?;
        Ok(keyring)
    }

    /// Take the identity secret received in a hand-over into `vault` (Dispatch spec 12.8). The
    /// secret must be the key of `identity`. It is added like a new one, so it never replaces
    /// another identity's secret, even one added at the same moment. A vault that already holds this same secret, as after a retry, is fine.
    ///
    /// # Errors
    ///
    /// [`KeyError::Mismatch`] when `secret` isn't the key of `identity`, [`KeyError::Occupied`]
    /// when the vault holds another secret, which is kept, or the vault's error.
    pub(crate) fn install(
        vault: Arc<dyn SecretVault>,
        identity: &[u8; 32],
        secret: &IdentitySecret,
    ) -> Result<Self, KeyError> {
        if secret.key().public() != *identity {
            return Err(KeyError::Mismatch);
        }
        if vault.add(secret)? == AddOutcome::Occupied {
            // Fine only when the held secret is this one. A vault emptied since the `add`
            // answered is reported as occupied too: the caller retries, and never overwrites.
            match vault.load()? {
                Some(held) if held.as_bytes() == secret.as_bytes() => {}
                _ => return Err(KeyError::Occupied),
            }
        }
        let keyring = Self {
            vault,
            public: *identity,
            held: None,
        };
        // Read back from the vault, not the held copy.
        keyring.load()?;
        Ok(keyring)
    }

    /// The identity's Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// The identity's Pubky ID.
    pub fn pubky_id(&self) -> String {
        pubky_id(&self.public)
    }

    /// The public half of the backup key, which the signer's backup is sealed to, and its kid
    /// (Dispatch spec 13.3, Dispatch wire 3.13).
    ///
    /// # Errors
    ///
    /// The errors of a load from the vault.
    pub fn backup_public(&self) -> Result<([u8; 32], [u8; 8]), KeyError> {
        self.with_key(|key| {
            let public = key.backup_public();
            (public, kid(&public))
        })
    }

    /// The secret, checked against this identity.
    fn load(&self) -> Result<IdentitySecret, KeyError> {
        if let Some(held) = &self.held {
            return Ok(held.secret.clone());
        }
        let secret = self.vault.load()?.ok_or(KeyError::Missing)?;
        if secret.key().public() != self.public {
            return Err(KeyError::Mismatch);
        }
        Ok(secret)
    }

    /// The identity key, loaded and checked, for the signing steps of one call: documents,
    /// certificates, key bundles and operations. Only the signing gate passes `passed`
    /// (`crate::signer::gate`), so nothing is signed without its checks. It is zeroized when
    /// the last holder drops it, at the end of the step. Never kept in the signer's state.
    ///
    /// # Errors
    ///
    /// The errors of [`IdentityKeyring::with_key`].
    pub(crate) fn signing_key(&self, passed: GatePassed) -> Result<SigningKey, KeyError> {
        let secret = self.load()?;
        Ok(SigningKey {
            key: Arc::new(secret.key()),
            _passed: passed,
        })
    }

    /// The identity key for request signatures only (Dispatch wire 7.1), as a client's
    /// credentials: it signs nothing but the `Dispatch-Signature` of a request, so a client
    /// made with it reads and delivers what was signed already, and signs no operation or
    /// document.
    ///
    /// # Errors
    ///
    /// The errors of [`IdentityKeyring::with_key`].
    pub(crate) fn request_signer(
        &self,
        ownership: pubky_dispatch_client::store::StoreOwnership,
    ) -> Result<Arc<dyn SignsRequests + Send + Sync>, KeyError> {
        let secret = self.load()?;
        Ok(Arc::new(RequestSigner {
            key: secret.key(),
            _ownership: ownership,
        }))
    }

    /// Run `use_key` with the identity key, for one derivation or one opening, never a
    /// signature: signing takes the gated [`SigningKey`]. Private to this module, so every
    /// use is one of its narrow calls ([`IdentityKeyring::backup_public`],
    /// [`IdentityKeyring::open_backup`]). The key is dropped, and zeroized, when `use_key`
    /// returns.
    ///
    /// # Errors
    ///
    /// [`KeyError::Missing`] or [`KeyError::Mismatch`] when the vault no longer holds this
    /// identity's secret, or the vault's error.
    fn with_key<T>(&self, use_key: impl FnOnce(&IdentityKey) -> T) -> Result<T, KeyError> {
        let secret = self.load()?;
        let key = secret.key();
        Ok(use_key(&key))
    }

    /// Open the signer's backup `backup` with the identity key (Dispatch wire 3.13): what it
    /// holds, or `None` for one that doesn't open or verify. The key opens it and does nothing
    /// else. The backup holds no key: the install restores with the key its keyring holds,
    /// and signs through the gate.
    ///
    /// # Errors
    ///
    /// [`crate::Refusal::WrittenByLaterVersion`] for one a later version wrote: an error, so no
    /// caller takes it for an unreadable one, to recover without it or write over it (Dispatch
    /// spec 12.8). The errors of [`IdentityKeyring::with_key`].
    pub(crate) fn open_backup(
        &self,
        backup: &SignerBackup,
    ) -> Result<Option<BackupView>, SignerError> {
        match self.with_key(|key| backup.open(key).map(|records| BackupView::of(&records)))? {
            Ok(view) => Ok(Some(view)),
            Err(error @ pubky_dispatch_core::Error::LaterVersion(_)) => Err(error.into()),
            Err(_) => Ok(None),
        }
    }

    /// Delete this identity's secret if the vault still holds it.
    ///
    /// # Errors
    ///
    /// The vault's error.
    pub(crate) fn destroy(&self) -> Result<(), KeyError> {
        let secret = match self.load() {
            Ok(secret) => secret,
            Err(KeyError::Missing | KeyError::Mismatch) => return Ok(()),
            Err(error) => return Err(error),
        };
        self.vault.delete(&secret)?;
        Ok(())
    }
}

/// What an opened signer backup holds (Dispatch wire 3.13).
#[derive(Clone, Debug)]
pub(crate) struct BackupView {
    /// The newest `identity.json` the backup's signer signed.
    pub(crate) identity_doc: IdentityDoc,
    /// That document's original account creation (Dispatch wire 3.12-3.13).
    pub(crate) account_created: u64,
    /// Every App ID it revoked or saw depart.
    pub(crate) revoked_apps: Vec<[u8; 16]>,
    /// The certificates `identity_doc` references.
    pub(crate) certs: Vec<AppCert>,
    /// The Dispatch's announced limits.
    pub(crate) limits: Limits,
    /// The key bundle parts it stored.
    pub(crate) bundle_parts: Vec<StoredPart>,
    /// The client IDs the listed apps were approved with, where known.
    pub(crate) clients: Vec<AppClient>,
    /// The document hash of the version `identity_doc` builds on.
    pub(crate) prev: Option<[u8; 32]>,
    /// The earlier `distrust_from` picked for each app `identity_doc` still lists, or removes
    /// from a later time.
    pub(crate) pending_distrust: Vec<RemovedApp>,
    /// The hash of its bytes, for one read on the Homeserver.
    pub(crate) file: Option<[u8; 32]>,
}

impl BackupView {
    /// What `records` hold, but the identity key.
    pub(crate) fn of(records: &SignerRecords) -> Self {
        Self {
            identity_doc: records.identity_doc().clone(),
            account_created: records.account_created(),
            revoked_apps: records.revoked_apps().to_vec(),
            certs: records.certs().to_vec(),
            limits: *records.limits(),
            bundle_parts: records.bundle_parts().to_vec(),
            clients: records.clients().to_vec(),
            prev: records.prev(),
            pending_distrust: records.pending_distrust().to_vec(),
            file: None,
        }
    }

    /// Whether another install than `own_signer` wrote it at or past `own_newest`, the
    /// high-water mark's document, which built on `own_prev` at the account created at
    /// `own_created`: it took over, and this one stops (Dispatch wire 3.13 "Another install's
    /// backup"; the core's `taken_over`). One that builds on `own_prev` too and isn't the mark
    /// itself is a losing delivery's, whatever its version, and this install, still the
    /// signer, writes over it.
    pub(crate) fn taken_over(
        &self,
        own_signer: &[u8; 16],
        own_newest: Option<&IdentityDoc>,
        own_prev: Option<[u8; 32]>,
        own_created: Option<u64>,
    ) -> bool {
        pubky_dispatch_core::records::backup_taken_over(
            &self.identity_doc,
            self.prev,
            self.account_created,
            own_signer,
            own_newest,
            own_prev,
            own_created,
        )
    }

    /// Whether this backup proves a conflicting hand-over outcome against a mark that is a
    /// hand-over take-over or abort built on `own_prev` (Dispatch spec 12.8; wire 3.12, 3.13).
    pub(crate) fn handover_conflict(
        &self,
        own_signer: &[u8; 16],
        own_newest: Option<&IdentityDoc>,
        own_prev: Option<[u8; 32]>,
    ) -> bool {
        pubky_dispatch_core::records::backup_handover_conflict(
            &self.identity_doc,
            self.prev,
            own_signer,
            own_newest,
            own_prev,
        )
    }
}

/// The identity key for one call's signing steps, which only the signing gate hands out
/// ([`IdentityKeyring::signing_key`]).
pub(crate) struct SigningKey {
    key: Arc<IdentityKey>,
    _passed: GatePassed,
}

impl SigningKey {
    /// The key as a client's credentials, for one call's operations and requests: it hands
    /// out signatures, never the key.
    pub(crate) fn signer(&self) -> Arc<dyn Signs + Send + Sync> {
        Arc::new(GatedSigner {
            key: Arc::clone(&self.key),
            _ownership: self._passed.ownership(),
        })
    }

    /// Seal the signer's backup holding `doc` and these records to the backup key (Dispatch spec
    /// 12.8, Dispatch wire 3.13). The key signs it and derives the backup key; the backup holds
    /// no secret.
    ///
    /// # Errors
    ///
    /// The core's error for records that don't build or seal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the backup's records, field by field"
    )]
    pub(crate) fn seal_backup(
        &self,
        doc: IdentityDoc,
        account_created: u64,
        revoked: &[[u8; 16]],
        issued: &[AppCert],
        limits: Limits,
        parts: &[StoredPart],
        clients: &[AppClient],
        prev: Option<[u8; 32]>,
        picked: &[RemovedApp],
    ) -> Result<SignerBackup, pubky_dispatch_core::Error> {
        let records = SignerRecords::new(
            IdentityKey::clone(&self.key),
            doc,
            account_created,
            revoked,
            issued,
            limits,
            parts,
            prev,
        )?
        .with_clients(clients)
        .with_pending_distrust(picked);
        SignerBackup::seal(&self.key, &records)
    }

    /// Seal the hand-over of the identity that `request`, a current app's, asks for, holding
    /// `doc`, the newest version the Dispatch accepted from this signer, and these records
    /// ([`ExportReason::HandOver`], Dispatch wire 3.12, Dispatch spec 12.8). The identity
    /// secret goes into it, sealed to the one-time key the request names: the one place it
    /// leaves the vault. Only on the user's confirmation.
    ///
    /// # Errors
    ///
    /// The core's error for records that don't build or seal, or a `doc` that doesn't list
    /// the request's app with its keys.
    #[expect(
        clippy::too_many_arguments,
        reason = "the hand-over's records, field by field"
    )]
    pub(crate) fn seal_hand_over(
        &self,
        doc: IdentityDoc,
        account_created: u64,
        revoked: &[[u8; 16]],
        issued: &[AppCert],
        limits: Limits,
        parts: &[StoredPart],
        clients: &[AppClient],
        request: &AppRequest,
        _confirmed: &crate::signer::UserConfirmed,
    ) -> Result<SignerHandover, pubky_dispatch_core::Error> {
        let records = SignerRecords::new(
            IdentityKey::clone(&self.key),
            doc,
            account_created,
            revoked,
            issued,
            limits,
            parts,
            None,
        )?
        .with_clients(clients);
        SignerHandover::seal(&self.key, request, &records)
    }
}

/// The gated key behind a signing client's credentials.
struct GatedSigner {
    key: Arc<IdentityKey>,
    _ownership: pubky_dispatch_client::store::StoreOwnership,
}

impl Signs for GatedSigner {
    fn public_key(&self) -> [u8; 32] {
        self.key.public()
    }

    fn sign_fields(&self, label: &str, fields: &[&[u8]]) -> [u8; 64] {
        self.key.sign(label, fields)
    }
}

impl std::ops::Deref for SigningKey {
    type Target = IdentityKey;

    fn deref(&self) -> &IdentityKey {
        &self.key
    }
}

/// The identity key behind a request-only credential: it signs `Dispatch-Signature` (Dispatch
/// wire 7.1) and nothing else.
struct RequestSigner {
    key: IdentityKey,
    _ownership: pubky_dispatch_client::store::StoreOwnership,
}

impl SignsRequests for RequestSigner {
    fn public_key(&self) -> [u8; 32] {
        self.key.public()
    }

    fn sign_request_fields(&self, fields: &[&[u8]]) -> [u8; 64] {
        self.key.sign(labels::sig::HTTP, fields)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) fn owned_store() -> pubky_dispatch_client::store::OwnedStoreHandle {
        let store = pubky_dispatch_client::store::StoreHandle::inline(std::sync::Arc::new(
            pubky_dispatch_client::store::MemoryStore::new(),
        ));
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(store.acquire("signer-test"))
            .unwrap()
    }

    use super::*;
    use crate::handover_key::tests::MemoryHandoverVault;
    use std::sync::Mutex;

    #[derive(Default)]
    struct State {
        secret: Option<[u8; 32]>,
        failing: bool,
    }

    /// A vault in process memory, for tests. Every handle from [`MemoryVault::handle`] shares
    /// one store, as handles in several threads or processes of one app share a keychain item,
    /// and `add` checks and writes under the store's one lock.
    #[derive(Default)]
    pub(crate) struct MemoryVault {
        state: Arc<Mutex<State>>,
    }

    impl MemoryVault {
        pub(crate) fn holding(secret: [u8; 32]) -> Arc<Self> {
            let vault = Self::default();
            vault.replace(Some(secret));
            Arc::new(vault)
        }

        /// Another handle to the same store.
        fn handle(&self) -> Arc<Self> {
            Arc::new(Self {
                state: Arc::clone(&self.state),
            })
        }

        fn replace(&self, secret: Option<[u8; 32]>) {
            self.state.lock().unwrap().secret = secret;
        }

        fn fail(&self) {
            self.state.lock().unwrap().failing = true;
        }

        fn open(&self) -> Result<std::sync::MutexGuard<'_, State>, VaultError> {
            let state = self.state.lock().unwrap();
            if state.failing {
                return Err(VaultError("locked".into()));
            }
            Ok(state)
        }
    }

    impl SecretVault for MemoryVault {
        fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
            Ok(self.open()?.secret.map(IdentitySecret::from_bytes))
        }
        fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError> {
            let mut state = self.open()?;
            if state.secret.is_some() {
                return Ok(AddOutcome::Occupied);
            }
            state.secret = Some(*secret.as_bytes());
            Ok(AddOutcome::Stored)
        }
        fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError> {
            let mut state = self.open()?;
            if state.secret.as_ref() == Some(expected.as_bytes()) {
                state.secret = None;
            }
            Ok(())
        }
    }

    /// The received form holding `secret`, over an empty vault, as a take-over makes it.
    pub(crate) fn received_keyring(secret: [u8; 32]) -> IdentityKeyring {
        received_with(secret, MemoryHandoverVault::holding(&handover_key()))
    }

    /// The one-time key of [`received_keyring`].
    fn handover_key() -> HandoverKey {
        HandoverKey::from_secret([6; 32])
    }

    fn received_with(secret: [u8; 32], handover_vault: MemoryHandoverVault) -> IdentityKeyring {
        IdentityKeyring {
            vault: Arc::new(MemoryVault::default()),
            public: public_of(secret),
            held: Some(Received {
                secret: IdentitySecret::from_bytes(secret),
                handover_key: handover_key(),
                handover_vault: Arc::new(handover_vault),
            }),
        }
    }

    /// Whether the received form's one-time key is still in its vault.
    fn holds_handover_key(keyring: &IdentityKeyring) -> bool {
        let held = keyring.held.as_ref().unwrap();
        held.handover_vault.load().unwrap().is_some()
    }

    #[test]
    fn test_key_received_form_goes_to_the_vault_only_on_install() {
        let mut keyring = received_keyring([3; 32]);
        let handover_vault = Arc::clone(&keyring.held.as_ref().unwrap().handover_vault);
        assert!(keyring.is_received());
        assert!(keyring.vault.load().unwrap().is_none());
        keyring.backup_public().unwrap();
        keyring.install_held().unwrap();
        assert!(!keyring.is_received());
        assert!(handover_vault.load().unwrap().is_none());
        assert_eq!(keyring.vault.load().unwrap().unwrap().as_bytes(), &[3; 32]);
        // Read from the vault from now on.
        keyring.destroy().unwrap();
        assert_eq!(keyring.backup_public().unwrap_err(), KeyError::Missing);
        assert!(!format!("{keyring:?}").contains("3, 3"));
    }

    #[test]
    fn test_key_received_form_kept_when_the_vault_fails() {
        let mut keyring = received_keyring([3; 32]);
        keyring.vault = MemoryVault::holding([5; 32]);
        assert_eq!(
            keyring.install_held().unwrap_err(),
            SignerError::Key(KeyError::Occupied)
        );
        assert!(keyring.is_received());
        assert!(holds_handover_key(&keyring), "needed to try again");
        let handover_vault = Arc::clone(&keyring.held.as_ref().unwrap().handover_vault);
        keyring.forget_held().unwrap();
        assert!(!keyring.is_received());
        assert!(handover_vault.load().unwrap().is_none());
    }

    #[test]
    fn test_key_received_form_kept_while_the_one_time_key_cannot_be_deleted() {
        let mut keyring = received_with([3; 32], MemoryHandoverVault::failing());
        let locked = SignerError::HandoverKey(VaultError("locked".into()).into());
        assert_eq!(keyring.install_held().unwrap_err(), locked);
        assert!(keyring.is_received());
        assert_eq!(keyring.forget_held().unwrap_err(), locked);
        assert!(keyring.is_received());
        // The identity key is in its vault already, and a second try takes it as stored.
        assert_eq!(keyring.vault.load().unwrap().unwrap().as_bytes(), &[3; 32]);
        keyring.held.as_mut().unwrap().handover_vault =
            Arc::new(MemoryHandoverVault::holding(&handover_key()));
        keyring.install_held().unwrap();
        assert!(!keyring.is_received());
    }

    /// A vault that drops every write.
    struct ForgetfulVault;

    impl SecretVault for ForgetfulVault {
        fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
            Ok(None)
        }
        fn add(&self, _: &IdentitySecret) -> Result<AddOutcome, VaultError> {
            Ok(AddOutcome::Stored)
        }
        fn delete(&self, _: &IdentitySecret) -> Result<(), VaultError> {
            Ok(())
        }
    }

    fn public_of(secret: [u8; 32]) -> [u8; 32] {
        IdentityKey::from_secret(secret).public()
    }

    #[test]
    fn test_key_create_then_open_is_the_same_identity() {
        let vault = Arc::new(MemoryVault::default());
        let created = IdentityKeyring::create(vault.clone()).unwrap();
        let opened = IdentityKeyring::open(vault).unwrap();
        assert_eq!(created.public_key(), opened.public_key());
        assert_eq!(created.pubky_id(), pubky_id(&created.public_key()));
        assert_eq!(
            created.backup_public().unwrap(),
            opened.backup_public().unwrap()
        );
    }

    #[test]
    fn test_key_open_refuses_an_empty_vault() {
        let vault = Arc::new(MemoryVault::default());
        assert_eq!(IdentityKeyring::open(vault).unwrap_err(), KeyError::Missing);
    }

    #[test]
    fn test_key_create_refuses_an_occupied_vault() {
        let vault = MemoryVault::holding([1; 32]);
        assert_eq!(
            IdentityKeyring::create(vault.clone()).unwrap_err(),
            KeyError::Occupied
        );
        // The held secret is untouched.
        assert_eq!(
            IdentityKeyring::open(vault).unwrap().public_key(),
            public_of([1; 32])
        );
    }

    /// Run `each` on `n` threads at once, each with its own handle to `vault`.
    fn race<T: Send>(
        vault: &MemoryVault,
        n: usize,
        each: impl Fn(usize, Arc<dyn SecretVault>) -> T + Sync,
    ) -> Vec<T> {
        let start = std::sync::Barrier::new(n);
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..n)
                .map(|i| {
                    let handle: Arc<dyn SecretVault> = vault.handle();
                    let (start, each) = (&start, &each);
                    scope.spawn(move || {
                        start.wait();
                        each(i, handle)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        })
    }

    #[test]
    fn test_key_concurrent_creations_leave_exactly_one_identity() {
        for _ in 0..20 {
            let vault = MemoryVault::default();
            let results = race(&vault, 8, |_, handle| IdentityKeyring::create(handle));
            let (won, lost): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
            assert_eq!(won.len(), 1, "exactly one creation succeeds");
            for error in lost {
                assert_eq!(error.unwrap_err(), KeyError::Occupied);
            }
            // The winner's key is the one held, and still works through any handle.
            let winner = won.into_iter().next().unwrap().unwrap();
            assert_eq!(
                winner.with_key(|key| key.public()).unwrap(),
                winner.public_key()
            );
            let reopened = IdentityKeyring::open(vault.handle()).unwrap();
            assert_eq!(reopened.public_key(), winner.public_key());
        }
    }

    #[test]
    fn test_key_install_racing_a_creation_never_overwrites() {
        let identity = public_of([3; 32]);
        for _ in 0..20 {
            let vault = MemoryVault::default();
            let results = race(&vault, 2, |i, handle| {
                if i == 0 {
                    IdentityKeyring::create(handle)
                } else {
                    let secret = IdentitySecret::from_bytes([3; 32]);
                    IdentityKeyring::install(handle, &identity, &secret)
                }
            });
            let won: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
            assert_eq!(won.len(), 1, "{results:?}");
            assert!(results.iter().any(|r| matches!(r, Err(KeyError::Occupied))));
            let held = IdentityKeyring::open(vault.handle()).unwrap();
            assert_eq!(held.public_key(), won[0].public_key());
            won[0].with_key(|_| ()).unwrap();
        }
    }

    #[test]
    fn test_key_create_finds_a_vault_that_loses_writes() {
        assert_eq!(
            IdentityKeyring::create(Arc::new(ForgetfulVault)).unwrap_err(),
            KeyError::Missing
        );
    }

    #[test]
    fn test_key_every_use_checks_the_vault_still_holds_this_identity() {
        let vault = MemoryVault::holding([1; 32]);
        let keyring = IdentityKeyring::open(vault.clone()).unwrap();
        let public = keyring.with_key(|key| key.public()).unwrap();
        assert_eq!(public, public_of([1; 32]));

        vault.replace(Some([2; 32]));
        assert_eq!(keyring.with_key(|_| ()).unwrap_err(), KeyError::Mismatch);
        vault.replace(None);
        assert_eq!(keyring.with_key(|_| ()).unwrap_err(), KeyError::Missing);
        assert_eq!(keyring.backup_public().unwrap_err(), KeyError::Missing);
    }

    #[test]
    fn test_key_vault_errors_pass_through() {
        let vault = MemoryVault::holding([1; 32]);
        let keyring = IdentityKeyring::open(vault.clone()).unwrap();
        vault.fail();
        let locked = KeyError::Vault(VaultError("locked".into()));
        assert_eq!(keyring.with_key(|_| ()).unwrap_err(), locked);
        assert_eq!(keyring.destroy().unwrap_err(), locked);
        assert_eq!(IdentityKeyring::open(vault).unwrap_err(), locked);
    }

    #[test]
    fn test_key_install_takes_a_received_secret() {
        let vault = Arc::new(MemoryVault::default());
        let secret = IdentitySecret::from_bytes([3; 32]);
        let identity = public_of([3; 32]);
        let keyring = IdentityKeyring::install(vault.clone(), &identity, &secret).unwrap();
        assert_eq!(keyring.public_key(), identity);
        // A retry with the same secret succeeds.
        IdentityKeyring::install(vault, &identity, &secret).unwrap();
    }

    #[test]
    fn test_key_install_refuses_another_identitys_secret() {
        let vault = Arc::new(MemoryVault::default());
        let identity = public_of([3; 32]);
        let other = IdentitySecret::from_bytes([4; 32]);
        assert_eq!(
            IdentityKeyring::install(vault.clone(), &identity, &other).unwrap_err(),
            KeyError::Mismatch
        );
        assert!(vault.load().unwrap().is_none(), "nothing stored");
    }

    #[test]
    fn test_key_install_refuses_an_occupied_vault() {
        let vault = MemoryVault::holding([5; 32]);
        let secret = IdentitySecret::from_bytes([3; 32]);
        assert_eq!(
            IdentityKeyring::install(vault.clone(), &public_of([3; 32]), &secret).unwrap_err(),
            KeyError::Occupied
        );
        assert_eq!(vault.load().unwrap().unwrap().as_bytes(), &[5; 32]);
    }

    #[test]
    fn test_key_destroy_deletes_the_secret() {
        let vault = MemoryVault::holding([1; 32]);
        let keyring = IdentityKeyring::open(vault.clone()).unwrap();
        keyring.destroy().unwrap();
        assert!(vault.load().unwrap().is_none());
        assert_eq!(keyring.with_key(|_| ()).unwrap_err(), KeyError::Missing);
        // Deleting again succeeds.
        keyring.destroy().unwrap();
    }

    #[test]
    fn test_key_delete_keeps_a_key_created_after_the_load() {
        let vault = MemoryVault::holding([1; 32]);
        let deleting = vault.handle();
        let expected = deleting.load().unwrap().unwrap();

        // A second handle deletes the old key and creates an identity before the first deletes.
        let writing = vault.handle();
        writing.delete(&expected).unwrap();
        let created = IdentityKeyring::create(writing).unwrap();
        deleting.delete(&expected).unwrap();

        assert_eq!(
            IdentityKeyring::open(vault).unwrap().public_key(),
            created.public_key()
        );
    }

    #[test]
    fn test_key_backup_seals_the_secret_and_opens_with_the_key() {
        use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};
        let keyring = IdentityKeyring::open(MemoryVault::holding([6; 32])).unwrap();
        let state = crate::state::SignerState::new(keyring.public_key(), [1; 16]);
        let key = crate::signer::gate::signing_key(&keyring, &state, &owned_store()).unwrap();
        let body = IdentityBody::first(
            keyring.public_key(),
            [1; 16],
            Inbox::new("https://dispatch.example", [4; 32]),
            IdentityPolicy::default(),
        );
        let doc = IdentityDoc::sign(&key, body).unwrap();
        let backup = key
            .seal_backup(
                doc,
                123,
                &[[2; 16]],
                &[],
                Limits::default(),
                &[],
                &[],
                None,
                &[],
            )
            .unwrap();
        let view = keyring.open_backup(&backup).unwrap().unwrap();
        assert_eq!(view.revoked_apps, [[2; 16]]);
        assert_eq!(view.account_created, 123);
        let other = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        assert!(other.open_backup(&backup).unwrap().is_none());
    }

    #[test]
    fn test_key_backup_built_on_the_marks_prev_is_a_losing_deliverys() {
        use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};
        let key = IdentityKey::from_secret([6; 32]);
        let doc = |version: u64, signer: [u8; 16], record_max_age: Option<u64>| {
            let mut body = IdentityBody::first(
                key.public(),
                signer,
                Inbox::new("https://dispatch.example", [4; 32]),
                IdentityPolicy::default(),
            );
            body.version = version;
            body.record_max_age = record_max_age;
            IdentityDoc::sign(&key, body).unwrap()
        };
        let view = |identity_doc: IdentityDoc, prev: Option<[u8; 32]>| BackupView {
            identity_doc,
            account_created: 123,
            revoked_apps: Vec::new(),
            certs: Vec::new(),
            limits: Limits::default(),
            bundle_parts: Vec::new(),
            clients: Vec::new(),
            prev,
            pending_distrust: Vec::new(),
            file: None,
        };
        let (me, other) = ([1; 16], [2; 16]);
        let (built_on, elsewhere) = (Some([5; 32]), Some([9; 32]));
        let mine = doc(3, me, Some(60));
        let taken = |found: BackupView, mark: &IdentityDoc, mark_prev| {
            found.taken_over(&me, Some(mark), mark_prev, Some(123))
        };
        // Another install's, built on what the mark built on: a losing delivery's, at the
        // mark's version or past it, as after a spent version.
        assert!(!taken(view(doc(3, other, None), built_on), &mine, built_on));
        assert!(!taken(view(doc(4, other, None), built_on), &mine, built_on));
        // Built on something else, at or past the mark: taken over.
        assert!(taken(view(doc(3, other, None), elsewhere), &mine, built_on));
        assert!(taken(view(doc(4, other, None), elsewhere), &mine, built_on));
        // The mark itself, another install's: taken over.
        let theirs = doc(3, other, None);
        assert!(taken(view(theirs.clone(), built_on), &theirs, built_on));
        // Behind the mark, or this install's own.
        assert!(!taken(
            view(doc(2, other, None), elsewhere),
            &mine,
            built_on
        ));
        assert!(!taken(view(doc(5, me, None), elsewhere), &mine, built_on));
        // Without a `prev`, only two first versions of one account build on the same base.
        let first = doc(1, me, None);
        let rival = || view(doc(1, other, None), None);
        assert!(!taken(rival(), &first, None));
        // Of two accounts the one created later is the later one, whatever the versions.
        assert!(rival().taken_over(&me, Some(&first), None, Some(122)));
        assert!(rival().taken_over(&me, Some(&mine), built_on, Some(122)));
        assert!(!rival().taken_over(&me, Some(&first), None, Some(124)));
        assert!(taken(view(doc(3, other, None), None), &first, None));
        assert!(taken(view(doc(3, other, None), None), &mine, None));
        // Before any version of this install's own, any other install's backup.
        assert!(rival().taken_over(&me, None, None, None));
    }

    #[test]
    fn test_key_secret_never_shows_in_debug() {
        let secret = IdentitySecret::from_bytes([0xab; 32]);
        let text = format!("{secret:?}");
        assert_eq!(text, "IdentitySecret(..)");
        let keyring = IdentityKeyring::open(MemoryVault::holding([0xab; 32])).unwrap();
        let text = format!("{keyring:?}");
        assert!(!text.contains("ab, ") && !text.contains("abab"), "{text}");
        assert!(text.contains(&keyring.pubky_id()), "{text}");
    }

    #[test]
    fn test_key_secret_from_slice_needs_32_bytes() {
        assert_eq!(
            IdentitySecret::from_slice(&[1; 32]).unwrap().as_bytes(),
            &[1; 32]
        );
        for len in [0, 31, 33, 64] {
            assert_eq!(
                IdentitySecret::from_slice(&vec![1; len]).unwrap_err(),
                KeyError::Malformed
            );
        }
    }

    #[tokio::test]
    async fn test_signing_and_request_credentials_retain_store_ownership() {
        use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
        let handle = StoreHandle::inline(Arc::new(MemoryStore::new()));
        for drop_requests_first in [false, true] {
            let owned = handle.acquire("signer-test").await.unwrap();
            let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
            let state = crate::state::SignerState::new(keyring.public_key(), [1; 16]);
            let key = crate::signer::gate::signing_key(&keyring, &state, &owned).unwrap();
            drop(owned);
            assert!(matches!(
                handle.acquire("signer-test").await,
                Err(pubky_dispatch_client::StoreError::InUse)
            ));
            let signing = key.signer();
            let requests = keyring.request_signer(key._passed.ownership()).unwrap();
            drop(key);
            assert!(matches!(
                handle.acquire("signer-test").await,
                Err(pubky_dispatch_client::StoreError::InUse)
            ));
            if drop_requests_first {
                drop(requests);
                assert!(matches!(
                    handle.acquire("signer-test").await,
                    Err(pubky_dispatch_client::StoreError::InUse)
                ));
                drop(signing);
            } else {
                drop(signing);
                assert!(matches!(
                    handle.acquire("signer-test").await,
                    Err(pubky_dispatch_client::StoreError::InUse)
                ));
                drop(requests);
            }
            handle.acquire("signer-test").await.unwrap();
        }
    }

    #[test]
    fn test_request_signer_signs_requests() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let key = IdentityKey::from_secret([7; 32]);
        let request = keyring
            .request_signer(owned_store().ownership().unwrap())
            .unwrap();
        assert_eq!(request.public_key(), key.public());
        let fields: &[&[u8]] = &[b"request"];
        let signature = request.sign_request_fields(fields);
        assert_eq!(signature, key.sign(labels::sig::HTTP, fields));
        pubky_dispatch_core::sig::verify(&key.public(), labels::sig::HTTP, fields, &signature)
            .unwrap();
    }

    #[test]
    fn test_request_signer_signature_holds_under_no_other_label() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let key = IdentityKey::from_secret([7; 32]);
        let request = keyring
            .request_signer(owned_store().ownership().unwrap())
            .unwrap();
        let fields: &[&[u8]] = &[b"op"];
        let signature = request.sign_request_fields(fields);
        assert!(
            pubky_dispatch_core::sig::verify(&key.public(), labels::sig::OP, fields, &signature)
                .is_err()
        );
    }
}
