//! Authenticated encryption and domain-separated key derivation for [`crate::SqliteStore`].

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pubky_dispatch_client::store::{MAX_BATCH_BYTES, MAX_VALUE_BYTES, StoreError};
use zeroize::Zeroizing;

use crate::error::SqliteStoreError;

/// Key length in bytes for [`StoreKey`].
pub const STORE_KEY_BYTES: usize = 32;

const FORMAT_VERSION: u8 = 1;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const HEADER_PLAINTEXT: &[u8] = b"pubky-dispatch-store-sqlite/v1/header-ok";
const HEADER_AAD: &[u8] = b"pubky-dispatch-store-sqlite/v1/header-aad";
const KEY_AAD_PREFIX: &[u8] = b"pubky-dispatch-store-sqlite/v1/key";
const VALUE_AAD_PREFIX: &[u8] = b"pubky-dispatch-store-sqlite/v1/value";

const CONTEXT_HEADER_KEY: &str = "pubky-dispatch-store-sqlite/v1/header-key";
const CONTEXT_VALUE_KEY: &str = "pubky-dispatch-store-sqlite/v1/value-key";
const CONTEXT_KEY_ENC: &str = "pubky-dispatch-store-sqlite/v1/key-enc";
const CONTEXT_KEY_MAC: &str = "pubky-dispatch-store-sqlite/v1/key-mac";
const CONTEXT_NS_KEY: &str = "pubky-dispatch-store-sqlite/v1/namespace-key";
const CONTEXT_LOCK_KEY: &str = "pubky-dispatch-store-sqlite/v1/lock-key";

/// A 32-byte master key supplied by the host from device-bound secure storage (Dispatch spec 3.1).
///
/// The key material is wiped on drop and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct StoreKey(Zeroizing<[u8; STORE_KEY_BYTES]>);

impl StoreKey {
    /// Wrap a 32-byte master key.
    pub fn from_bytes(bytes: [u8; STORE_KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the 32-byte master key so a host that called [`StoreKey::generate`] can persist it
    /// in device-bound secure storage (Keychain / Keystore).
    pub fn as_bytes(&self) -> &[u8; STORE_KEY_BYTES] {
        &self.0
    }

    /// Wrap a 32-byte master key from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStoreError::InvalidKeyLength`] if `bytes.len() != 32`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, SqliteStoreError> {
        let array: [u8; STORE_KEY_BYTES] = bytes
            .try_into()
            .map_err(|_| SqliteStoreError::InvalidKeyLength { len: bytes.len() })?;
        Ok(Self::from_bytes(array))
    }

    /// Generate a fresh random 32-byte key using OS randomness.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStoreError::RandomnessUnavailable`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, SqliteStoreError> {
        let mut bytes = [0u8; STORE_KEY_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| SqliteStoreError::RandomnessUnavailable)?;
        Ok(Self::from_bytes(bytes))
    }

    pub(crate) fn derive(&self) -> DerivedKeys {
        DerivedKeys {
            header: Zeroizing::new(blake3::derive_key(CONTEXT_HEADER_KEY, &*self.0)),
            value: Zeroizing::new(blake3::derive_key(CONTEXT_VALUE_KEY, &*self.0)),
            key_enc: Zeroizing::new(blake3::derive_key(CONTEXT_KEY_ENC, &*self.0)),
            key_mac: Zeroizing::new(blake3::derive_key(CONTEXT_KEY_MAC, &*self.0)),
            namespace: Zeroizing::new(blake3::derive_key(CONTEXT_NS_KEY, &*self.0)),
            lock: Zeroizing::new(blake3::derive_key(CONTEXT_LOCK_KEY, &*self.0)),
        }
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

pub(crate) struct DerivedKeys {
    header: Zeroizing<[u8; 32]>,
    value: Zeroizing<[u8; 32]>,
    key_enc: Zeroizing<[u8; 32]>,
    key_mac: Zeroizing<[u8; 32]>,
    namespace: Zeroizing<[u8; 32]>,
    lock: Zeroizing<[u8; 32]>,
}

impl DerivedKeys {
    /// Deterministic keyed digest of a namespace stored in SQLite instead of plaintext.
    pub(crate) fn namespace_id(&self, ns: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.namespace, ns.as_bytes()).as_bytes()
    }

    /// Deterministic keyed digest of `(ns, key)` used as the SQLite primary key column so exact
    /// lookups, puts, and deletes stay O(log N) without storing plaintext keys.
    pub(crate) fn key_id(&self, ns: &str, key: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.key_mac);
        let ns_len = u64::try_from(ns.len()).unwrap_or(u64::MAX);
        hasher.update(&ns_len.to_le_bytes());
        hasher.update(ns.as_bytes());
        hasher.update(key);
        *hasher.finalize().as_bytes()
    }

    /// Deterministic keyed lock filename for a namespace in `<dir>/locks/`.
    pub(crate) fn lock_filename(&self, ns: &str) -> String {
        let digest = blake3::keyed_hash(&self.lock, ns.as_bytes());
        format!("{}.lock", hex::encode(digest.as_bytes()))
    }

    /// Seal the database header sentinel for a newly created store.
    pub(crate) fn seal_header(&self) -> Result<Vec<u8>, SqliteStoreError> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| SqliteStoreError::RandomnessUnavailable)?;
        let cipher = XChaCha20Poly1305::new(self.header.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: HEADER_PLAINTEXT,
                    aad: HEADER_AAD,
                },
            )
            .map_err(|_| SqliteStoreError::WrongKeyOrCorrupt)?;
        let mut out = Vec::with_capacity(1 + NONCE_BYTES + ciphertext.len());
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Verify the stored database header sentinel under this key.
    pub(crate) fn verify_header(&self, blob: &[u8]) -> Result<(), SqliteStoreError> {
        let min_len = 1 + NONCE_BYTES + TAG_BYTES;
        if blob.len() < min_len || blob.first() != Some(&FORMAT_VERSION) {
            return Err(SqliteStoreError::WrongKeyOrCorrupt);
        }
        let Some((nonce, ciphertext)) = blob[1..].split_at_checked(NONCE_BYTES) else {
            return Err(SqliteStoreError::WrongKeyOrCorrupt);
        };
        let cipher = XChaCha20Poly1305::new(self.header.as_ref().into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: HEADER_AAD,
                },
            )
            .map_err(|_| SqliteStoreError::WrongKeyOrCorrupt)?;
        if plaintext.as_slice() == HEADER_PLAINTEXT {
            Ok(())
        } else {
            Err(SqliteStoreError::WrongKeyOrCorrupt)
        }
    }

    /// Encrypt one entry key, binding `(ns_id, key_id)` in AAD.
    pub(crate) fn seal_key(
        &self,
        ns_id: &[u8; 32],
        key_id: &[u8; 32],
        key: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce)
            .map_err(|_| StoreError::Other("encryption randomness unavailable".into()))?;
        let aad = key_aad(ns_id, key_id);
        let cipher = XChaCha20Poly1305::new(self.key_enc.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: key,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::Other("key encryption failed".into()))?;
        let mut out = Vec::with_capacity(1 + NONCE_BYTES + ciphertext.len());
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Authenticate and decrypt one entry key, verifying its keyed digest matches `key_id`.
    pub(crate) fn open_key(
        &self,
        ns: &str,
        ns_id: &[u8; 32],
        key_id: &[u8; 32],
        blob: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let min_len = 1 + NONCE_BYTES + TAG_BYTES;
        let max_len = u64::try_from(min_len)
            .ok()
            .and_then(|base| base.checked_add(MAX_BATCH_BYTES));
        let blob_len = u64::try_from(blob.len()).unwrap_or(u64::MAX);
        if blob.len() < min_len
            || max_len.is_some_and(|cap| blob_len > cap)
            || blob.first() != Some(&FORMAT_VERSION)
        {
            return Err(StoreError::Corrupt);
        }
        let Some((nonce, ciphertext)) = blob[1..].split_at_checked(NONCE_BYTES) else {
            return Err(StoreError::Corrupt);
        };
        let aad = key_aad(ns_id, key_id);
        let cipher = XChaCha20Poly1305::new(self.key_enc.as_ref().into());
        let plain_key = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::Corrupt)?;
        if u64::try_from(plain_key.len()).unwrap_or(u64::MAX) > MAX_BATCH_BYTES {
            return Err(StoreError::Corrupt);
        }
        if self.key_id(ns, &plain_key) != *key_id {
            return Err(StoreError::Corrupt);
        }
        Ok(plain_key)
    }

    /// Encrypt one entry value, binding `(ns, key)` in AAD so ciphertext cannot be transplanted.
    pub(crate) fn seal_value(
        &self,
        ns: &str,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let size = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
        if size > MAX_VALUE_BYTES {
            return Err(StoreError::TooLarge {
                size,
                cap: MAX_VALUE_BYTES,
            });
        }
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce)
            .map_err(|_| StoreError::Other("encryption randomness unavailable".into()))?;
        let aad = value_aad(ns, key);
        let cipher = XChaCha20Poly1305::new(self.value.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::Other("value encryption failed".into()))?;
        let mut out = Vec::with_capacity(1 + NONCE_BYTES + ciphertext.len());
        out.push(FORMAT_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Authenticate and decrypt one entry value for `(ns, key)`, enforcing [`MAX_VALUE_BYTES`].
    pub(crate) fn open_value(
        &self,
        ns: &str,
        key: &[u8],
        blob: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let min_len = 1 + NONCE_BYTES + TAG_BYTES;
        let max_len = u64::try_from(min_len)
            .ok()
            .and_then(|base| base.checked_add(MAX_VALUE_BYTES));
        let blob_len = u64::try_from(blob.len()).unwrap_or(u64::MAX);
        if blob.len() < min_len
            || max_len.is_some_and(|cap| blob_len > cap)
            || blob.first() != Some(&FORMAT_VERSION)
        {
            return Err(StoreError::Corrupt);
        }
        let Some((nonce, ciphertext)) = blob[1..].split_at_checked(NONCE_BYTES) else {
            return Err(StoreError::Corrupt);
        };
        let aad = value_aad(ns, key);
        let cipher = XChaCha20Poly1305::new(self.value.as_ref().into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::Corrupt)?;
        if u64::try_from(plaintext.len()).unwrap_or(u64::MAX) > MAX_VALUE_BYTES {
            return Err(StoreError::Corrupt);
        }
        Ok(plaintext)
    }
}

fn key_aad(ns_id: &[u8; 32], key_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KEY_AAD_PREFIX.len() + 64);
    aad.extend_from_slice(KEY_AAD_PREFIX);
    aad.extend_from_slice(ns_id);
    aad.extend_from_slice(key_id);
    aad
}

fn value_aad(ns: &str, key: &[u8]) -> Vec<u8> {
    let ns_len = u64::try_from(ns.len()).unwrap_or(u64::MAX);
    let key_len = u64::try_from(key.len()).unwrap_or(u64::MAX);
    let mut aad = Vec::with_capacity(VALUE_AAD_PREFIX.len() + 16 + ns.len() + key.len());
    aad.extend_from_slice(VALUE_AAD_PREFIX);
    aad.extend_from_slice(&ns_len.to_le_bytes());
    aad.extend_from_slice(ns.as_bytes());
    aad.extend_from_slice(&key_len.to_le_bytes());
    aad.extend_from_slice(key);
    aad
}
