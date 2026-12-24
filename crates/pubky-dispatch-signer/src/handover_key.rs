//! The one-time key a hand-over is sealed to, on the new signer's install (Dispatch spec 12.8;
//! Dispatch wire 3.9, 3.12).
//!
//! The app that takes an identity over makes the key pair with [`new_handover_key`] before it
//! makes its app request, and names the public key there as `handover_key`. The old signer
//! seals the identity to that key alone, so a copy of the app's own keys, as a backup of the
//! app holds them, doesn't open a hand-over.
//!
//! The host keeps the secret through a [`HandoverKeyVault`], in storage of this device only: an
//! iOS keychain item of a class ending in `ThisDeviceOnly`, or on Android a file excluded from
//! backups, encrypted under a Keystore key. It never goes into the app's backup, a log or an
//! export. An install restored from a backup therefore has no key, and starts again with a new
//! request.
//!
//! [`crate::Signer::receive_hand_over`] and [`crate::Signer::resume_take_over`] read it, and
//! delete it once the identity key is in its own vault, or the take-over was refused or
//! cancelled.

use pubky_dispatch_core::keys::HandoverKey;

use crate::key::{KeyError, VaultError};

/// Where the host keeps the one-time key of a take-over: storage of this device only, apart
/// from the identity key's and the app's, and never in a backup. One take-over has one vault.
///
/// The calls are synchronous, as [`crate::SecretVault`]'s are.
pub trait HandoverKeyVault: Send + Sync {
    /// The key the vault holds, or `None` when it holds none.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault can't be read, for example while the device is locked.
    fn load(&self) -> Result<Option<HandoverKey>, VaultError>;

    /// Store `key` in place of any the vault holds. After it returns, `load` returns this key,
    /// also after a crash or a power loss.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault can't be written. It may then hold the earlier key, `key`
    /// or none: the caller starts again with another new key.
    fn replace(&self, key: &HandoverKey) -> Result<(), VaultError>;

    /// Delete every copy the host keeps of `expected` if the vault holds that key. An empty
    /// vault or a different key makes this a successful no-op.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault cannot check or delete the key.
    fn delete(&self, expected: &HandoverKey) -> Result<(), VaultError>;
}

/// Start a take-over: make a fresh one-time key, keep it in `vault` in place of any it holds,
/// and return its public key, for the `handover_key` of the app request the old signer is shown
/// (Dispatch wire 3.9). A request made with an earlier key can no longer be answered.
///
/// While the store holds a take-over that can still end, finish it first
/// ([`crate::Signer::resume_take_over`]): its hand-over opens only with the key it was sealed
/// to.
///
/// # Errors
///
/// [`KeyError::Crypto`] when the generator fails, [`KeyError::Missing`] or
/// [`KeyError::Mismatch`] when the vault doesn't return the key stored, or the vault's error.
pub fn new_handover_key(vault: &dyn HandoverKeyVault) -> Result<[u8; 32], KeyError> {
    let key = HandoverKey::generate().map_err(|e| KeyError::Crypto(e.to_string()))?;
    vault.replace(&key)?;
    // Read back, so a vault that loses writes is found before the request is shown.
    let held = vault.load()?.ok_or(KeyError::Missing)?;
    if held.secret() != key.secret() {
        return Err(KeyError::Mismatch);
    }
    Ok(key.public())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A vault in process memory, for tests, which can fail and can lose its writes.
    #[derive(Default)]
    pub(crate) struct MemoryHandoverVault {
        held: Mutex<Option<HandoverKey>>,
        failing: bool,
        forgetful: bool,
    }

    impl MemoryHandoverVault {
        pub(crate) fn holding(key: &HandoverKey) -> Self {
            Self {
                held: Mutex::new(Some(key.clone())),
                ..Self::default()
            }
        }

        pub(crate) fn failing() -> Self {
            Self {
                failing: true,
                ..Self::default()
            }
        }

        fn open(&self) -> Result<std::sync::MutexGuard<'_, Option<HandoverKey>>, VaultError> {
            if self.failing {
                return Err(VaultError("locked".into()));
            }
            Ok(self.held.lock().unwrap())
        }
    }

    impl HandoverKeyVault for MemoryHandoverVault {
        fn load(&self) -> Result<Option<HandoverKey>, VaultError> {
            Ok(self.open()?.clone())
        }
        fn replace(&self, key: &HandoverKey) -> Result<(), VaultError> {
            let mut held = self.open()?;
            if !self.forgetful {
                *held = Some(key.clone());
            }
            Ok(())
        }
        fn delete(&self, expected: &HandoverKey) -> Result<(), VaultError> {
            let mut held = self.open()?;
            if held
                .as_ref()
                .is_some_and(|k| k.secret() == expected.secret())
            {
                *held = None;
            }
            Ok(())
        }
    }

    #[test]
    fn test_handover_key_start_replaces_the_earlier_key() {
        let vault = MemoryHandoverVault::default();
        let first = new_handover_key(&vault).unwrap();
        let earlier = vault.load().unwrap().unwrap();
        assert_eq!(earlier.public(), first);
        let second = new_handover_key(&vault).unwrap();
        assert_ne!(first, second);
        assert_eq!(vault.load().unwrap().unwrap().public(), second);
        // Deleting the earlier key leaves the one a later start stored.
        vault.delete(&earlier).unwrap();
        assert_eq!(vault.load().unwrap().unwrap().public(), second);
    }

    #[test]
    fn test_handover_key_start_reports_a_vault_that_keeps_nothing() {
        assert!(matches!(
            new_handover_key(&MemoryHandoverVault::failing()),
            Err(KeyError::Vault(_))
        ));
        let empty = MemoryHandoverVault {
            forgetful: true,
            ..Default::default()
        };
        assert_eq!(new_handover_key(&empty), Err(KeyError::Missing));
        let stale = MemoryHandoverVault {
            forgetful: true,
            ..MemoryHandoverVault::holding(&HandoverKey::from_secret([5; 32]))
        };
        assert_eq!(new_handover_key(&stale), Err(KeyError::Mismatch));
    }
}
