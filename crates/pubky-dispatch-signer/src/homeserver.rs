//! The identity's own Homeserver, as the signer reads and writes it (Dispatch spec 4.1).
//!
//! The signer writes two files there, which only it writes and no app's grant covers (Dispatch
//! spec 3.4): `identity.json` (Dispatch wire 3.3), public, and the signer's backup (Dispatch wire
//! 3.13), under `/priv`, which the Homeserver serves only to the identity's sessions whose
//! capabilities cover it. It also deletes a removed app's record, which the app wrote under
//! its own grant (Dispatch spec 12.2 step 4), and, when the account is erased, `identity.json`
//! and every app record it knows of (Dispatch spec 12.7 step 5).
//!
//! The host implements [`Homeserver`] on its Pubky client, with a session of the identity's
//! whose capabilities cover, for read and write, `/pub/pubky-dispatch/v1/` and
//! `/priv/pubky-dispatch/v1/signer-backup.json`: without the second, every backup read and
//! write fails, and so every delivery stops (Dispatch wire 3.13). How it signs in, and the
//! request deadlines, are the host's.

use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::transport::BoxFuture;

/// The identity's Homeserver, through the host's Pubky session for the identity.
///
/// Object-safe; the signer holds an `Arc<dyn Homeserver>`. Paths are absolute, such as
/// `/pub/pubky-dispatch/v1/identity.json` and `/priv/pubky-dispatch/v1/signer-backup.json`.
///
/// The host keeps the order of the writes to one file: a `put` or `delete` starts only once the
/// earlier one to that path has ended, one whose call timed out or was dropped included. A late
/// one could replace a newer `identity.json` or signer backup.
pub trait Homeserver: Send + Sync {
    /// The bytes of the identity's file at `path`, `None` when there is no such file. A `/priv`
    /// path is read with the host's session for the identity, whose capabilities cover it.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when the Homeserver can't be read now.
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>>;

    /// Write `bytes` as the identity's file at `path`, replacing what is there. `Ok` means the
    /// Homeserver took the write.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when the write failed or may not have arrived; the signer writes
    /// the same bytes again.
    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>>;

    /// Delete the identity's file at `path`. `Ok` also when there is no such file.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when the deletion failed or may not have arrived; the signer
    /// deletes again.
    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>>;
}
