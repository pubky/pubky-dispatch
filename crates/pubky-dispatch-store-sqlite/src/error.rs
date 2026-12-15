//! Error types for opening and configuring [`crate::SqliteStore`].

use thiserror::Error;

/// Errors returned while opening or initializing a [`crate::SqliteStore`].
///
/// Errors never include key bytes or stored values (Dispatch spec 3.1).
#[derive(Debug, Error)]
pub enum SqliteStoreError {
    /// The supplied key slice was not 32 bytes.
    #[error("store key must be 32 bytes, got {len}")]
    InvalidKeyLength {
        /// The length of the rejected slice.
        len: usize,
    },
    /// The store header failed authentication under the supplied key or is malformed.
    #[error("store key does not match the database or header is corrupt")]
    WrongKeyOrCorrupt,
    /// No initialized store database exists at the requested path.
    #[error("store database was not found")]
    NotFound,
    /// The store initialization lock or SQLite database was busy within the configured timeout.
    #[error("store is busy")]
    Busy,
    /// Randomness needed to generate a key or nonce was unavailable.
    #[error("operating system randomness is unavailable")]
    RandomnessUnavailable,
    /// Filesystem I/O failed while preparing the store directory or lock files.
    #[error("store filesystem I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// SQLite returned an error while initializing or verifying the database.
    #[error("sqlite initialization failed: {0}")]
    Sqlite(String),
}
