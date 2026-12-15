//! Optional encrypted SQLite implementation of [`StateStore`] for Pubky Dispatch hosts
//! (Dispatch spec 3.1).
//!
//! Each entry value is sealed with XChaCha20-Poly1305 using a fresh 24-byte random nonce and
//! associated data binding the format version, namespace, and key. Namespace identifiers are
//! stored in SQLite and lock filenames as keyed BLAKE3 digests rather than plaintext. Commits run
//! in single `BEGIN IMMEDIATE` transactions with `PRAGMA journal_mode = WAL`,
//! `PRAGMA synchronous = FULL`, `PRAGMA secure_delete = ON`, and `PRAGMA temp_store = MEMORY`.
//! Exclusive namespace ownership uses OS file locks in `<dir>/locks/` without ever replacing live
//! lock inodes.
//!
//! # Host responsibilities
//!
//! - Keep the 32-byte [`StoreKey`] in device-bound, non-backed-up secure storage (for example
//!   iOS Keychain with `ThisDeviceOnly` or Android Keystore).
//! - Exclude the store directory from device and cloud backups (for example
//!   `NSURLIsExcludedFromBackupKey` on iOS or `noBackupFilesDir` / `android:allowBackup="false"`
//!   on Android).

mod crypto;
mod error;
mod locks;

use std::collections::BTreeSet;
use std::fmt;
use std::fs::DirBuilder;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pubky_dispatch_client::store::{
    AcquireOutcome, CommitOutcome, KeyValue, MAX_BATCH_BYTES, MAX_VALUE_BYTES, StateStore,
    StoreError, StoreOwner, Write, WriteBatch, check_owned_batch,
};
use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, params};

use crate::crypto::DerivedKeys;
use crate::locks::{BlockingLockGuard, LockTable};

pub use crate::crypto::{STORE_KEY_BYTES, StoreKey};
pub use crate::error::SqliteStoreError;

const DB_FILENAME: &str = "store.sqlite";
const LOCKS_DIRNAME: &str = "locks";
const INIT_LOCK_FILENAME: &str = "init.lock";
const META_HEADER_KEY: &str = "header";
const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS meta (\
    k TEXT PRIMARY KEY,\
    v BLOB NOT NULL\
);\
CREATE TABLE IF NOT EXISTS entries (\
    ns BLOB NOT NULL,\
    k BLOB NOT NULL,\
    v BLOB NOT NULL,\
    PRIMARY KEY (ns, k)\
) WITHOUT ROWID;";

/// Configuration for [`SqliteStore::open_with_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SqliteStoreConfig {
    /// How long SQLite waits when another connection holds a write lock (default 5 seconds).
    pub busy_timeout: Duration,
    /// Whether to run a best-effort `PRAGMA wal_checkpoint(TRUNCATE)` after a commit containing
    /// `Delete` or `DeletePrefix` so deleted ciphertext is scrubbed from the WAL promptly
    /// (default `true`).
    pub checkpoint_on_delete: bool,
}

impl Default for SqliteStoreConfig {
    fn default() -> Self {
        Self {
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
            checkpoint_on_delete: true,
        }
    }
}

/// Encrypted, crash-durable, cross-process-locked SQLite [`StateStore`] (Dispatch spec 3.1).
pub struct SqliteStore {
    dir: PathBuf,
    db_path: PathBuf,
    keys: DerivedKeys,
    locks: Arc<LockTable>,
    config: SqliteStoreConfig,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStore")
            .field("dir", &self.dir)
            .finish()
    }
}

impl SqliteStore {
    /// Open or create an encrypted SQLite store in `dir` protected by `key`.
    ///
    /// On first creation this initializes the SQLite database in WAL mode with
    /// `synchronous = FULL`, `secure_delete = ON`, and writes an authenticated key-check header.
    /// On subsequent opens it verifies `key` against that header before returning.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStoreError::WrongKeyOrCorrupt`] if an existing store does not match `key`
    /// or its header is corrupt, or I/O / SQLite errors if the store cannot be opened.
    pub fn open(dir: impl AsRef<Path>, key: StoreKey) -> Result<Self, SqliteStoreError> {
        Self::open_with_config(dir, key, SqliteStoreConfig::default())
    }

    /// Open or create an encrypted SQLite store in `dir` with explicit `config`.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStoreError::WrongKeyOrCorrupt`] if an existing store does not match `key`
    /// or its header is corrupt, or I/O / SQLite errors if the store cannot be opened.
    pub fn open_with_config(
        dir: impl AsRef<Path>,
        key: StoreKey,
        config: SqliteStoreConfig,
    ) -> Result<Self, SqliteStoreError> {
        let dir = dir.as_ref().to_path_buf();
        let locks_dir = dir.join(LOCKS_DIRNAME);
        create_private_dir(&dir)?;
        create_private_dir(&locks_dir)?;

        let _init_guard = BlockingLockGuard::lock(&locks_dir.join(INIT_LOCK_FILENAME))?;

        let keys = key.derive();
        let db_path = dir.join(DB_FILENAME);
        let mut conn = open_connection(&db_path, config.busy_timeout)
            .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;

        // Enforce private permissions on the SQLite database file on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&db_path) {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(&db_path, perms);
            }
        }

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(SqliteStoreError::Sqlite(format!(
                "expected WAL journal mode, got {journal_mode}"
            )));
        }

        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;

        let existing_header: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM meta WHERE k = ?1",
                params![META_HEADER_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;

        if let Some(blob) = existing_header {
            keys.verify_header(&blob)?;
        } else {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;
            let existing_header: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT v FROM meta WHERE k = ?1",
                    params![META_HEADER_KEY],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;
            match existing_header {
                Some(blob) => {
                    keys.verify_header(&blob)?;
                }
                None => {
                    // Reject an existing entries table without a header sentinel.
                    let has_entries: bool = tx
                        .query_row("SELECT EXISTS(SELECT 1 FROM entries LIMIT 1)", [], |row| {
                            row.get(0)
                        })
                        .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;
                    if has_entries {
                        return Err(SqliteStoreError::WrongKeyOrCorrupt);
                    }
                    let header = keys.seal_header()?;
                    tx.execute(
                        "INSERT INTO meta (k, v) VALUES (?1, ?2)",
                        params![META_HEADER_KEY, header],
                    )
                    .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;
                    tx.commit()
                        .map_err(|e| SqliteStoreError::Sqlite(sanitize_sqlite_error(&e)))?;
                }
            }
        }

        Ok(Self {
            dir,
            db_path,
            keys,
            locks: Arc::new(LockTable::new(locks_dir)),
            config,
        })
    }

    /// Directory containing this store's SQLite database and lock files.
    pub fn directory(&self) -> &Path {
        &self.dir
    }

    fn connect(&self) -> Result<Connection, StoreError> {
        open_connection(&self.db_path, self.config.busy_timeout).map_err(map_pre_commit_error)
    }

    fn apply_batch(&self, batch: WriteBatch) -> Result<(), StoreError> {
        // Prepare encrypted values before starting the write transaction so a size or
        // encryption error never touches SQLite.
        enum PreparedWrite {
            Put {
                ns_id: [u8; 32],
                key: Vec<u8>,
                sealed: Vec<u8>,
            },
            Delete {
                ns_id: [u8; 32],
                key: Vec<u8>,
            },
            DeletePrefix {
                ns_id: [u8; 32],
                prefix: Vec<u8>,
                upper: Option<Vec<u8>>,
            },
        }

        let mut has_delete = false;
        let mut prepared = Vec::with_capacity(batch.writes().len());
        for write in batch.into_writes() {
            match write {
                Write::Put { ns, key, value } => {
                    let ns_id = self.keys.namespace_id(&ns);
                    let sealed = self.keys.seal_value(&ns, &key, &value)?;
                    prepared.push(PreparedWrite::Put { ns_id, key, sealed });
                }
                Write::Delete { ns, key } => {
                    has_delete = true;
                    let ns_id = self.keys.namespace_id(&ns);
                    prepared.push(PreparedWrite::Delete { ns_id, key });
                }
                Write::DeletePrefix { ns, prefix } => {
                    has_delete = true;
                    let ns_id = self.keys.namespace_id(&ns);
                    let upper = prefix_upper_bound(&prefix);
                    prepared.push(PreparedWrite::DeletePrefix {
                        ns_id,
                        prefix,
                        upper,
                    });
                }
            }
        }

        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_pre_commit_error)?;

        for write in prepared {
            match write {
                PreparedWrite::Put { ns_id, key, sealed } => {
                    tx.execute(
                        "INSERT OR REPLACE INTO entries (ns, k, v) VALUES (?1, ?2, ?3)",
                        params![ns_id.as_slice(), key, sealed],
                    )
                    .map_err(map_pre_commit_error)?;
                }
                PreparedWrite::Delete { ns_id, key } => {
                    tx.execute(
                        "DELETE FROM entries WHERE ns = ?1 AND k = ?2",
                        params![ns_id.as_slice(), key],
                    )
                    .map_err(map_pre_commit_error)?;
                }
                PreparedWrite::DeletePrefix {
                    ns_id,
                    prefix,
                    upper,
                } => {
                    if prefix.is_empty() {
                        tx.execute(
                            "DELETE FROM entries WHERE ns = ?1",
                            params![ns_id.as_slice()],
                        )
                        .map_err(map_pre_commit_error)?;
                    } else if let Some(upper) = upper {
                        tx.execute(
                            "DELETE FROM entries WHERE ns = ?1 AND k >= ?2 AND k < ?3",
                            params![ns_id.as_slice(), prefix, upper],
                        )
                        .map_err(map_pre_commit_error)?;
                    } else {
                        tx.execute(
                            "DELETE FROM entries WHERE ns = ?1 AND k >= ?2",
                            params![ns_id.as_slice(), prefix],
                        )
                        .map_err(map_pre_commit_error)?;
                    }
                }
            }
        }

        // Once commit is invoked, a failure may or may not have persisted (Guarantee 1).
        tx.commit().map_err(|_| StoreError::Unknown)?;

        if has_delete && self.config.checkpoint_on_delete {
            // Best-effort WAL truncate so deleted ciphertext leaves the WAL promptly without
            // failing an already durable commit if a concurrent reader holds an older snapshot.
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }

        Ok(())
    }
}

impl StateStore for SqliteStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.connect()?;
        let ns_id = self.keys.namespace_id(ns);
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM entries WHERE ns = ?1 AND k = ?2",
                params![ns_id.as_slice(), key],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_pre_commit_error)?;
        blob.map(|sealed| self.keys.open_value(ns, key, &sealed))
            .transpose()
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<KeyValue>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.connect()?;
        let ns_id = self.keys.namespace_id(ns);
        let upper = prefix_upper_bound(prefix);
        let limit_i64 = i64::from(limit);

        let mut rows_out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        match (prefix.is_empty(), upper, after) {
            (true, _, None) => {
                let mut stmt = conn
                    .prepare("SELECT k, v FROM entries WHERE ns = ?1 ORDER BY k ASC LIMIT ?2")
                    .map_err(map_pre_commit_error)?;
                let iter = stmt
                    .query_map(params![ns_id.as_slice(), limit_i64], read_kv_row)
                    .map_err(map_pre_commit_error)?;
                for row in iter {
                    rows_out.push(row.map_err(map_pre_commit_error)?);
                }
            }
            (true, _, Some(after)) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT k, v FROM entries WHERE ns = ?1 AND k > ?2 ORDER BY k ASC LIMIT ?3",
                    )
                    .map_err(map_pre_commit_error)?;
                let iter = stmt
                    .query_map(params![ns_id.as_slice(), after, limit_i64], read_kv_row)
                    .map_err(map_pre_commit_error)?;
                for row in iter {
                    rows_out.push(row.map_err(map_pre_commit_error)?);
                }
            }
            (false, Some(upper), None) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT k, v FROM entries WHERE ns = ?1 AND k >= ?2 AND k < ?3 \
                         ORDER BY k ASC LIMIT ?4",
                    )
                    .map_err(map_pre_commit_error)?;
                let iter = stmt
                    .query_map(
                        params![ns_id.as_slice(), prefix, upper, limit_i64],
                        read_kv_row,
                    )
                    .map_err(map_pre_commit_error)?;
                for row in iter {
                    rows_out.push(row.map_err(map_pre_commit_error)?);
                }
            }
            (false, Some(upper), Some(after)) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT k, v FROM entries WHERE ns = ?1 AND k >= ?2 AND k < ?3 AND k > ?4 \
                         ORDER BY k ASC LIMIT ?5",
                    )
                    .map_err(map_pre_commit_error)?;
                let iter = stmt
                    .query_map(
                        params![ns_id.as_slice(), prefix, upper, after, limit_i64],
                        read_kv_row,
                    )
                    .map_err(map_pre_commit_error)?;
                for row in iter {
                    rows_out.push(row.map_err(map_pre_commit_error)?);
                }
            }
            (false, None, None) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT k, v FROM entries WHERE ns = ?1 AND k >= ?2 \
                         ORDER BY k ASC LIMIT ?3",
                    )
                    .map_err(map_pre_commit_error)?;
                let iter = stmt
                    .query_map(params![ns_id.as_slice(), prefix, limit_i64], read_kv_row)
                    .map_err(map_pre_commit_error)?;
                for row in iter {
                    rows_out.push(row.map_err(map_pre_commit_error)?);
                }
            }
            (false, None, Some(after)) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT k, v FROM entries WHERE ns = ?1 AND k >= ?2 AND k > ?3 \
                         ORDER BY k ASC LIMIT ?4",
                    )
                    .map_err(map_pre_commit_error)?;
                let iter = stmt
                    .query_map(
                        params![ns_id.as_slice(), prefix, after, limit_i64],
                        read_kv_row,
                    )
                    .map_err(map_pre_commit_error)?;
                for row in iter {
                    rows_out.push(row.map_err(map_pre_commit_error)?);
                }
            }
        }

        let mut decrypted = Vec::with_capacity(rows_out.len());
        for (key, sealed) in rows_out {
            let value = self.keys.open_value(ns, &key, &sealed)?;
            decrypted.push((key, value));
        }
        Ok(decrypted)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        check_unowned_batch(&batch)?;
        if batch.is_empty() {
            return Ok(());
        }
        let unique: BTreeSet<&str> = batch.writes().iter().map(Write::ns).collect();
        let namespaces: Vec<(String, String)> = unique
            .into_iter()
            .map(|ns| (ns.to_owned(), self.keys.lock_filename(ns)))
            .collect();
        let _guards = self.locks.lock_unowned(&namespaces)?;
        self.apply_batch(batch)
    }

    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
        let lock_filename = self.keys.lock_filename(ns);
        self.locks.acquire(ns, &lock_filename, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: StoreOwner,
        batch: WriteBatch,
    ) -> Result<CommitOutcome, StoreError> {
        check_owned_batch(ns, &batch)?;
        let Some(lease) = self.locks.hold_owner(ns, owner) else {
            return Ok(CommitOutcome::NotOwner);
        };
        if !batch.is_empty() {
            self.apply_batch(batch)?;
        }
        // Keep the OS lock alive until after the transaction commits.
        drop(lease);
        Ok(CommitOutcome::Applied)
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn open_connection(db_path: &Path, busy_timeout: Duration) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(busy_timeout)?;
    conn.execute_batch(
        "PRAGMA synchronous = FULL;\
         PRAGMA secure_delete = ON;\
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}

fn read_kv_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(Vec<u8>, Vec<u8>)> {
    Ok((row.get(0)?, row.get(1)?))
}

/// Exclusive upper bound for byte-prefix range scans (`prefix <= k < upper`).
///
/// Returns `None` for an empty prefix or a prefix consisting solely of `0xFF` bytes.
fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let pos = prefix.iter().rposition(|&b| b < u8::MAX)?;
    let mut upper = prefix[..=pos].to_vec();
    if let Some(last) = upper.last_mut() {
        *last = last.saturating_add(1);
    }
    Some(upper)
}

fn check_unowned_batch(batch: &WriteBatch) -> Result<(), StoreError> {
    if batch.size() > MAX_BATCH_BYTES {
        return Err(StoreError::TooLarge {
            size: batch.size(),
            cap: MAX_BATCH_BYTES,
        });
    }
    for write in batch.writes() {
        if let Write::Put { value, .. } = write {
            let size = u64::try_from(value.len()).unwrap_or(u64::MAX);
            if size > MAX_VALUE_BYTES {
                return Err(StoreError::TooLarge {
                    size,
                    cap: MAX_VALUE_BYTES,
                });
            }
        }
    }
    Ok(())
}

fn map_pre_commit_error(err: rusqlite::Error) -> StoreError {
    match err {
        rusqlite::Error::SqliteFailure(inner, _) => match inner.code {
            ErrorCode::DiskFull => StoreError::Full,
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => StoreError::Corrupt,
            _ => StoreError::Unavailable,
        },
        _ => StoreError::Unavailable,
    }
}

fn sanitize_sqlite_error(err: &rusqlite::Error) -> String {
    match err {
        rusqlite::Error::SqliteFailure(inner, _) => {
            format!("code {:?} (extended {})", inner.code, inner.extended_code)
        }
        other => format!("{other}"),
    }
}
