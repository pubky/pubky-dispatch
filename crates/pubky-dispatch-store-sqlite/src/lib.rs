//! Optional encrypted SQLite implementation of [`StateStore`] for Pubky Dispatch hosts
//! (Dispatch spec 3.1).
//!
//! Every entry's **key** and **value** are encrypted at rest with XChaCha20-Poly1305 using fresh
//! 24-byte random nonces and domain-separated BLAKE3 subkeys. Namespace identifiers, SQLite
//! lookup keys, and lock filenames are stored as keyed BLAKE3 digests rather than plaintext, so
//! no plaintext namespaces, keys (such as peer or deny-list entries with empty values), or values
//! appear on disk.
//!
//! Commits run in single `BEGIN IMMEDIATE` transactions with `PRAGMA journal_mode = WAL`,
//! `PRAGMA synchronous = FULL`, `PRAGMA fullfsync = ON`, `PRAGMA checkpoint_fullfsync = ON`,
//! `PRAGMA secure_delete = ON`, and `PRAGMA temp_store = MEMORY`. Exclusive namespace ownership
//! uses OS file locks in `<dir>/locks/` without ever replacing live lock inodes.
//!
//! # Scan cost
//!
//! Use this store for small namespaces. The index holds digests, so each page of a prefix scan
//! must open all keys in the namespace. This exceeds the cost required by [`StateStore::scan`].
//! Point lookups use the index directly.
//!
//! # Host responsibilities
//!
//! - Keep the 32-byte [`StoreKey`] in device-bound, non-backed-up secure storage (for example
//!   iOS Keychain with `ThisDeviceOnly` or Android Keystore).
//! - Exclude the store directory from device and cloud backups (for example
//!   `NSURLIsExcludedFromBackupKey` on iOS or `noBackupFilesDir` / `android:allowBackup="false"`
//!   on Android).
//! - **iOS App Group containers (`0xdead10cc`):** drop all active `StoreLease` /
//!   `OwnedStoreHandle` instances (shut down open signers and clients) before app suspension so
//!   iOS does not terminate the process for holding file locks inside a shared container while
//!   suspended.
//! - **iOS static libraries:** bundling `libsqlite3-sys` into a static library linked alongside
//!   Apple's system `libsqlite3` can cause symbol collisions unless SQLite C symbols are hidden
//!   in the static archive.

mod crypto;
mod error;
mod locks;

use std::collections::{BTreeSet, BinaryHeap};
use std::fmt;
use std::fs::DirBuilder;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pubky_dispatch_client::store::{
    AcquireOutcome, CommitOutcome, KeyValue, MAX_BATCH_BYTES, MAX_VALUE_BYTES, StateStore,
    StoreError, StoreOwner, Write, WriteBatch, check_owned_batch,
};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::crypto::DerivedKeys;
use crate::locks::{BoundedLockGuard, LockTable};

pub use crate::crypto::{STORE_KEY_BYTES, StoreKey};
pub use crate::error::SqliteStoreError;

const DB_FILENAME: &str = "store.sqlite";
const LOCKS_DIRNAME: &str = "locks";
const INIT_LOCK_FILENAME: &str = "init.lock";
const META_HEADER_KEY: &str = "header";
const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

const SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS meta (\
    k TEXT PRIMARY KEY,\
    v BLOB NOT NULL\
);\
CREATE TABLE IF NOT EXISTS entry_keys (\
    ns BLOB NOT NULL,\
    kid BLOB NOT NULL,\
    k_enc BLOB NOT NULL,\
    PRIMARY KEY (ns, kid)\
) WITHOUT ROWID;\
CREATE TABLE IF NOT EXISTS entry_values (\
    ns BLOB NOT NULL,\
    kid BLOB NOT NULL,\
    v_enc BLOB NOT NULL,\
    PRIMARY KEY (ns, kid)\
) WITHOUT ROWID;";

/// Configuration for [`SqliteStore::open_with_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SqliteStoreConfig {
    /// How long SQLite waits when another connection holds a write lock (default 5 seconds).
    pub busy_timeout: Duration,
    /// Maximum wait for short-lived store initialization and unowned-commit serialization locks
    /// before failing with [`StoreError::Unavailable`] (default 5 seconds).
    pub lock_timeout: Duration,
    /// Whether to run a tracked `PRAGMA wal_checkpoint(TRUNCATE)` after mutations (deletes and
    /// overwrites) so superseded ciphertext is scrubbed from the WAL promptly, retrying on later
    /// commits if a concurrent reader holds a snapshot (default `true`).
    pub checkpoint_on_mutation: bool,
}

impl Default for SqliteStoreConfig {
    fn default() -> Self {
        Self {
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            checkpoint_on_mutation: true,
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
    needs_checkpoint: AtomicBool,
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
    /// `synchronous = FULL`, `fullfsync = ON`, `checkpoint_fullfsync = ON`,
    /// `secure_delete = ON`, and writes an authenticated key-check header. On subsequent opens it
    /// verifies `key` against that header before returning.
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
        let dir = dir.as_ref();
        create_private_dir(dir)?;
        let dir = std::fs::canonicalize(dir)?;
        let locks_dir = dir.join(LOCKS_DIRNAME);
        create_private_dir(&locks_dir)?;

        let _init_guard = BoundedLockGuard::lock_timeout(
            &locks_dir.join(INIT_LOCK_FILENAME),
            config.lock_timeout,
        )
        .map_err(map_open_lock_error)?;

        let keys = key.derive();
        let db_path = dir.join(DB_FILENAME);
        let mut conn =
            open_connection(&db_path, config.busy_timeout).map_err(map_open_sqlite_error)?;

        // Enforce private permissions on the SQLite database file on Unix.
        #[cfg(unix)]
        set_unix_mode(&db_path, 0o600)?;

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .map_err(map_open_sqlite_error)?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(SqliteStoreError::Sqlite(format!(
                "expected WAL journal mode, got {journal_mode}"
            )));
        }

        conn.execute_batch(SCHEMA_SQL)
            .map_err(map_open_sqlite_error)?;

        let existing_header: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM meta WHERE k = ?1",
                params![META_HEADER_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_open_sqlite_error)?;

        if let Some(blob) = existing_header {
            keys.verify_header(&blob)?;
        } else {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_open_sqlite_error)?;
            let existing_header: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT v FROM meta WHERE k = ?1",
                    params![META_HEADER_KEY],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_open_sqlite_error)?;
            match existing_header {
                Some(blob) => {
                    keys.verify_header(&blob)?;
                }
                None => {
                    let has_entries: bool = tx
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM entry_keys LIMIT 1) \
                             OR EXISTS(SELECT 1 FROM entry_values LIMIT 1)",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(map_open_sqlite_error)?;
                    if has_entries {
                        return Err(SqliteStoreError::WrongKeyOrCorrupt);
                    }
                    let header = keys.seal_header()?;
                    tx.execute(
                        "INSERT INTO meta (k, v) VALUES (?1, ?2)",
                        params![META_HEADER_KEY, header],
                    )
                    .map_err(map_open_sqlite_error)?;
                    tx.commit().map_err(map_open_sqlite_error)?;
                }
            }
        }

        let lock_timeout = config.lock_timeout;
        Ok(Self {
            dir,
            db_path,
            keys,
            locks: Arc::new(LockTable::new(locks_dir, lock_timeout)),
            config,
            needs_checkpoint: AtomicBool::new(false),
        })
    }

    /// Open an already-initialized encrypted SQLite store in `dir` without creating
    /// directories, database files, schemas, or headers.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStoreError::NotFound`] if `dir`, its locks directory, or a non-empty
    /// database file does not exist, [`SqliteStoreError::WrongKeyOrCorrupt`] if the database is
    /// not in WAL mode or its header is missing, corrupt, or does not match `key`,
    /// [`SqliteStoreError::Busy`] if the store is busy within the configured timeout, or I/O /
    /// SQLite errors.
    pub fn open_existing(dir: impl AsRef<Path>, key: StoreKey) -> Result<Self, SqliteStoreError> {
        Self::open_existing_with_config(dir, key, SqliteStoreConfig::default())
    }

    /// Open an already-initialized encrypted SQLite store in `dir` with explicit `config`
    /// without creating or initializing a missing database.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStoreError::NotFound`] if no initialized database exists in `dir`,
    /// [`SqliteStoreError::WrongKeyOrCorrupt`] if the database is not in WAL mode or its header
    /// is missing, corrupt, or does not match `key`, [`SqliteStoreError::Busy`] if the store is
    /// busy within `config`'s timeouts, or I/O / SQLite errors.
    pub fn open_existing_with_config(
        dir: impl AsRef<Path>,
        key: StoreKey,
        config: SqliteStoreConfig,
    ) -> Result<Self, SqliteStoreError> {
        let dir = dir.as_ref();
        let dir_meta = match std::fs::metadata(dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(SqliteStoreError::NotFound);
            }
            Err(err) => return Err(SqliteStoreError::Io(err)),
        };
        if !dir_meta.is_dir() {
            return Err(SqliteStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "store path is not a directory",
            )));
        }

        let dir = std::fs::canonicalize(dir)?;
        let db_path = dir.join(DB_FILENAME);
        let db_meta = match std::fs::metadata(&db_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(SqliteStoreError::NotFound);
            }
            Err(err) => return Err(SqliteStoreError::Io(err)),
        };
        if !db_meta.is_file() {
            return Err(SqliteStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "store database path is not a regular file",
            )));
        }
        if db_meta.len() == 0 {
            return Err(SqliteStoreError::NotFound);
        }

        let locks_dir = dir.join(LOCKS_DIRNAME);
        let locks_meta = match std::fs::metadata(&locks_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(SqliteStoreError::NotFound);
            }
            Err(err) => return Err(SqliteStoreError::Io(err)),
        };
        if !locks_meta.is_dir() {
            return Err(SqliteStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "store locks path is not a directory",
            )));
        }

        let _init_guard = BoundedLockGuard::lock_timeout(
            &locks_dir.join(INIT_LOCK_FILENAME),
            config.lock_timeout,
        )
        .map_err(map_open_lock_error)?;

        let keys = key.derive();
        let conn = open_existing_connection(&db_path, config.busy_timeout)
            .map_err(map_open_sqlite_error)?;

        // WAL mode is part of the initialized-store contract (`open` sets it, and `connect`
        // relies on WAL concurrency and checkpointing rather than mutating journal mode per op).
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(map_open_sqlite_error)?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(SqliteStoreError::WrongKeyOrCorrupt);
        }

        let existing_header: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM meta WHERE k = ?1",
                params![META_HEADER_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_open_existing_query_error)?;

        let Some(blob) = existing_header else {
            return Err(SqliteStoreError::WrongKeyOrCorrupt);
        };
        keys.verify_header(&blob)?;

        let lock_timeout = config.lock_timeout;
        Ok(Self {
            dir,
            db_path,
            keys,
            locks: Arc::new(LockTable::new(locks_dir, lock_timeout)),
            config,
            needs_checkpoint: AtomicBool::new(false),
        })
    }

    /// Directory containing this store's SQLite database and lock files.
    pub fn directory(&self) -> &Path {
        &self.dir
    }

    /// Run a non-blocking `PRAGMA wal_checkpoint(TRUNCATE)` explicitly, for example during
    /// signer hand-over or clean shutdown, so deleted or overwritten ciphertext is scrubbed from
    /// the WAL without stalling on concurrent readers.
    ///
    /// Returns `Ok(true)` when the WAL was fully checkpointed and truncated (`busy == 0`), or
    /// `Ok(false)` immediately when a concurrent reader prevented truncation or another
    /// connection held the database busy or locked (leaving the internal retry flag set for
    /// subsequent commits or another `checkpoint()` call).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite cannot open a connection or execute the checkpoint
    /// pragma for any other reason.
    pub fn checkpoint(&self) -> Result<bool, StoreError> {
        let attempt =
            // Zero from the start: the setup pragmas would otherwise wait out the configured
            // busy timeout on a locked database before the checkpoint answers.
            open_existing_connection(&self.db_path, Duration::ZERO)
                .and_then(|conn| run_wal_truncate(&conn));
        let truncated = match attempt {
            Ok((busy, _log, _checkpointed)) => busy == 0,
            Err(err) if is_busy(&err) => false,
            Err(err) => return Err(map_pre_commit_error(err)),
        };
        self.needs_checkpoint.store(!truncated, Ordering::Release);
        Ok(truncated)
    }

    fn connect(&self) -> Result<Connection, StoreError> {
        open_existing_connection(&self.db_path, self.config.busy_timeout)
            .map_err(map_pre_commit_error)
    }

    fn try_checkpoint_on(&self, conn: &Connection) {
        // Non-blocking: avoid stalling commits (and holding `transaction.lock`) for `busy_timeout`
        // when a concurrent reader holds a snapshot; `needs_checkpoint` retries on later commits.
        let _ = conn.busy_timeout(Duration::ZERO);
        match run_wal_truncate(conn) {
            Ok((0, _, _)) => {
                self.needs_checkpoint.store(false, Ordering::Release);
            }
            _ => {
                self.needs_checkpoint.store(true, Ordering::Release);
            }
        }
    }

    fn prepare_batch(&self, batch: WriteBatch) -> Result<PreparedBatch, StoreError> {
        // Prepare encrypted keys and values before taking locks or starting the write
        // transaction so CPU-bound encryption never stalls unrelated namespaces and a size or
        // encryption error never touches SQLite.
        let mut needs_scrub = false;
        let mut writes = Vec::with_capacity(batch.writes().len());
        for write in batch.into_writes() {
            match write {
                Write::Put { ns, key, value } => {
                    let ns_id = self.keys.namespace_id(&ns);
                    let kid = self.keys.key_id(&ns, &key);
                    let k_enc = self.keys.seal_key(&ns_id, &kid, &key)?;
                    let v_enc = self.keys.seal_value(&ns, &key, &value)?;
                    writes.push(PreparedWrite::Put {
                        ns_id,
                        kid,
                        k_enc,
                        v_enc,
                    });
                }
                Write::Delete { ns, key } => {
                    needs_scrub = true;
                    let ns_id = self.keys.namespace_id(&ns);
                    let kid = self.keys.key_id(&ns, &key);
                    writes.push(PreparedWrite::Delete { ns_id, kid });
                }
                Write::DeletePrefix { ns, prefix } => {
                    needs_scrub = true;
                    let ns_id = self.keys.namespace_id(&ns);
                    writes.push(PreparedWrite::DeletePrefix { ns, ns_id, prefix });
                }
            }
        }
        Ok(PreparedBatch {
            writes,
            needs_scrub,
        })
    }

    fn commit_with_prepare(
        &self,
        batch: WriteBatch,
        prepare: impl FnOnce(WriteBatch) -> Result<PreparedBatch, StoreError>,
    ) -> Result<(), StoreError> {
        check_unowned_batch(&batch)?;
        if batch.is_empty() {
            return Ok(());
        }
        let unique: BTreeSet<&str> = batch.writes().iter().map(Write::ns).collect();
        let namespaces: Vec<(String, String)> = unique
            .into_iter()
            .map(|ns| (ns.to_owned(), self.keys.lock_filename(ns)))
            .collect();
        // Prepare encrypted keys and values before taking namespace locks so CPU-bound
        // encryption never holds `transaction.lock` or blocks unrelated namespaces. Propagate
        // any preparation error only after `lock_unowned` succeeds so `StoreError::InUse` is
        // never masked when another writer owns a touched namespace. Lock ordering
        // (`transaction.lock -> active -> sorted <ns>.lock -> SQLite BEGIN IMMEDIATE`) is
        // preserved unchanged.
        let prepared = prepare(batch);
        let _guards = self.locks.lock_unowned(&namespaces)?;
        self.apply_prepared(prepared?)
    }

    fn apply_prepared(&self, prepared: PreparedBatch) -> Result<(), StoreError> {
        let PreparedBatch {
            writes,
            mut needs_scrub,
        } = prepared;

        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_pre_commit_error)?;

        for write in writes {
            match write {
                PreparedWrite::Put {
                    ns_id,
                    kid,
                    k_enc,
                    v_enc,
                } => {
                    if !needs_scrub {
                        let existed: bool = tx
                            .prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM entry_keys WHERE ns = ?1 AND kid = ?2)",
                            )
                            .map_err(map_pre_commit_error)?
                            .query_row(params![ns_id.as_slice(), kid.as_slice()], |row| row.get(0))
                            .map_err(map_pre_commit_error)?;
                        if existed {
                            needs_scrub = true;
                        }
                    }
                    tx.prepare_cached(
                        "INSERT OR REPLACE INTO entry_keys (ns, kid, k_enc) VALUES (?1, ?2, ?3)",
                    )
                    .map_err(map_pre_commit_error)?
                    .execute(params![ns_id.as_slice(), kid.as_slice(), k_enc])
                    .map_err(map_pre_commit_error)?;
                    tx.prepare_cached(
                        "INSERT OR REPLACE INTO entry_values (ns, kid, v_enc) VALUES (?1, ?2, ?3)",
                    )
                    .map_err(map_pre_commit_error)?
                    .execute(params![ns_id.as_slice(), kid.as_slice(), v_enc])
                    .map_err(map_pre_commit_error)?;
                }
                PreparedWrite::Delete { ns_id, kid } => {
                    tx.prepare_cached("DELETE FROM entry_keys WHERE ns = ?1 AND kid = ?2")
                        .map_err(map_pre_commit_error)?
                        .execute(params![ns_id.as_slice(), kid.as_slice()])
                        .map_err(map_pre_commit_error)?;
                    tx.prepare_cached("DELETE FROM entry_values WHERE ns = ?1 AND kid = ?2")
                        .map_err(map_pre_commit_error)?
                        .execute(params![ns_id.as_slice(), kid.as_slice()])
                        .map_err(map_pre_commit_error)?;
                }
                PreparedWrite::DeletePrefix { ns, ns_id, prefix } => {
                    if prefix.is_empty() {
                        tx.prepare_cached("DELETE FROM entry_keys WHERE ns = ?1")
                            .map_err(map_pre_commit_error)?
                            .execute(params![ns_id.as_slice()])
                            .map_err(map_pre_commit_error)?;
                        tx.prepare_cached("DELETE FROM entry_values WHERE ns = ?1")
                            .map_err(map_pre_commit_error)?
                            .execute(params![ns_id.as_slice()])
                            .map_err(map_pre_commit_error)?;
                    } else {
                        let matching_kids = {
                            let mut stmt = tx
                                .prepare_cached("SELECT kid, k_enc FROM entry_keys WHERE ns = ?1")
                                .map_err(map_pre_commit_error)?;
                            let iter = stmt
                                .query_map(params![ns_id.as_slice()], read_kid_and_blob)
                                .map_err(map_pre_commit_error)?;
                            let mut kids = Vec::new();
                            for row in iter {
                                let (kid, k_enc) = row.map_err(map_pre_commit_error)?;
                                let plain_key = self.keys.open_key(&ns, &ns_id, &kid, &k_enc)?;
                                if plain_key.starts_with(&prefix) {
                                    kids.push(kid);
                                }
                            }
                            kids
                        };
                        for kid in matching_kids {
                            tx.prepare_cached("DELETE FROM entry_keys WHERE ns = ?1 AND kid = ?2")
                                .map_err(map_pre_commit_error)?
                                .execute(params![ns_id.as_slice(), kid.as_slice()])
                                .map_err(map_pre_commit_error)?;
                            tx.prepare_cached(
                                "DELETE FROM entry_values WHERE ns = ?1 AND kid = ?2",
                            )
                            .map_err(map_pre_commit_error)?
                            .execute(params![ns_id.as_slice(), kid.as_slice()])
                            .map_err(map_pre_commit_error)?;
                        }
                    }
                }
            }
        }

        // Once commit is invoked, a failure may or may not have persisted (Guarantee 1).
        tx.commit().map_err(|_| StoreError::Unknown)?;

        if self.config.checkpoint_on_mutation
            && (needs_scrub || self.needs_checkpoint.load(Ordering::Acquire))
        {
            self.try_checkpoint_on(&conn);
        }

        Ok(())
    }
}

enum PreparedWrite {
    Put {
        ns_id: [u8; 32],
        kid: [u8; 32],
        k_enc: Vec<u8>,
        v_enc: Vec<u8>,
    },
    Delete {
        ns_id: [u8; 32],
        kid: [u8; 32],
    },
    DeletePrefix {
        ns: String,
        ns_id: [u8; 32],
        prefix: Vec<u8>,
    },
}

struct PreparedBatch {
    writes: Vec<PreparedWrite>,
    needs_scrub: bool,
}

impl StateStore for SqliteStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.connect()?;
        let ns_id = self.keys.namespace_id(ns);
        let kid = self.keys.key_id(ns, key);
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v_enc FROM entry_values WHERE ns = ?1 AND kid = ?2",
                params![ns_id.as_slice(), kid.as_slice()],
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
        let mut conn = self.connect()?;
        // Use a read transaction so `entry_keys` and `entry_values` see one consistent snapshot.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(map_pre_commit_error)?;
        let ns_id = self.keys.namespace_id(ns);

        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        // Keep a bounded max-heap of at most `limit` smallest matching keys so peak memory stays
        // O(limit) keys rather than buffering the entire namespace.
        let mut heap: BinaryHeap<(Vec<u8>, [u8; 32])> = BinaryHeap::new();
        {
            let mut stmt = tx
                .prepare("SELECT kid, k_enc FROM entry_keys WHERE ns = ?1")
                .map_err(map_pre_commit_error)?;
            let iter = stmt
                .query_map(params![ns_id.as_slice()], read_kid_and_blob)
                .map_err(map_pre_commit_error)?;
            for row in iter {
                let (kid, k_enc) = row.map_err(map_pre_commit_error)?;
                let plain_key = self.keys.open_key(ns, &ns_id, &kid, &k_enc)?;
                if plain_key.starts_with(prefix)
                    && after.is_none_or(|cursor| plain_key.as_slice() > cursor)
                {
                    if heap.len() < limit_usize {
                        heap.push((plain_key, kid));
                    } else if heap.peek().is_some_and(|max| plain_key < max.0) {
                        heap.pop();
                        heap.push((plain_key, kid));
                    }
                }
            }
        }

        let matches = heap.into_sorted_vec();

        let mut result = Vec::with_capacity(matches.len());
        let mut val_stmt = tx
            .prepare("SELECT v_enc FROM entry_values WHERE ns = ?1 AND kid = ?2")
            .map_err(map_pre_commit_error)?;
        for (plain_key, kid) in matches {
            let sealed: Vec<u8> = val_stmt
                .query_row(params![ns_id.as_slice(), kid.as_slice()], |row| row.get(0))
                .optional()
                .map_err(map_pre_commit_error)?
                .ok_or(StoreError::Corrupt)?;
            let value = self.keys.open_value(ns, &plain_key, &sealed)?;
            result.push((plain_key, value));
        }
        Ok(result)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.commit_with_prepare(batch, |batch| self.prepare_batch(batch))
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
        // Check ownership before encrypting so a displaced owner returns `NotOwner` without
        // doing encryption work, keeping the OS lease held until SQLite commits.
        let Some(lease) = self.locks.hold_owner(ns, owner) else {
            return Ok(CommitOutcome::NotOwner);
        };
        if !batch.is_empty() {
            let prepared = self.prepare_batch(batch)?;
            self.apply_prepared(prepared)?;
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
    builder.create(path)?;
    #[cfg(unix)]
    set_unix_mode(path, 0o700)?;
    Ok(())
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

fn open_connection(db_path: &Path, busy_timeout: Duration) -> rusqlite::Result<Connection> {
    open_connection_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        busy_timeout,
    )
}

fn open_existing_connection(
    db_path: &Path,
    busy_timeout: Duration,
) -> rusqlite::Result<Connection> {
    open_connection_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        busy_timeout,
    )
}

fn open_connection_with_flags(
    db_path: &Path,
    flags: OpenFlags,
    busy_timeout: Duration,
) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(db_path, flags)?;
    conn.busy_timeout(busy_timeout)?;
    conn.execute_batch(
        "PRAGMA synchronous = FULL;\
         PRAGMA fullfsync = ON;\
         PRAGMA checkpoint_fullfsync = ON;\
         PRAGMA secure_delete = ON;\
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}

fn map_open_lock_error(err: std::io::Error) -> SqliteStoreError {
    if err.kind() == std::io::ErrorKind::TimedOut {
        SqliteStoreError::Busy
    } else {
        SqliteStoreError::Io(err)
    }
}

fn map_open_sqlite_error(err: rusqlite::Error) -> SqliteStoreError {
    match &err {
        rusqlite::Error::SqliteFailure(inner, _) => match inner.code {
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => SqliteStoreError::Busy,
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => {
                SqliteStoreError::WrongKeyOrCorrupt
            }
            _ => SqliteStoreError::Sqlite(sanitize_sqlite_error(&err)),
        },
        _ => SqliteStoreError::Sqlite(sanitize_sqlite_error(&err)),
    }
}

fn map_open_existing_query_error(err: rusqlite::Error) -> SqliteStoreError {
    match &err {
        rusqlite::Error::SqliteFailure(inner, msg)
            if inner.code == ErrorCode::Unknown
                && msg.as_deref().is_some_and(|m| m.contains("no such table")) =>
        {
            SqliteStoreError::WrongKeyOrCorrupt
        }
        _ => map_open_sqlite_error(err),
    }
}

fn run_wal_truncate(conn: &Connection) -> rusqlite::Result<(i64, i64, i64)> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })
}

/// Whether `err` says another connection held the database busy or locked.
fn is_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if matches!(inner.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn read_kid_and_blob(row: &rusqlite::Row<'_>) -> rusqlite::Result<([u8; 32], Vec<u8>)> {
    let kid_vec: Vec<u8> = row.get(0)?;
    let kid: [u8; 32] = kid_vec.try_into().map_err(|bad: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected 32-byte key digest, got {}", bad.len()),
            )),
        )
    })?;
    let blob: Vec<u8> = row.get(1)?;
    Ok((kid, blob))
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
        rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::InvalidColumnIndex(..)
        | rusqlite::Error::InvalidColumnName(..) => StoreError::Corrupt,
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

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_client::store::StoreHandle;

    #[tokio::test]
    async fn test_commit_reports_in_use_ahead_of_prepare_error() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(SqliteStore::open(dir.path(), StoreKey::from_bytes([47; 32])).unwrap());
        let handle = StoreHandle::new(store.clone());
        let owned = handle.acquire("owned").await.unwrap();

        let mut batch = WriteBatch::new();
        batch.put("owned", b"k", b"v").unwrap();
        let mut prepare_ran = false;
        let mut tx_lock_was_free = false;
        let err = store
            .commit_with_prepare(batch, |_batch| {
                prepare_ran = true;
                tx_lock_was_free = BoundedLockGuard::lock_timeout(
                    &store.dir.join(LOCKS_DIRNAME).join("transaction.lock"),
                    Duration::ZERO,
                )
                .is_ok();
                Err(StoreError::Other("prepare failed".into()))
            })
            .unwrap_err();
        assert!(prepare_ran);
        assert!(
            tx_lock_was_free,
            "prepare must run outside transaction.lock"
        );
        assert_eq!(err, StoreError::InUse);

        drop(owned);

        let mut batch = WriteBatch::new();
        batch.put("owned", b"k", b"v").unwrap();
        let err = store
            .commit_with_prepare(batch, |_batch| {
                Err(StoreError::Other("prepare failed".into()))
            })
            .unwrap_err();
        assert_eq!(err, StoreError::Other("prepare failed".into()));
        assert_eq!(store.get("owned", b"k").unwrap(), None);
    }
}
