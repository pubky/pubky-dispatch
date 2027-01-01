//! Built-in encrypted SQLite [`StateStore`](pubky_dispatch_client::store::StateStore)
//! exports for hosts that opt into the `sqlite-store` feature (Dispatch spec 3.1).
//!
//! Store records stay inside Rust: no decrypted value crosses the FFI boundary. The host
//! supplies the store directory path and a [`HostVault`] that holds the 32-byte store
//! encryption key in device-bound, non-backed-up storage (separate from the identity key's
//! [`HostVault`]).

use crate::environment::HostEnv;
use crate::signer::{
    CallKey, Opener, Opening, SHUTDOWN_WAIT, StopAsked, StoreCall, StoreSlot, close_slot_entries,
    closed, run_store_call, validate_origin,
};
use crate::store::StoreFailure;
use crate::{
    HostVault, KeyFailure, Signer, SignerEnvironment, SignerFfiError, StoreErrorKind,
    VaultAddOutcome, runtime,
};
use pubky_dispatch_client::store::{
    AcquireOutcome, CommitOutcome, KeyValue, StateStore, StoreError, StoreHandle, StoreLease,
    StoreOwner, WriteBatch,
};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_signer::{Refusal, SignerError};
use pubky_dispatch_store_sqlite::{SqliteStore, SqliteStoreConfig, SqliteStoreError, StoreKey};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use zeroize::Zeroize;

const DB_FILENAME: &str = "store.sqlite";

/// The work on built-in SQLite stores this process has started and that may still open a
/// store: a create or open until its [`Opening`] is in the process table, and a checkpoint
/// until it has let its store go (Dispatch spec 3.1).
///
/// A shutdown of a directory stops, under this table's lock, every such work that hasn't
/// started on that directory yet (one still resolving its path included, if the path turns
/// out to be that directory), and waits only for checkpoints already running on it. Work on
/// other directories never holds it up.
///
/// - No wait can deadlock: the lock is never held across an await or a host callback, and is
///   taken before `OPEN`'s, never after it. A shutdown waits only for its own directory's
///   signers, as before, and for checkpoints that started, which have already loaded their
///   key, call the host no more and use zero lock and busy timeouts; every wait ends by
///   [`SHUTDOWN_WAIT`].
/// - No cancelled call leaves an entry behind: the [`Tracked`] guard is created on the
///   caller's thread and moved into the work, which runs on the bindings' runtime whether or
///   not the caller still waits. It leaves the table when the work ends or is dropped unrun.
static IN_FLIGHT: StdMutex<BTreeMap<u64, Work>> = StdMutex::new(BTreeMap::new());
static NEXT_WORK: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct Work {
    /// The canonical store directory, once resolved.
    slot: Option<PathBuf>,
    /// Directories whose shutdown began while the path was still being resolved.
    stop_for: Vec<PathBuf>,
    /// A shutdown of this work's directory began before the work started on it.
    stopped: bool,
    /// Set once the work started on its directory; a shutdown waits for it.
    started: Option<Arc<Finished>>,
}

fn in_flight() -> std::sync::MutexGuard<'static, BTreeMap<u64, Work>> {
    IN_FLIGHT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Signalled when a started work ends.
#[derive(Default)]
struct Finished {
    done: AtomicBool,
    notify: Notify,
}

impl Finished {
    async fn wait_until(&self, until: tokio::time::Instant) -> bool {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        // Enable waiter before reading `done` so no notification can be missed.
        notified.as_mut().enable();
        if self.done.load(Ordering::Acquire) {
            return true;
        }
        tokio::time::timeout_at(until, notified).await.is_ok()
    }
}

/// One work's place in [`IN_FLIGHT`], from its start on the caller's thread to its end.
struct Tracked(u64);

impl Tracked {
    fn new() -> Self {
        let id = NEXT_WORK.fetch_add(1, Ordering::Relaxed);
        in_flight().insert(id, Work::default());
        Self(id)
    }

    /// Record the directory the work resolved to; a shutdown of it that began while the
    /// path was being resolved stops the work.
    fn resolved(&self, slot: PathBuf) {
        if let Some(work) = in_flight().get_mut(&self.0) {
            work.stopped |= work.stop_for.contains(&slot);
            work.stop_for.clear();
            work.slot = Some(slot);
        }
    }

    /// Whether a shutdown of the work's directory stopped it before it started.
    fn stopped(&self) -> bool {
        in_flight().get(&self.0).is_some_and(|work| work.stopped)
    }

    /// Run `start`, the first step that may touch the directory, under the table's lock,
    /// unless a shutdown of the directory began since this work did: then `None`.
    fn start<T>(&self, start: impl FnOnce() -> T) -> Option<T> {
        let mut table = in_flight();
        let work = table.get_mut(&self.0)?;
        if work.stopped {
            return None;
        }
        work.started = Some(Arc::default());
        Some(start())
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        let work = in_flight().remove(&self.0);
        if let Some(finished) = work.and_then(|work| work.started) {
            finished.done.store(true, Ordering::Release);
            finished.notify.notify_waiters();
        }
    }
}

/// Stop the work on `slot` that hasn't started on it, and return what has.
fn stop_in_flight(slot: &Path) -> Vec<Arc<Finished>> {
    let mut running = Vec::new();
    for work in in_flight().values_mut() {
        match &work.slot {
            None => work.stop_for.push(slot.to_path_buf()),
            Some(dir) if dir == slot => match &work.started {
                Some(finished) => running.push(Arc::clone(finished)),
                None => work.stopped = true,
            },
            Some(_) => {}
        }
    }
    running
}

#[uniffi::export]
impl SignerEnvironment {
    /// Set up the signer of a new identity using the built-in encrypted SQLite store in
    /// `store_dir`, enrolling at `origin` (Dispatch spec 4.3, account binding 2-3). It
    /// sends, reads and replaces what [`SignerEnvironment::create_signer`] does.
    ///
    /// `store_key_vault` holds the 32-byte store encryption key, separate from `vault`
    /// (which holds the identity seed). If `store_key_vault` is empty and `store_dir` does
    /// not yet contain a database, a fresh random 32-byte store key is generated, stored
    /// into `store_key_vault`, and verified by reading it back. If `store_key_vault` already
    /// holds a key (for example when adding another identity to an existing store directory),
    /// that key is reused. Passing the same seed in `store_key_vault` and `vault` is refused
    /// with [`SignerFfiError::InvalidInput`].
    ///
    /// Failures of `store_key_vault` are reported as [`SignerFfiError::StoreKey`], separate
    /// from identity [`SignerFfiError::Key`] failures.
    ///
    /// Every call for one `store_dir` must use the same store key vault: a caller with
    /// another, empty vault that races the first initialization can store a key of its own
    /// that doesn't open the directory's database, and its opens then fail with
    /// [`SignerFfiError::Store`] (`StoreErrorKind::Corrupt`).
    ///
    /// The host must exclude `store_dir` from device and cloud backups and keep
    /// `store_key_vault` in device-bound, non-backed-up storage.
    pub async fn create_signer_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
        origin: String,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            Opener::Create(origin),
        )
        .await
    }

    /// Open the signer whose records are stored in the built-in encrypted SQLite store in
    /// `store_dir`, for the identity held by `vault` (Dispatch spec 4.3). Nothing is sent.
    ///
    /// `store_key_vault` must already hold the 32-byte store encryption key for `store_dir`
    /// (separate from `vault`). Fails with [`SignerFfiError::Refused`]
    /// (`RefusalKind::NotSetUp`) if `store_dir` holds no initialized database or no signer
    /// records, whatever `store_key_vault` holds; with [`SignerFfiError::StoreKey`]
    /// (`KeyFailure::Missing`) if a database exists and `store_key_vault` is empty; or with
    /// [`SignerFfiError::Store`] (`StoreErrorKind::Corrupt`) if the key does not match the
    /// database header. Never creates or mutates a missing or 0-byte database file.
    pub async fn open_signer_sqlite(
        &self,
        vault: Box<dyn HostVault>,
        store_dir: String,
        store_key_vault: Box<dyn HostVault>,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer_sqlite(
            self.signer_env_factory(),
            store_dir,
            store_key_vault,
            vault,
            Opener::Open,
        )
        .await
    }
}

/// Shut down every signer this process holds open on the built-in SQLite store at
/// `store_dir`, as [`Signer::shutdown`] does, whether or not a handle to it is left, one
/// still being created or opened included (Dispatch spec 3.1).
///
/// Use this before app suspension (for example to release file locks in an iOS App Group
/// container) or after a cancelled `create_signer_sqlite`, `open_signer_sqlite`, restore,
/// `survey_key_recovery_new_sqlite` or recovery from a `NewKeyRecovery`. Symlink aliases
/// pointing to the same directory resolve to the same store slot.
///
/// A restore, a survey and a recovery on a new store on `store_dir` count here as a create,
/// and a restore or a recovery over unusable records as an open. A create, open or checkpoint on `store_dir` called before this one stops before it
/// opens the store, and answers as on a closed signer (a checkpoint answers `false`): a create
/// or open checks right before it generates a store key and right before it opens the store, a
/// checkpoint right before it opens the store, and a create or open still waiting for its place
/// among the signer calls stops at once. One that passed its last check when this began goes
/// on: a create or open may then store a new store key, open the store and, for a create,
/// commit its first records, and is closed right after; a running checkpoint ends. This waits
/// for both, so once it answers success, nothing called before it holds or takes a lock in
/// `store_dir`. While anything in `store_dir` is still closing it answers
/// [`SignerFfiError::Closing`]. Work on other directories doesn't hold it up.
#[uniffi::export]
pub async fn shutdown_sqlite_signers(store_dir: String) -> Result<(), SignerFfiError> {
    prevalidate_sqlite(&store_dir, None)?;
    runtime::run(move || async move {
        let until = tokio::time::Instant::now() + SHUTDOWN_WAIT;
        // On a thread of its own: never behind blocking threads that other work holds.
        let slot_dir =
            runtime::on_thread_of_its_own(move || canonicalize_for_slot(&store_dir)).await??;
        // Stop first: an open that starts after this is stopped, and one that started before
        // it is already in `OPEN`, where the close below finds it.
        let running = stop_in_flight(&slot_dir);
        let remaining = until.saturating_duration_since(tokio::time::Instant::now());
        let (first, _all_closed) =
            close_slot_entries(&StoreSlot::Sqlite(slot_dir), remaining).await;
        for finished in running {
            if !finished.wait_until(until).await {
                return Err(SignerFfiError::Closing);
            }
        }
        first
    })
    .await
}

/// Run a non-blocking WAL truncate checkpoint on the encrypted SQLite store at `store_dir`,
/// scrubbing superseded ciphertext frames from the write-ahead log (Dispatch spec 3.1).
///
/// Opens with zero lock and SQLite busy timeouts so it never blocks if another connection is
/// writing or initializing. Returns `true` when the WAL was fully checkpointed and truncated,
/// or `false` if the store was busy, a concurrent reader held a snapshot so truncation was
/// skipped without blocking, or [`shutdown_sqlite_signers`] for `store_dir` began before the
/// store was opened. Never creates or mutates a missing or 0-byte database file.
#[uniffi::export]
pub async fn checkpoint_sqlite_store(
    store_dir: String,
    store_key_vault: Box<dyn HostVault>,
) -> Result<bool, SignerFfiError> {
    prevalidate_sqlite(&store_dir, None)?;
    let tracked = Tracked::new();
    let store_key_vault = runtime::OffWorkers::new(store_key_vault);
    runtime::run(move || async move {
        runtime::blocking(move || {
            let tracked = tracked;
            let checkpointed = checkpoint_tracked(&tracked, store_dir, store_key_vault);
            // A failure, such as a vault read's, after a shutdown of the directory stopped
            // this work answers as the stop does.
            match checkpointed {
                Err(_) if tracked.stopped() => Ok(false),
                other => other,
            }
        })
        .await?
    })
    .await
}

/// The checkpoint's work, tracked by `tracked`; the store it opens is gone when it returns.
fn checkpoint_tracked(
    tracked: &Tracked,
    store_dir: String,
    store_key_vault: runtime::OffWorkers<Box<dyn HostVault>>,
) -> Result<bool, SignerFfiError> {
    let store_key_vault = store_key_vault
        .into_inner()
        .ok_or(SignerFfiError::RuntimeUnavailable)?;
    let slot_dir = canonicalize_for_slot(&store_dir)?;
    tracked.resolved(slot_dir.clone());
    if !has_non_empty_db(&slot_dir)? {
        return Err(store_unavailable());
    }
    let store_key = load_store_key(store_key_vault.as_ref())?;
    let mut cfg = SqliteStoreConfig::default();
    cfg.busy_timeout = Duration::ZERO;
    cfg.lock_timeout = Duration::ZERO;
    // A shutdown of the directory that began while the key was loading wins.
    if tracked.start(|| ()).is_none() {
        return Ok(false);
    }
    #[cfg(test)]
    tests::hold_started_checkpoint(&slot_dir);
    // The store opens only the directory this work is tracked under.
    same_directory(&slot_dir)?;
    let store = match SqliteStore::open_existing_with_config(&slot_dir, store_key, cfg) {
        Ok(store) => store,
        Err(SqliteStoreError::Busy) => return Ok(false),
        Err(err) => return Err(map_sqlite_error(err)),
    };
    if store.directory() != slot_dir {
        return Err(store_unavailable());
    }
    // The store goes before the work leaves the table (the caller drops `tracked`
    // after this returns), which a shutdown waits for.
    store.checkpoint().map_err(SignerFfiError::from)
}

/// The answer of `call` on the built-in SQLite store at `store_dir`: a signer opened, set up
/// or restored, or a survey.
///
/// Performs only pure in-memory validation and registers a [`Tracked`] work on the caller's
/// thread (no synchronous filesystem I/O on the caller's thread), then canonicalizes
/// `store_dir` on a blocking thread and registers [`Opening`] in the process table under the
/// in-flight table's lock, unless a shutdown of the directory began first, so a cancelled
/// open is always reached by [`shutdown_sqlite_signers`].
pub(crate) async fn bind_signer_sqlite<C: StoreCall>(
    environment: impl FnOnce(StoreHandle) -> HostEnv + Send + 'static,
    store_dir: String,
    store_key_vault: Box<dyn HostVault>,
    vault: Box<dyn HostVault>,
    call: C,
) -> Result<C::Answer, SignerFfiError> {
    prevalidate_sqlite(&store_dir, call.origin())?;
    let tracked = Tracked::new();
    // The environment may hold the last reference to the host's Homeserver object, as a
    // recovery's handle does once the host dropped its environment: like the vaults, it goes
    // off the workers on an early return.
    let environment = runtime::OffWorkers::new(environment);
    let store_key_vault = runtime::OffWorkers::new(store_key_vault);
    let vault = runtime::OffWorkers::new(vault);
    runtime::run(move || async move {
        let slot_dir = runtime::blocking(move || {
            #[cfg(test)]
            tests::hold_resolving(&store_dir);
            canonicalize_for_slot(&store_dir)
        })
        .await??;
        crate::signer::same_slot(&call, &StoreSlot::Sqlite(slot_dir.clone()))?;
        // The store and each lease it gives hold `notice`: it closes once the last of them
        // is gone, a store call a dropped open left running on a blocking thread included,
        // and only then does a failed open settle or a close answer (`Noticed`).
        let (notice, released) = mpsc::unbounded_channel();
        tracked.resolved(slot_dir.clone());
        let opening = tracked
            .start(|| Opening::new(StoreSlot::Sqlite(slot_dir.clone()), released))
            .ok_or_else(closed)?;
        drop(tracked);
        let stop = opening.stop_asked();
        let store_key_vault = store_key_vault
            .into_inner()
            .ok_or(SignerFfiError::RuntimeUnavailable)?;
        let vault = vault
            .into_inner()
            .ok_or(SignerFfiError::RuntimeUnavailable)?;
        let environment = environment
            .into_inner()
            .ok_or(SignerFfiError::RuntimeUnavailable)?;
        C::finish(
            opening,
            Box::pin(open_native_sqlite(
                environment,
                slot_dir,
                store_key_vault,
                vault,
                call,
                stop,
                notice,
            )),
        )
        .await
    })
    .await
}

async fn open_native_sqlite<C: StoreCall>(
    environment: impl FnOnce(StoreHandle) -> HostEnv + Send + 'static,
    slot_dir: PathBuf,
    store_key_vault: Box<dyn HostVault>,
    vault: Box<dyn HostVault>,
    call: C,
    stop: StopAsked,
    notice: Notice,
) -> Result<C::Native, SignerFfiError> {
    #[cfg(test)]
    let gate = tests::place_gate(&slot_dir);
    let check_dir = slot_dir.clone();
    run_store_call(
        vault,
        call,
        stop,
        #[cfg(test)]
        gate,
        move |call, key, stop| {
            prepare_sqlite_env(
                environment,
                &slot_dir,
                store_key_vault,
                call,
                key,
                stop,
                notice,
            )
        },
        move |native| async move { owned_in_place::<C>(native, &check_dir).await },
    )
    .await
}

fn prepare_sqlite_env<C: StoreCall>(
    environment: impl FnOnce(StoreHandle) -> HostEnv,
    slot_dir: &Path,
    store_key_vault: Box<dyn HostVault>,
    call: &C,
    key: &CallKey,
    stop: &StopAsked,
    notice: Notice,
) -> Result<HostEnv, SignerFfiError> {
    // Everything before the store opens: the store key vault read and checks. A failure here
    // after a shutdown asked this signer to close answers as closed.
    let store_key = (|| {
        // A set-up, a restore on a new store and a survey for one may start the database.
        let store_key = if call.starts_store() {
            check_store_dir(slot_dir)?;
            let db_exists = has_non_empty_db(slot_dir)?;
            load_or_create_store_key(store_key_vault.as_ref(), db_exists, stop)?
        } else {
            // A directory never set up answers that, whatever the key vault holds.
            if !has_non_empty_db(slot_dir)? {
                return Err(SignerFfiError::from(SignerError::Refused(
                    Refusal::NotSetUp,
                )));
            }
            load_store_key(store_key_vault.as_ref())?
        };
        reject_reused_identity_seed(&store_key, key.public_key())?;
        Ok::<_, SignerFfiError>(store_key)
    })()
    .map_err(|failure| stop.or_closed(failure))?;
    stop.check()?;
    // The store opens only the directory the signer is registered under.
    same_directory(slot_dir)?;
    let store = if call.starts_store() {
        // Once `store_key_vault.add` has published a generated key, never delete it on open
        // failure: another caller may already have initialized `store.sqlite` under it, and
        // retries safely reuse the stored key. A restore that fails leaves the database as the
        // signer left it: a retry, or an open, goes on from the records it committed, if any.
        SqliteStore::open(slot_dir, store_key).map_err(map_sqlite_error)?
    } else {
        match SqliteStore::open_existing(slot_dir, store_key) {
            Ok(store) => store,
            Err(SqliteStoreError::NotFound) => {
                return Err(SignerFfiError::from(SignerError::Refused(
                    Refusal::NotSetUp,
                )));
            }
            Err(err) => return Err(map_sqlite_error(err)),
        }
    };
    Ok(environment(store_handle(store, slot_dir, notice)?))
}

/// Validate the SQLite store directory and optional Dispatch origin on the caller's thread,
/// refusing calls started from inside a host callback first.
pub(crate) fn prevalidate_sqlite(
    store_dir: &str,
    origin: Option<&str>,
) -> Result<(), SignerFfiError> {
    runtime::refuse_reentry()?;
    validate_store_dir(store_dir)?;
    if let Some(origin) = origin {
        validate_origin(origin)?;
    }
    Ok(())
}

fn validate_store_dir(store_dir: &str) -> Result<(), SignerFfiError> {
    if store_dir.is_empty() {
        return Err(SignerFfiError::InvalidInput {
            reason: "store_dir must not be empty".into(),
        });
    }
    if store_dir.contains('\0') {
        return Err(SignerFfiError::InvalidInput {
            reason: "store_dir must not contain NUL bytes".into(),
        });
    }
    if Path::new(store_dir)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SignerFfiError::InvalidInput {
            reason: "store_dir must not contain parent directory components".into(),
        });
    }
    Ok(())
}

/// Whether `slot_dir` holds a non-empty database file. Only a missing file reads as no
/// database: any other failure to read it, or a path that isn't a regular file, is reported,
/// so no store key is ever generated beside a database the check couldn't see.
fn has_non_empty_db(slot_dir: &Path) -> Result<bool, SignerFfiError> {
    match std::fs::metadata(slot_dir.join(DB_FILENAME)) {
        Ok(meta) if meta.is_file() => Ok(meta.len() > 0),
        Ok(_) => Err(store_unavailable()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(store_unavailable()),
    }
}

fn reject_reused_identity_seed(
    store_key: &StoreKey,
    identity_public_key: [u8; 32],
) -> Result<(), SignerFfiError> {
    if IdentityKey::from_secret(*store_key.as_bytes()).public() == identity_public_key {
        return Err(SignerFfiError::InvalidInput {
            reason: "store_key_vault must not hold the identity seed".into(),
        });
    }
    Ok(())
}

/// Resolve `store_dir` to a canonical path suitable for keying open signers, even when the
/// leaf directory has not been created yet.
///
/// `validate_store_dir` has already rejected `..` components. Only components that really
/// don't exist (their own `symlink_metadata` is `NotFound`) are kept as a not-yet-created
/// suffix under the canonical existing ancestor. A dangling symlink, or any other failure to
/// read or resolve a component, is reported, so every caller keys the directory it will
/// actually open, and nothing is loaded or made for a path that can't be resolved.
fn canonicalize_for_slot(store_dir: impl AsRef<Path>) -> Result<PathBuf, SignerFfiError> {
    let path = store_dir.as_ref();
    match std::fs::canonicalize(path) {
        Ok(canonical) => return Ok(canonical),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(store_unavailable()),
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| store_unavailable())?
            .join(path)
    };

    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(SignerFfiError::InvalidInput {
                    reason: "store_dir must not contain parent directory components".into(),
                });
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut suffix = Vec::new();
    let mut probe = normalized.as_path();
    let canonical_base = loop {
        match std::fs::symlink_metadata(probe) {
            // It exists (a dangling symlink included): it must resolve.
            Ok(_) => break std::fs::canonicalize(probe).map_err(|_| store_unavailable())?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(store_unavailable()),
        }
        let Some(name) = probe.file_name() else {
            return Err(store_unavailable());
        };
        suffix.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return Err(store_unavailable());
        };
        probe = parent;
    };

    let mut result = canonical_base;
    for segment in suffix.into_iter().rev() {
        result.push(segment);
    }
    Ok(result)
}

/// Refuse when `slot_dir` no longer resolves to itself: a component was replaced, for example
/// by a symlink, since the directory was resolved for its slot. A shutdown finds work by
/// that slot, so the work must never use another directory.
fn same_directory(slot_dir: &Path) -> Result<(), SignerFfiError> {
    let resolved = canonicalize_for_slot(slot_dir)?;
    if resolved == slot_dir {
        Ok(())
    } else {
        Err(store_unavailable())
    }
}

/// The handle of a store just opened, if the store resolved `slot_dir` to itself.
fn store_handle(
    store: SqliteStore,
    slot_dir: &Path,
    notice: Notice,
) -> Result<StoreHandle, SignerFfiError> {
    if store.directory() != slot_dir {
        return Err(store_unavailable());
    }
    Ok(StoreHandle::blocking(Arc::new(Noticed {
        store,
        _notice: notice,
    })))
}

/// What a signer's open holds until the store is let go (`Noticed`).
type Notice = mpsc::UnboundedSender<Result<(), StoreFailure>>;

/// The built-in store as a signer reaches it. It, and each lease it gives, holds the open's
/// notice, which closes once the last of them is gone: a store call left running on a
/// blocking thread by an open dropped part way holds the store until it returns, and a
/// lease it took holds its namespace's file lock until it is dropped, so the close of an
/// entry, and a shutdown of the directory, answer only once neither is left.
struct Noticed {
    store: SqliteStore,
    _notice: Notice,
}

/// A lease of the built-in store, held with the open's notice (`Noticed`). The lease is
/// dropped, and its file lock released, before the notice.
struct NoticedLease {
    _lease: Arc<dyn StoreLease>,
    _notice: Notice,
}

impl StoreLease for NoticedLease {}

impl StateStore for Noticed {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<KeyValue>, StoreError> {
        self.store.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.store.commit(batch)
    }

    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
        Ok(match self.store.acquire(ns, owner)? {
            AcquireOutcome::Acquired(lease) => AcquireOutcome::Acquired(Arc::new(NoticedLease {
                _lease: lease,
                _notice: self._notice.clone(),
            })),
            AcquireOutcome::Busy => AcquireOutcome::Busy,
        })
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: StoreOwner,
        batch: WriteBatch,
    ) -> Result<CommitOutcome, StoreError> {
        self.store.commit_if(ns, owner, batch)
    }
}

/// What the call gave, once it took the records, if the directory still resolves to the one
/// it is registered under; otherwise it is let go, releasing what it took, and refused.
async fn owned_in_place<C: StoreCall>(
    native: C::Native,
    slot_dir: &Path,
) -> Result<C::Native, SignerFfiError> {
    match same_directory(slot_dir) {
        Ok(()) => Ok(native),
        Err(failure) => {
            C::discard(native).await;
            Err(failure)
        }
    }
}

/// Refuse a store directory that exists but isn't a directory, or that can't be read; one
/// not created yet is fine.
fn check_store_dir(slot_dir: &Path) -> Result<(), SignerFfiError> {
    match std::fs::metadata(slot_dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(store_unavailable()),
    }
}

/// Convert loaded vault bytes into a [`StoreKey`], wiping `loaded` in place regardless of
/// length.
fn take_store_key(loaded: &mut [u8]) -> Result<StoreKey, SignerFfiError> {
    let key = StoreKey::try_from_slice(loaded).map_err(|_| store_key_error(KeyFailure::Vault));
    loaded.zeroize();
    key
}

fn store_key_error(kind: KeyFailure) -> SignerFfiError {
    SignerFfiError::StoreKey { kind }
}

fn load_store_key(vault: &dyn HostVault) -> Result<StoreKey, SignerFfiError> {
    let loaded =
        runtime::in_callback(|| vault.load()).map_err(|_| store_key_error(KeyFailure::Vault))?;
    let mut bytes = loaded.ok_or_else(|| store_key_error(KeyFailure::Missing))?;
    take_store_key(&mut bytes)
}

fn load_or_create_store_key(
    vault: &dyn HostVault,
    db_exists: bool,
    stop: &StopAsked,
) -> Result<StoreKey, SignerFfiError> {
    let loaded =
        runtime::in_callback(|| vault.load()).map_err(|_| store_key_error(KeyFailure::Vault))?;
    if let Some(mut bytes) = loaded {
        return take_store_key(&mut bytes);
    }
    if db_exists {
        return Err(store_key_error(KeyFailure::Missing));
    }
    stop.check()?;

    let key = StoreKey::generate().map_err(map_sqlite_error)?;
    let outcome = runtime::in_callback(|| vault.add(key.as_bytes().to_vec()))
        .map_err(|_| store_key_error(KeyFailure::Vault))?;
    match outcome {
        VaultAddOutcome::Stored => {
            let Some(mut verify) = runtime::in_callback(|| vault.load())
                .map_err(|_| store_key_error(KeyFailure::Vault))?
            else {
                return Err(store_key_error(KeyFailure::Vault));
            };
            let verified = take_store_key(&mut verify)?;
            if verified.as_bytes() != key.as_bytes() {
                return Err(store_key_error(KeyFailure::Vault));
            }
            Ok(key)
        }
        VaultAddOutcome::Occupied => {
            let Some(mut loaded) = runtime::in_callback(|| vault.load())
                .map_err(|_| store_key_error(KeyFailure::Vault))?
            else {
                return Err(store_key_error(KeyFailure::Vault));
            };
            take_store_key(&mut loaded)
        }
    }
}

fn store_unavailable() -> SignerFfiError {
    SignerFfiError::Store {
        kind: StoreErrorKind::Unavailable,
        size: None,
        cap: None,
    }
}

fn map_sqlite_error(error: SqliteStoreError) -> SignerFfiError {
    // Only typed failure classes cross FFI: inner I/O or SQLite strings stay in Rust.
    match error {
        SqliteStoreError::InvalidKeyLength { .. } => store_key_error(KeyFailure::Malformed),
        SqliteStoreError::WrongKeyOrCorrupt => SignerFfiError::Store {
            kind: StoreErrorKind::Corrupt,
            size: None,
            cap: None,
        },
        SqliteStoreError::RandomnessUnavailable => store_key_error(KeyFailure::Crypto),
        SqliteStoreError::NotFound
        | SqliteStoreError::Busy
        | SqliteStoreError::Io(_)
        | SqliteStoreError::Sqlite(_) => store_unavailable(),
    }
}

#[cfg(test)]
mod tests;
