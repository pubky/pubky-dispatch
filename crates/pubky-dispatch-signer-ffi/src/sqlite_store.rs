//! Built-in encrypted SQLite [`StateStore`](pubky_dispatch_client::store::StateStore)
//! exports for hosts that opt into the `sqlite-store` feature (Dispatch spec 3.1).
//!
//! Store records stay inside Rust: no decrypted value crosses the FFI boundary. The host
//! supplies the store directory path and a [`HostVault`] that holds the 32-byte store
//! encryption key in device-bound, non-backed-up storage (separate from the identity key's
//! [`HostVault`]).

use crate::environment::HostEnv;
use crate::signer::{
    Opener, Opening, SHUTDOWN_WAIT, StopAsked, StoreCall, StoreSlot, close_slot_entries, closed,
    validate_origin,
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
    runtime::refuse_reentry()?;
    validate_store_dir(&store_dir)?;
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
    runtime::refuse_reentry()?;
    validate_store_dir(&store_dir)?;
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
    runtime::refuse_reentry()?;
    validate_store_dir(&store_dir)?;
    if let Some(origin) = call.origin() {
        validate_origin(origin)?;
    }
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
    mut call: C,
    stop: StopAsked,
    notice: Notice,
) -> Result<C::Native, SignerFfiError> {
    // While it waits for its place among the calls, a shutdown of the directory stops it
    // having started nothing, so that shutdown never waits for calls of other stores.
    let waiter = stop.clone();
    #[cfg(test)]
    let gate = tests::place_gate(&slot_dir);
    let opened = runtime::run_call_unless(
        async move {
            // Everything before the store opens: the vault reads and the checks. A failure
            // here after a shutdown asked this signer to close answers as closed.
            let prepared = (|| {
                let key = call.call_key(vault)?;
                // That read may have waited on the user: a shutdown asked meanwhile stops the
                // call before the store key's vault is read, which may wait on the user too.
                stop.check()?;
                if let Some(origin) = call.origin() {
                    validate_origin(origin)?;
                }
                // A set-up, a restore on a new store and a survey for one may start the
                // database.
                let store_key = if call.starts_store() {
                    check_store_dir(&slot_dir)?;
                    let db_exists = has_non_empty_db(&slot_dir)?;
                    load_or_create_store_key(store_key_vault.as_ref(), db_exists, &stop)?
                } else {
                    // A directory never set up answers that, whatever the key vault holds.
                    if !has_non_empty_db(&slot_dir)? {
                        return Err(SignerFfiError::from(SignerError::Refused(
                            Refusal::NotSetUp,
                        )));
                    }
                    load_store_key(store_key_vault.as_ref())?
                };
                reject_reused_identity_seed(&store_key, key.public_key())?;
                Ok::<_, SignerFfiError>((key, store_key))
            })();
            let (key, store_key) = prepared.map_err(|failure| stop.or_closed(failure))?;
            stop.check()?;
            // The store opens only the directory the signer is registered under.
            same_directory(&slot_dir)?;
            let store = if call.starts_store() {
                // Once `store_key_vault.add` has published a generated key, never delete it on
                // open failure: another caller may already have initialized `store.sqlite`
                // under it, and retries safely reuse the stored key. A restore that fails
                // leaves the database as the signer left it: a retry, or an open, goes on
                // from the records it committed, if any.
                SqliteStore::open(&slot_dir, store_key).map_err(map_sqlite_error)?
            } else {
                match SqliteStore::open_existing(&slot_dir, store_key) {
                    Ok(store) => store,
                    Err(SqliteStoreError::NotFound) => {
                        return Err(SignerFfiError::from(SignerError::Refused(
                            Refusal::NotSetUp,
                        )));
                    }
                    Err(err) => return Err(map_sqlite_error(err)),
                }
            };
            let env = environment(store_handle(store, &slot_dir, notice)?);
            let native = stop
                .unless_asked(call.run_with(env.of(key.public_key()), key))
                .await?;
            owned_in_place::<C>(native, &slot_dir).await
        },
        async move { waiter.asked().await },
    );
    #[cfg(test)]
    let opened = runtime::PLACE_GATE.scope(gate, opened);
    opened.await?.ok_or_else(closed)?
}

pub(crate) fn validate_store_dir(store_dir: &str) -> Result<(), SignerFfiError> {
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
fn canonicalize_for_slot(store_dir: &str) -> Result<PathBuf, SignerFfiError> {
    let path = Path::new(store_dir);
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
    let resolved = canonicalize_for_slot(&slot_dir.to_string_lossy())?;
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
mod tests {
    use super::*;
    use crate::{
        CoreFailure, HomeserverFailure, HostHomeserver, RefusalKind, SignerStatus,
        TransportOptions, VaultFailure, create_keyring, protocol,
    };
    use std::collections::BTreeMap;
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    const ORIGIN: &str = "https://dispatch.example";

    /// A checkpoint of one directory the tests hold once it started, before it opens.
    type StartedGate = (PathBuf, Arc<Notify>, std::sync::mpsc::Receiver<()>);
    static STARTED_GATE: Mutex<Option<StartedGate>> = Mutex::new(None);

    pub(super) fn hold_started_checkpoint(slot: &Path) {
        let gate = {
            let mut gate = STARTED_GATE.lock().unwrap_or_else(PoisonError::into_inner);
            match gate.as_ref() {
                Some((dir, _, _)) if dir == slot => gate.take(),
                _ => None,
            }
        };
        if let Some((_, entered, release)) = gate {
            entered.notify_one();
            let _ = release.recv_timeout(Duration::from_secs(30));
        }
    }

    /// A directory, as given, whose next resolution the tests hold.
    type ResolvingGate = (String, Arc<Notify>, std::sync::mpsc::Receiver<()>);
    static RESOLVING_GATE: Mutex<Option<ResolvingGate>> = Mutex::new(None);

    pub(super) fn hold_resolving(store_dir: &str) {
        let gate = {
            let mut gate = RESOLVING_GATE
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match gate.as_ref() {
                Some((dir, _, _)) if dir == store_dir => gate.take(),
                _ => None,
            }
        };
        if let Some((_, entered, release)) = gate {
            entered.notify_one();
            let _ = release.recv_timeout(Duration::from_secs(30));
        }
    }

    /// A directory whose next open the tests hold once it has its place among the calls.
    static PLACE_GATE: Mutex<Option<(PathBuf, runtime::PlaceGate)>> = Mutex::new(None);

    pub(super) fn place_gate(slot: &Path) -> Option<runtime::PlaceGate> {
        let mut gate = PLACE_GATE.lock().unwrap_or_else(PoisonError::into_inner);
        match gate.as_ref() {
            Some((dir, _)) if dir == slot => gate.take().map(|(_, gate)| gate),
            _ => None,
        }
    }

    fn gate_place(slot: PathBuf) -> runtime::PlaceGate {
        let gate = runtime::PlaceGate::default();
        *PLACE_GATE.lock().unwrap() = Some((slot, gate.clone()));
        gate
    }

    #[cfg(feature = "test-fixtures")]
    fn gate_resolving(store_dir: &str) -> (Arc<Notify>, std::sync::mpsc::Sender<()>) {
        let entered = Arc::new(Notify::new());
        let (tx, rx) = std::sync::mpsc::channel();
        *RESOLVING_GATE.lock().unwrap() = Some((store_dir.into(), Arc::clone(&entered), rx));
        (entered, tx)
    }

    fn gate_started_checkpoint(slot: PathBuf) -> (Arc<Notify>, std::sync::mpsc::Sender<()>) {
        let entered = Arc::new(Notify::new());
        let (tx, rx) = std::sync::mpsc::channel();
        *STARTED_GATE.lock().unwrap() = Some((slot, Arc::clone(&entered), rx));
        (entered, tx)
    }

    struct VaultGate {
        entered: Arc<Notify>,
        release: std::sync::mpsc::Receiver<()>,
    }

    #[derive(Default)]
    struct TestVault {
        held: Mutex<Option<Vec<u8>>>,
        load_failure: Option<VaultFailure>,
        reentered: Option<Mutex<Vec<Option<SignerFfiError>>>>,
        reenter_dir: Option<String>,
        concurrent_adds: Option<(Mutex<usize>, Condvar)>,
        load_gate: Mutex<Option<VaultGate>>,
        /// The reads asked of it.
        loads: std::sync::atomic::AtomicUsize,
    }

    impl TestVault {
        fn with_bytes(bytes: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                held: Mutex::new(Some(bytes)),
                ..Default::default()
            })
        }

        fn boxed(self: &Arc<Self>) -> Box<dyn HostVault> {
            Box::new(Arc::clone(self))
        }

        fn held_bytes(&self) -> Option<Vec<u8>> {
            self.held.lock().unwrap().clone()
        }

        fn gate_next_load(&self) -> (Arc<Notify>, std::sync::mpsc::Sender<()>) {
            let entered = Arc::new(Notify::new());
            let (tx, rx) = std::sync::mpsc::channel();
            *self.load_gate.lock().unwrap() = Some(VaultGate {
                entered: Arc::clone(&entered),
                release: rx,
            });
            (entered, tx)
        }
    }

    impl HostVault for Arc<TestVault> {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(gate) = self.load_gate.lock().unwrap().take() {
                gate.entered.notify_one();
                let _ = gate.release.recv_timeout(Duration::from_secs(30));
            }
            if let Some(failure) = self.load_failure {
                return Err(failure);
            }
            if let (Some(log), Some(dir)) = (&self.reentered, &self.reenter_dir) {
                let waker = std::task::Waker::noop();
                let mut cx = std::task::Context::from_waker(waker);
                // Keep both futures off the vault callback's stack during reentry.
                #[allow(unknown_lints, clippy::unnecessary_box_pin)]
                let mut shutdown_fut = Box::pin(shutdown_sqlite_signers(dir.clone()));
                let shutdown_res = match std::future::Future::poll(shutdown_fut.as_mut(), &mut cx) {
                    std::task::Poll::Ready(res) => res.err(),
                    std::task::Poll::Pending => None,
                };
                #[allow(unknown_lints, clippy::unnecessary_box_pin)]
                let mut checkpoint_fut = Box::pin(checkpoint_sqlite_store(
                    dir.clone(),
                    Arc::new(TestVault::default()).boxed(),
                ));
                let checkpoint_res =
                    match std::future::Future::poll(checkpoint_fut.as_mut(), &mut cx) {
                        std::task::Poll::Ready(res) => res.err(),
                        std::task::Poll::Pending => None,
                    };
                let mut entries = log.lock().unwrap();
                entries.push(shutdown_res);
                entries.push(checkpoint_res);
            }
            Ok(self.held.lock().unwrap().clone())
        }

        fn add(&self, secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            if let Some((count, ready)) = &self.concurrent_adds {
                let mut arrived = count.lock().unwrap();
                *arrived += 1;
                ready.notify_all();
                let (arrived, _) = ready
                    .wait_timeout_while(arrived, Duration::from_secs(5), |n| *n < 2)
                    .unwrap();
                if *arrived < 2 {
                    return Err(VaultFailure::Unavailable);
                }
            }
            let mut held = self.held.lock().unwrap();
            if held.is_some() {
                return Ok(VaultAddOutcome::Occupied);
            }
            *held = Some(secret);
            Ok(VaultAddOutcome::Stored)
        }

        fn delete(&self, expected: Vec<u8>) -> Result<(), VaultFailure> {
            let mut held = self.held.lock().unwrap();
            if held.as_ref() == Some(&expected) {
                *held = None;
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct TestHomeserver {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        /// A path whose next read never answers.
        hold: Mutex<Option<String>>,
        /// Told once a held read has begun.
        entered: Notify,
        /// A call, a write or not, of a path that answers on the same wake as a close of
        /// the signers of a store directory.
        #[cfg(feature = "test-fixtures")]
        with_the_close: Mutex<Option<(bool, String, String)>>,
        /// The paths of the writes begun, in order.
        #[cfg(feature = "test-fixtures")]
        begun: Mutex<Vec<String>>,
        /// The thread of a shutdown a held read asked for.
        #[cfg(feature = "test-fixtures")]
        closing: crate::signer::Closing,
    }

    impl TestHomeserver {
        /// Record a write as begun, and answer this call on the same wake as the close set
        /// for it, if any.
        #[cfg_attr(not(feature = "test-fixtures"), allow(clippy::unused_async))]
        async fn with_the_close(&self, write: bool, path: &str) {
            #[cfg(feature = "test-fixtures")]
            {
                if write {
                    self.begun.lock().unwrap().push(path.to_owned());
                }
                let close = {
                    let mut with_the_close = self.with_the_close.lock().unwrap();
                    match with_the_close.take() {
                        Some((on, held, dir)) if on == write && held == path => Some(dir),
                        other => {
                            *with_the_close = other;
                            None
                        }
                    }
                };
                if let Some(dir) = close {
                    let slot = StoreSlot::Sqlite(canonicalize_for_slot(&dir).unwrap());
                    let shutdown = Box::pin(shutdown_sqlite_signers(dir));
                    crate::signer::answer_with_the_close(slot, shutdown, &self.closing).await;
                }
            }
            #[cfg(not(feature = "test-fixtures"))]
            let _ = (write, path);
        }
    }

    #[async_trait::async_trait]
    impl HostHomeserver for Arc<TestHomeserver> {
        async fn get(
            &self,
            path: String,
            _limit: u64,
        ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            let held = {
                let mut hold = self.hold.lock().unwrap();
                let held = hold.as_deref() == Some(path.as_str());
                if held {
                    *hold = None;
                }
                held
            };
            if held {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
            self.with_the_close(false, &path).await;
            Ok(self.files.lock().unwrap().get(&path).cloned())
        }

        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            self.with_the_close(true, &path).await;
            self.files.lock().unwrap().insert(path, bytes);
            Ok(())
        }

        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.files.lock().unwrap().remove(&path);
            Ok(())
        }
    }

    fn test_env() -> Arc<SignerEnvironment> {
        protocol::sample().unwrap();
        let home = Arc::new(TestHomeserver::default());
        SignerEnvironment::new(Box::new(home), TransportOptions::default()).unwrap()
    }

    async fn new_identity_vault() -> Arc<TestVault> {
        let vault = Arc::new(TestVault::default());
        create_keyring(vault.boxed()).await.unwrap();
        vault
    }

    #[test]
    fn test_sqlite_take_store_key_wipes_buffer() {
        for len in [0, 31, 32, 33] {
            let mut buf = vec![0xA5; len];
            assert_eq!(take_store_key(&mut buf).is_ok(), len == 32);
            assert!(buf.iter().all(|b| *b == 0));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_create_and_reopen_signer() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp
            .path()
            .join("nested")
            .join("store")
            .to_string_lossy()
            .into_owned();

        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
        let identity = signer.identity().unwrap();
        let install_id = signer.install_id().unwrap();
        let stored_key = key_vault.held_bytes().expect("store key was generated");
        assert_eq!(stored_key.len(), 32);

        // Database bytes on disk must not expose plaintext origin or store key.
        let db_bytes = std::fs::read(tmp.path().join("nested/store").join(DB_FILENAME)).unwrap();
        assert!(
            !db_bytes
                .windows(ORIGIN.len())
                .any(|w| w == ORIGIN.as_bytes())
        );
        assert!(
            !db_bytes
                .windows(stored_key.len())
                .any(|w| w == stored_key.as_slice())
        );

        signer.shutdown().await.unwrap();

        let reopened = env
            .open_signer_sqlite(id_vault.boxed(), store_dir, key_vault.boxed())
            .await
            .unwrap();
        assert_eq!(reopened.status().unwrap(), SignerStatus::Enrolling);
        assert_eq!(reopened.identity().unwrap(), identity);
        assert_eq!(reopened.install_id().unwrap(), install_id);
        reopened.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_shared_store_multiple_identities() {
        let env = test_env();
        let id_a = new_identity_vault().await;
        let id_b = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().to_string_lossy().into_owned();

        let signer_a = env
            .create_signer_sqlite(
                id_a.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        let first_key = key_vault.held_bytes().unwrap();

        // A second identity reuses the same store directory and existing store key.
        let signer_b = env
            .create_signer_sqlite(
                id_b.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        assert_eq!(key_vault.held_bytes().unwrap(), first_key);
        assert_ne!(signer_a.identity().unwrap(), signer_b.identity().unwrap());

        shutdown_sqlite_signers(store_dir).await.unwrap();
        assert!(matches!(
            signer_a.status(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert!(matches!(
            signer_b.status(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_concurrent_create_signer_shares_one_generated_key() {
        // Hold `CALLS_FILLED` so tests that saturate all `SIGNER_CALLS` slots cannot starve
        // the second concurrent `create_signer_sqlite` call at the `concurrent_adds` barrier.
        let _alone = runtime::CALLS_FILLED.lock().await;
        let env = test_env();
        let id_a = new_identity_vault().await;
        let id_b = new_identity_vault().await;
        let key_vault = Arc::new(TestVault {
            concurrent_adds: Some(Default::default()),
            ..Default::default()
        });
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("raced").to_string_lossy().into_owned();

        let (res_a, res_b) = tokio::join!(
            env.create_signer_sqlite(
                id_a.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            ),
            env.create_signer_sqlite(
                id_b.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
        );
        let signer_a = res_a.unwrap();
        let signer_b = res_b.unwrap();
        let identity_a = signer_a.identity().unwrap();
        let identity_b = signer_b.identity().unwrap();
        assert_ne!(identity_a, identity_b);
        assert_eq!(key_vault.held_bytes().unwrap().len(), 32);

        shutdown_sqlite_signers(store_dir.clone()).await.unwrap();

        // Both identities reopen cleanly under the single winning store key.
        let reopened_a = env
            .open_signer_sqlite(id_a.boxed(), store_dir.clone(), key_vault.boxed())
            .await
            .unwrap();
        let reopened_b = env
            .open_signer_sqlite(id_b.boxed(), store_dir.clone(), key_vault.boxed())
            .await
            .unwrap();
        assert_eq!(reopened_a.identity().unwrap(), identity_a);
        assert_eq!(reopened_b.identity().unwrap(), identity_b);
        shutdown_sqlite_signers(store_dir).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_errors_prevalidation_and_zero_byte_db() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let tmp = tempfile::tempdir().unwrap();

        // Missing identity key vs missing store key report distinct SignerFfiError variants.
        let missing_dir = tmp.path().join("never-created");
        let missing_dir_str = missing_dir.to_string_lossy().into_owned();
        let err = env
            .open_signer_sqlite(
                Arc::new(TestVault::default()).boxed(),
                missing_dir_str.clone(),
                TestVault::with_bytes(vec![0x11; 32]).boxed(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Key {
                kind: KeyFailure::Missing
            }
        ));

        // A directory never set up answers NotSetUp, also with an empty store key vault.
        let err = env
            .open_signer_sqlite(
                id_vault.boxed(),
                missing_dir_str.clone(),
                Arc::new(TestVault::default()).boxed(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            }
        ));
        assert!(!missing_dir.exists());

        // Open on missing dir with present key: NotSetUp, no dir created.
        let err = env
            .open_signer_sqlite(
                id_vault.boxed(),
                missing_dir_str,
                TestVault::with_bytes(vec![0x11; 32]).boxed(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            }
        ));
        assert!(!missing_dir.exists());

        // A 0-byte store.sqlite left by a crashed init is neither mutated nor treated as set up.
        let zero_dir = tmp.path().join("zero-byte");
        std::fs::create_dir_all(zero_dir.join("locks")).unwrap();
        std::fs::write(zero_dir.join(DB_FILENAME), b"").unwrap();
        let zero_dir_str = zero_dir.to_string_lossy().into_owned();
        let err = env
            .open_signer_sqlite(
                id_vault.boxed(),
                zero_dir_str.clone(),
                TestVault::with_bytes(vec![0x11; 32]).boxed(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            }
        ));
        let err =
            checkpoint_sqlite_store(zero_dir_str, TestVault::with_bytes(vec![0x11; 32]).boxed())
                .await
                .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Unavailable,
                ..
            }
        ));
        assert_eq!(
            std::fs::metadata(zero_dir.join(DB_FILENAME)).unwrap().len(),
            0
        );

        // Invalid origin or non-directory path is rejected before touching store_key_vault.
        let untouched_vault = Arc::new(TestVault::default());
        let err = env
            .create_signer_sqlite(
                id_vault.boxed(),
                tmp.path().join("bad-origin").to_string_lossy().into_owned(),
                untouched_vault.boxed(),
                "not a valid origin".into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::InvalidData {
                kind: CoreFailure::Invalid
            }
        ));
        assert!(untouched_vault.held_bytes().is_none());

        let file_path = tmp.path().join("not-a-dir");
        std::fs::write(&file_path, b"occupied").unwrap();
        let err = env
            .create_signer_sqlite(
                id_vault.boxed(),
                file_path.to_string_lossy().into_owned(),
                untouched_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Unavailable,
                ..
            }
        ));
        assert!(untouched_vault.held_bytes().is_none());

        // Create a real store, then test wrong key, missing key, bad length, locked vault.
        let store_dir = tmp.path().join("live").to_string_lossy().into_owned();
        let key_vault = Arc::new(TestVault::default());
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        signer.shutdown().await.unwrap();

        // A store that exists, opened with an empty store key vault: its key is missing.
        let err = env
            .open_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                Arc::new(TestVault::default()).boxed(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::StoreKey {
                kind: KeyFailure::Missing
            }
        ));

        // Wrong 32-byte key fails with Store::Corrupt without leaking key bytes.
        let wrong_key = vec![0xFE; 32];
        let err = env
            .open_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                TestVault::with_bytes(wrong_key).boxed(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Corrupt,
                ..
            }
        ));
        assert!(!err.to_string().contains("fefe"));
        assert!(!format!("{err:?}").contains("fefe"));

        // Creating a second identity in an existing DB with an empty key vault fails StoreKey::Missing
        // and does not pollute the empty key vault.
        let id_b = new_identity_vault().await;
        let empty_key_vault = Arc::new(TestVault::default());
        let err = env
            .create_signer_sqlite(
                id_b.boxed(),
                store_dir.clone(),
                empty_key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::StoreKey {
                kind: KeyFailure::Missing
            }
        ));
        assert!(empty_key_vault.held_bytes().is_none());

        // Bad key lengths and vault errors map to StoreKey::Vault.
        for bad_vault in [
            TestVault::with_bytes(vec![1; 31]),
            TestVault::with_bytes(vec![1; 33]),
            Arc::new(TestVault {
                load_failure: Some(VaultFailure::Locked),
                ..Default::default()
            }),
        ] {
            let err = env
                .open_signer_sqlite(id_vault.boxed(), store_dir.clone(), bad_vault.boxed())
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                SignerFfiError::StoreKey {
                    kind: KeyFailure::Vault
                }
            ));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_reused_identity_vault_is_refused() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("reused").to_string_lossy().into_owned();

        // Passing the identity vault as store_key_vault is refused on create without creating DB.
        let err = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                id_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SignerFfiError::InvalidInput { .. }));
        assert!(!tmp.path().join("reused").exists());

        // Also refused on open even if a store exists.
        let key_vault = Arc::new(TestVault::default());
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        signer.shutdown().await.unwrap();

        let err = env
            .open_signer_sqlite(id_vault.boxed(), store_dir, id_vault.boxed())
            .await
            .unwrap_err();
        assert!(matches!(err, SignerFfiError::InvalidInput { .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_competing_open_and_shutdown_via_alias() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        let real_dir_str = real_dir.to_string_lossy().into_owned();

        let first = env
            .create_signer_sqlite(
                id_vault.boxed(),
                real_dir_str.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();

        // A competing open while the first signer holds the namespace fails with InUse.
        let err = env
            .open_signer_sqlite(id_vault.boxed(), real_dir_str.clone(), key_vault.boxed())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::InUse,
                ..
            }
        ));

        // Shut down through a symlink alias (on Unix) or the path itself.
        #[cfg(unix)]
        let shutdown_path = {
            let alias = tmp.path().join("alias");
            std::os::unix::fs::symlink(&real_dir, &alias).unwrap();
            alias.to_string_lossy().into_owned()
        };
        #[cfg(not(unix))]
        let shutdown_path = real_dir_str.clone();

        shutdown_sqlite_signers(shutdown_path).await.unwrap();
        assert!(matches!(
            first.status(),
            Err(SignerFfiError::InvalidInput { .. })
        ));

        // Reopening succeeds immediately after shutdown.
        let second = env
            .open_signer_sqlite(id_vault.boxed(), real_dir_str, key_vault.boxed())
            .await
            .unwrap();
        assert_eq!(second.status().unwrap(), SignerStatus::Enrolling);
        second.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_cancelled_in_flight_open_is_shut_down() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("cancelled").to_string_lossy().into_owned();

        let (entered, release) = key_vault.gate_next_load();
        let creating = tokio::spawn({
            let env = Arc::clone(&env);
            let id_vault = id_vault.boxed();
            let key_vault = key_vault.boxed();
            let store_dir = store_dir.clone();
            async move {
                env.create_signer_sqlite(id_vault, store_dir, key_vault, ORIGIN.into())
                    .await
            }
        });
        entered.notified().await;
        // Cancel the caller task mid-flight while the open is still running on the bindings'
        // runtime, then call shutdown_sqlite_signers and release the gate.
        creating.abort();
        let _ = creating.await;

        let shutting_down = tokio::spawn(shutdown_sqlite_signers(store_dir.clone()));
        let slot = StoreSlot::Sqlite(canonicalize_for_slot(&store_dir).unwrap());
        until("the shutdown asked the open to stop", || {
            crate::signer::close_asked_on(&slot)
        })
        .await;
        release.send(()).unwrap();
        shutting_down.await.unwrap().unwrap();

        // The cancelled create stopped and closed cleanly, so creating again at once
        // succeeds (not InUse).
        let reopened = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir,
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        assert_eq!(reopened.status().unwrap(), SignerStatus::Enrolling);
        reopened.shutdown().await.unwrap();
    }

    /// Wait until `ready` holds, polling the in-flight table the work on other threads changes.
    async fn until(what: &str, ready: impl Fn() -> bool) {
        let seen = tokio::time::timeout(Duration::from_secs(10), async {
            while !ready() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        seen.await.unwrap_or_else(|_| panic!("never saw: {what}"));
    }

    fn works_on(dir: &Path) -> Vec<(bool, bool)> {
        in_flight()
            .values()
            .filter(|work| work.slot.as_deref() == Some(dir))
            .map(|work| (work.stopped, work.started.is_some()))
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_shutdown_is_not_held_by_unrelated_work() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("held").to_string_lossy().into_owned();
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();

        // Another call still resolving its path, which may be any directory, doesn't hold up
        // the shutdown of this one's signers.
        let unrelated = Tracked::new();
        let shut = tokio::time::timeout(
            Duration::from_secs(5),
            shutdown_sqlite_signers(store_dir.clone()),
        )
        .await;
        drop(unrelated);
        shut.expect("the shutdown waited for unrelated work")
            .unwrap();
        assert!(matches!(
            signer.status(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_open_resolved_after_shutdown_began_is_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = base.join("stopped");
        let elsewhere = base.join("elsewhere");

        let on_dir = Tracked::new();
        let on_other = Tracked::new();
        shutdown_sqlite_signers(dir.to_string_lossy().into_owned())
            .await
            .unwrap();

        // Resolved to the directory after its shutdown began: it never starts.
        on_dir.resolved(dir.clone());
        assert!(on_dir.start(|| ()).is_none());
        // Resolved to another directory: it goes on.
        on_other.resolved(elsewhere);
        assert!(on_other.start(|| ()).is_some());
        // Work that begins after the shutdown goes on too.
        let later = Tracked::new();
        later.resolved(dir.clone());
        assert!(later.start(|| ()).is_some());
        drop((on_dir, on_other, later));
        assert!(works_on(&dir).is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_checkpoint_waiting_for_its_key_is_stopped_by_shutdown() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("checkpoint").to_string_lossy().into_owned();
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        signer.shutdown().await.unwrap();
        let slot = std::fs::canonicalize(&store_dir).unwrap();

        // A checkpoint whose caller waits: the shutdown answers while it loads its key, and
        // it then answers `false` without opening the store, where a run would answer `true`.
        let (entered, release) = key_vault.gate_next_load();
        let checkpointing = tokio::spawn(checkpoint_sqlite_store(
            store_dir.clone(),
            key_vault.boxed(),
        ));
        entered.notified().await;
        shutdown_sqlite_signers(store_dir.clone()).await.unwrap();
        release.send(()).unwrap();
        assert!(!checkpointing.await.unwrap().unwrap());

        // A cancelled checkpoint is stopped the same way and leaves no work behind.
        let (entered, release) = key_vault.gate_next_load();
        let cancelled = tokio::spawn(checkpoint_sqlite_store(
            store_dir.clone(),
            key_vault.boxed(),
        ));
        entered.notified().await;
        cancelled.abort();
        let _ = cancelled.await;
        shutdown_sqlite_signers(store_dir.clone()).await.unwrap();
        assert_eq!(works_on(&slot), vec![(true, false)]);
        release.send(()).unwrap();
        until("the cancelled checkpoint ended", || {
            works_on(&slot).is_empty()
        })
        .await;

        // A checkpoint called after the shutdown runs.
        assert!(
            checkpoint_sqlite_store(store_dir, key_vault.boxed())
                .await
                .unwrap()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_running_checkpoint_holds_shutdown_until_it_ends() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("running").to_string_lossy().into_owned();
        env.create_signer_sqlite(
            id_vault.boxed(),
            store_dir.clone(),
            key_vault.boxed(),
            ORIGIN.into(),
        )
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
        let slot = std::fs::canonicalize(&store_dir).unwrap();

        // The checkpoint started, its caller is cancelled, and the shutdown waits for it.
        let (entered, release) = gate_started_checkpoint(slot.clone());
        let cancelled = tokio::spawn(checkpoint_sqlite_store(
            store_dir.clone(),
            key_vault.boxed(),
        ));
        entered.notified().await;
        cancelled.abort();
        let _ = cancelled.await;
        let mut shutting = tokio::spawn(shutdown_sqlite_signers(store_dir.clone()));
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut shutting)
                .await
                .is_err(),
            "the shutdown answered while the checkpoint ran"
        );
        assert_eq!(works_on(&slot), vec![(false, true)]);
        release.send(()).unwrap();
        shutting.await.unwrap().unwrap();
        assert!(works_on(&slot).is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_create_stopped_while_its_key_loads_makes_nothing() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("stopped-create");
        let store_dir = dir.to_string_lossy().into_owned();
        let slot = StoreSlot::Sqlite(canonicalize_for_slot(&store_dir).unwrap());

        let (entered, release) = key_vault.gate_next_load();
        let creating = tokio::spawn({
            let env = Arc::clone(&env);
            let (id_vault, key_vault) = (id_vault.boxed(), key_vault.boxed());
            let store_dir = store_dir.clone();
            async move {
                env.create_signer_sqlite(id_vault, store_dir, key_vault, ORIGIN.into())
                    .await
            }
        });
        entered.notified().await;
        let shutting = tokio::spawn(shutdown_sqlite_signers(store_dir.clone()));
        until("the shutdown asked the create to stop", || {
            crate::signer::close_asked_on(&slot)
        })
        .await;
        release.send(()).unwrap();
        assert!(matches!(
            creating.await.unwrap(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        shutting.await.unwrap().unwrap();

        // No key was stored and no records were written, and a later create succeeds.
        assert!(key_vault.held_bytes().is_none());
        assert!(!dir.join(DB_FILENAME).exists());
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir,
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
        signer.shutdown().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_alias_whose_target_appears_later_is_refused_until_then() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        let alias = tmp.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let alias_str = alias.to_string_lossy().into_owned();

        // While the alias dangles, every call refuses it before any key is loaded or made.
        let err = env
            .create_signer_sqlite(
                id_vault.boxed(),
                alias_str.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Unavailable,
                ..
            }
        ));
        assert!(key_vault.held_bytes().is_none());
        assert!(shutdown_sqlite_signers(alias_str.clone()).await.is_err());
        assert!(
            checkpoint_sqlite_store(alias_str.clone(), key_vault.boxed())
                .await
                .is_err()
        );

        // Once the target exists, the alias and the real path key the same directory.
        std::fs::create_dir(&real).unwrap();
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                alias_str.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        shutdown_sqlite_signers(real.to_string_lossy().into_owned())
            .await
            .unwrap();
        assert!(matches!(
            signer.status(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert!(real.join(DB_FILENAME).exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_sqlite_create_waiting_for_its_place_is_stopped_by_shutdown() {
        let _alone = runtime::CALLS_FILLED.lock().await;
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("queued");
        let store_dir = dir.to_string_lossy().into_owned();
        let slot = StoreSlot::Sqlite(canonicalize_for_slot(&store_dir).unwrap());

        // Calls of other stores take every place and hold it.
        let (release, held) = tokio::sync::watch::channel(false);
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let mut holders = Vec::new();
        for _ in 0..4 {
            let (mut held, started) = (held.clone(), started.clone());
            holders.push(tokio::spawn(runtime::run_call(async move {
                started.send(()).unwrap();
                let _ = held.wait_for(|released| *released).await;
            })));
        }
        for _ in 0..4 {
            tokio::time::timeout(Duration::from_secs(60), starts.recv())
                .await
                .unwrap();
        }

        // A create on this directory is registered and waits for a place.
        let creating = tokio::spawn({
            let env = Arc::clone(&env);
            let (id_vault, key_vault) = (id_vault.boxed(), key_vault.boxed());
            let store_dir = store_dir.clone();
            async move {
                env.create_signer_sqlite(id_vault, store_dir, key_vault, ORIGIN.into())
                    .await
            }
        });
        until("the create is registered", || {
            crate::signer::open_stages(&slot) == 1
        })
        .await;

        // The shutdown answers at once, and the queued create stops having made nothing.
        let shut = tokio::time::timeout(
            Duration::from_secs(5),
            shutdown_sqlite_signers(store_dir.clone()),
        )
        .await;
        shut.expect("the shutdown waited for other stores' calls")
            .unwrap();
        assert!(matches!(
            creating.await.unwrap(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert!(key_vault.held_bytes().is_none());
        assert!(!dir.exists());

        // The other calls still hold every place.
        assert!(holders.iter().all(|holder| !holder.is_finished()));
        assert!(matches!(
            runtime::run_call_within(Duration::from_millis(100), async {}).await,
            Err(SignerFfiError::RuntimeUnavailable)
        ));
        release.send(true).unwrap();
        for holder in holders {
            holder.await.unwrap().unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_create_refuses_a_directory_swapped_for_a_symlink() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let other = tmp.path().join("other");
        let first_str = first.to_string_lossy().into_owned();

        // The create resolves `first`, then waits in its key read while `first` becomes a
        // symlink to another directory.
        let (entered, release) = key_vault.gate_next_load();
        let creating = tokio::spawn({
            let env = Arc::clone(&env);
            let (id_vault, key_vault) = (id_vault.boxed(), key_vault.boxed());
            let first_str = first_str.clone();
            async move {
                env.create_signer_sqlite(id_vault, first_str, key_vault, ORIGIN.into())
                    .await
            }
        });
        entered.notified().await;
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&other, &first).unwrap();
        release.send(()).unwrap();

        // It refuses rather than open the other directory under the first one's slot.
        let err = creating.await.unwrap().unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Unavailable,
                ..
            }
        ));
        assert!(!other.join(DB_FILENAME).exists());
        shutdown_sqlite_signers(first_str).await.unwrap();
        shutdown_sqlite_signers(other.to_string_lossy().into_owned())
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_vault_failure_after_shutdown_answers_as_the_shutdown() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("locked").to_string_lossy().into_owned();
        env.create_signer_sqlite(
            id_vault.boxed(),
            store_dir.clone(),
            key_vault.boxed(),
            ORIGIN.into(),
        )
        .await
        .unwrap()
        .shutdown()
        .await
        .unwrap();
        let slot = StoreSlot::Sqlite(canonicalize_for_slot(&store_dir).unwrap());

        // A checkpoint whose key read fails after the shutdown answers `false`.
        let failing = Arc::new(TestVault {
            load_failure: Some(VaultFailure::Locked),
            ..Default::default()
        });
        let (entered, release) = failing.gate_next_load();
        let checkpointing =
            tokio::spawn(checkpoint_sqlite_store(store_dir.clone(), failing.boxed()));
        entered.notified().await;
        shutdown_sqlite_signers(store_dir.clone()).await.unwrap();
        release.send(()).unwrap();
        assert!(!checkpointing.await.unwrap().unwrap());

        // An open whose store key read fails after the shutdown asked it to close answers
        // as on a closed signer, not as a locked vault.
        let failing = Arc::new(TestVault {
            load_failure: Some(VaultFailure::Locked),
            ..Default::default()
        });
        let (entered, release) = failing.gate_next_load();
        let opening = tokio::spawn({
            let env = Arc::clone(&env);
            let (id_vault, failing) = (id_vault.boxed(), failing.boxed());
            let store_dir = store_dir.clone();
            async move { env.open_signer_sqlite(id_vault, store_dir, failing).await }
        });
        entered.notified().await;
        let shutting = tokio::spawn(shutdown_sqlite_signers(store_dir.clone()));
        until("the shutdown asked the open to stop", || {
            crate::signer::close_asked_on(&slot)
        })
        .await;
        release.send(()).unwrap();
        let err = opening.await.unwrap().unwrap_err();
        assert!(
            matches!(err, SignerFfiError::InvalidInput { ref reason } if reason == "the signer is closed"),
            "{err:?}"
        );
        shutting.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_sqlite_create_waiting_for_a_thread_is_stopped_by_shutdown() {
        let _alone = runtime::CALLS_FILLED.lock().await;
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();

        // A create on this directory, held once it has its place among the calls.
        let dir = tmp.path().join("queued");
        let store_dir = dir.to_string_lossy().into_owned();
        let (placed, go) = gate_place(canonicalize_for_slot(&store_dir).unwrap());
        let creating = tokio::spawn({
            let env = Arc::clone(&env);
            let (id_vault, key_vault) = (id_vault.boxed(), key_vault.boxed());
            let store_dir = store_dir.clone();
            async move {
                env.create_signer_sqlite(id_vault, store_dir, key_vault, ORIGIN.into())
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(60), placed.notified())
            .await
            .expect("the create never got its place");

        // Jobs of other work, one for each of the bindings' blocking threads, take a thread
        // or queue for one. The pool takes jobs in the order they came, so the create's,
        // which comes later, gets no thread while these are held.
        let (releases, held): (Vec<_>, Vec<_>) = (0..runtime::BLOCKING_THREADS)
            .map(|_| std::sync::mpsc::channel::<()>())
            .unzip();
        let jobs = runtime::run(move || async move {
            Ok(held
                .into_iter()
                .map(|held| {
                    tokio::task::spawn_blocking(move || {
                        let _ = held.recv_timeout(Duration::from_secs(30));
                    })
                })
                .collect::<Vec<_>>())
        })
        .await
        .unwrap();
        // The create goes on: its work queues for a thread.
        go.notify_one();

        // The shutdown answers at once, and the create stops having made nothing.
        let shut = tokio::time::timeout(
            Duration::from_secs(5),
            shutdown_sqlite_signers(store_dir.clone()),
        )
        .await;
        shut.expect("the shutdown waited for other directories' threads")
            .unwrap();
        assert!(matches!(
            creating.await.unwrap(),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert!(key_vault.held_bytes().is_none());
        assert!(!dir.exists());

        drop(releases);
        for job in jobs {
            job.await.unwrap();
        }
        // The create's place was freed: four calls run at once again.
        let (free_places, held) = tokio::sync::watch::channel(false);
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let mut holders = Vec::new();
        for _ in 0..4 {
            let (mut held, started) = (held.clone(), started.clone());
            holders.push(tokio::spawn(runtime::run_call(async move {
                started.send(()).unwrap();
                let _ = held.wait_for(|released| *released).await;
            })));
        }
        for _ in 0..4 {
            tokio::time::timeout(Duration::from_secs(10), starts.recv())
                .await
                .expect("a place stayed held");
        }
        free_places.send(true).unwrap();
        for holder in holders {
            holder.await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_create_reports_unreadable_database_before_making_a_key() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let tmp = tempfile::tempdir().unwrap();

        // A database path that isn't a regular file.
        let odd = tmp.path().join("odd");
        std::fs::create_dir_all(odd.join(DB_FILENAME)).unwrap();
        let mut cases = vec![odd.clone()];

        // A database the check can't read.
        #[cfg(unix)]
        let sealed = {
            use std::os::unix::fs::PermissionsExt;
            let sealed = tmp.path().join("sealed");
            std::fs::create_dir(&sealed).unwrap();
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
            cases.push(sealed.clone());
            sealed
        };

        for dir in &cases {
            let key_vault = Arc::new(TestVault::default());
            let err = env
                .create_signer_sqlite(
                    id_vault.boxed(),
                    dir.to_string_lossy().into_owned(),
                    key_vault.boxed(),
                    ORIGIN.into(),
                )
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                SignerFfiError::Store {
                    kind: StoreErrorKind::Unavailable,
                    ..
                }
            ));
            assert!(key_vault.held_bytes().is_none());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_checkpoint_store_active_and_busy() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing").to_string_lossy().into_owned();

        // Missing store fails Unavailable without creating files.
        let err = checkpoint_sqlite_store(missing, TestVault::with_bytes(vec![0x22; 32]).boxed())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Unavailable,
                ..
            }
        ));
        assert!(!tmp.path().join("missing").exists());

        let store_dir = tmp.path().join("db").to_string_lossy().into_owned();
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                key_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();

        // Checkpointing while a signer is active and idle succeeds.
        assert!(
            checkpoint_sqlite_store(store_dir.clone(), key_vault.boxed())
                .await
                .unwrap()
        );

        // When init.lock is held, checkpoint_sqlite_store returns Ok(false) immediately
        // instead of stalling on the default 5-second timeout.
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(tmp.path().join("db").join("locks").join("init.lock"))
            .unwrap();
        lock_file.try_lock().unwrap();
        let started = Instant::now();
        assert!(
            !checkpoint_sqlite_store(store_dir.clone(), key_vault.boxed())
                .await
                .unwrap()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        lock_file.unlock().unwrap();

        signer.shutdown().await.unwrap();

        assert!(
            checkpoint_sqlite_store(store_dir.clone(), key_vault.boxed())
                .await
                .unwrap()
        );

        let err = checkpoint_sqlite_store(
            store_dir.clone(),
            TestVault::with_bytes(vec![0x33; 32]).boxed(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::Store {
                kind: StoreErrorKind::Corrupt,
                ..
            }
        ));

        let err = checkpoint_sqlite_store(store_dir, Arc::new(TestVault::default()).boxed())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::StoreKey {
                kind: KeyFailure::Missing
            }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_invalid_inputs_and_reentry_refused() {
        let env = test_env();
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());

        for bad in ["", "bad\0path", "../escape", "/tmp/a/../b"] {
            assert!(matches!(
                env.create_signer_sqlite(
                    id_vault.boxed(),
                    bad.into(),
                    key_vault.boxed(),
                    ORIGIN.into()
                )
                .await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                env.open_signer_sqlite(id_vault.boxed(), bad.into(), key_vault.boxed())
                    .await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                shutdown_sqlite_signers(bad.into()).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                checkpoint_sqlite_store(bad.into(), key_vault.boxed()).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
        }

        // Calling back into the bindings from inside store_key_vault.load() is refused.
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().to_string_lossy().into_owned();
        let reentering_vault = Arc::new(TestVault {
            reentered: Some(Mutex::new(Vec::new())),
            reenter_dir: Some(store_dir.clone()),
            ..Default::default()
        });
        let signer = env
            .create_signer_sqlite(
                id_vault.boxed(),
                store_dir.clone(),
                reentering_vault.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        signer.shutdown().await.unwrap();

        let seen = reentering_vault.reentered.as_ref().unwrap().lock().unwrap();
        assert!(!seen.is_empty());
        assert!(
            seen.iter()
                .all(|err| matches!(err, Some(SignerFfiError::InvalidInput { .. })))
        );
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_end_to_end_enrollment_and_reopen() {
        use crate::FixtureService;
        use pubky_dispatch_core::enc::pubky_id;

        protocol::sample().unwrap();
        let seed = vec![0x42; 32];
        let id_vault = TestVault::with_bytes(seed.clone());
        let home = Arc::new(TestHomeserver::default());
        let service = FixtureService::new(seed, Box::new(home)).unwrap();
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("enrolled").to_string_lossy().into_owned();

        let signer = bind_signer_sqlite(
            service.signer_env_factory(),
            store_dir.clone(),
            key_vault.boxed(),
            id_vault.boxed(),
            Opener::Create(ORIGIN.into()),
        )
        .await
        .unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
        signer.resume().await.unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Signing);

        let identity = signer.identity().unwrap();
        let install_id = signer.install_id().unwrap();
        let id_str = pubky_id(identity.as_slice().try_into().unwrap());
        signer.shutdown().await.unwrap();

        assert!(
            checkpoint_sqlite_store(store_dir.clone(), key_vault.boxed())
                .await
                .unwrap()
        );

        // Verify no plaintext identity ID or origin appears on disk in the database file.
        let db_bytes = std::fs::read(tmp.path().join("enrolled").join(DB_FILENAME)).unwrap();
        assert!(
            !db_bytes
                .windows(id_str.len())
                .any(|w| w == id_str.as_bytes())
        );
        assert!(
            !db_bytes
                .windows(ORIGIN.len())
                .any(|w| w == ORIGIN.as_bytes())
        );

        let reopened = bind_signer_sqlite(
            service.signer_env_factory(),
            store_dir.clone(),
            key_vault.boxed(),
            id_vault.boxed(),
            Opener::Open,
        )
        .await
        .unwrap();
        assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
        assert_eq!(reopened.identity().unwrap(), identity);
        assert_eq!(reopened.install_id().unwrap(), install_id);
        shutdown_sqlite_signers(store_dir).await.unwrap();
    }

    /// A signing install on the built-in store in `dir`, at the scripted service.
    #[cfg(feature = "test-fixtures")]
    async fn sqlite_enrolled(
        service: &crate::FixtureService,
        id_vault: &Arc<TestVault>,
        dir: &str,
    ) -> (Arc<Signer>, Arc<TestVault>) {
        let key_vault = Arc::new(TestVault::default());
        let signer = bind_signer_sqlite(
            service.signer_env_factory(),
            dir.into(),
            key_vault.boxed(),
            id_vault.boxed(),
            Opener::Create(ORIGIN.into()),
        )
        .await
        .unwrap();
        signer.resume().await.unwrap();
        assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
        (signer, key_vault)
    }

    /// The fixture service of a fresh identity, with its Homeserver.
    #[cfg(feature = "test-fixtures")]
    fn restore_fixture() -> (
        Arc<crate::FixtureService>,
        Arc<TestHomeserver>,
        Arc<TestVault>,
    ) {
        protocol::sample().unwrap();
        let seed = vec![0x42; 32];
        let home = Arc::new(TestHomeserver::default());
        let service = crate::FixtureService::new(seed.clone(), Box::new(home.clone())).unwrap();
        (service, home, TestVault::with_bytes(seed))
    }

    #[cfg(feature = "test-fixtures")]
    async fn sqlite_restore(
        service: &crate::FixtureService,
        id_vault: &Arc<TestVault>,
        dir: &str,
        key_vault: &Arc<TestVault>,
        opener: Opener,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer_sqlite(
            service.signer_env_factory(),
            dir.into(),
            key_vault.boxed(),
            id_vault.boxed(),
            opener,
        )
        .await
    }

    #[cfg(feature = "test-fixtures")]
    fn refusal(result: Result<Arc<Signer>, SignerFfiError>) -> crate::RefusalKind {
        match result {
            Err(SignerFfiError::Refused { kind, .. }) => kind,
            Err(other) => panic!("not a refusal: {other:?}"),
            Ok(_) => panic!("not refused"),
        }
    }

    #[cfg(feature = "test-fixtures")]
    const CONFIRMED: crate::UserConfirmation = crate::UserConfirmation::ShownAndConfirmed;
    #[cfg(feature = "test-fixtures")]
    const DISCARDED: crate::RecordsDiscardedConfirmation =
        crate::RecordsDiscardedConfirmation::ShownAndConfirmed;

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_restore_on_an_empty_directory() {
        let (service, _, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
        let new_dir = tmp.path().join("new").to_string_lossy().into_owned();
        let (old, _) = sqlite_enrolled(&service, &id_vault, &old_dir).await;
        let key_vault = Arc::new(TestVault::default());
        let restored = sqlite_restore(
            &service,
            &id_vault,
            &new_dir,
            &key_vault,
            crate::restore::restore_new(CONFIRMED),
        )
        .await
        .unwrap();
        assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
        assert_ne!(restored.install_id().unwrap(), old.install_id().unwrap());
        let install = restored.install_id().unwrap();
        assert_eq!(key_vault.held_bytes().map(|key| key.len()), Some(32));
        shutdown_sqlite_signers(new_dir.clone()).await.unwrap();
        let reopened = sqlite_restore(&service, &id_vault, &new_dir, &key_vault, Opener::Open)
            .await
            .unwrap();
        assert_eq!(reopened.install_id().unwrap(), install);
        assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(new_dir).await.unwrap();
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_restore_that_fails_halfway_goes_on() {
        use pubky_dispatch_client::testing::Fault;
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

        let (service, home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
        let new_dir = tmp.path().join("new").to_string_lossy().into_owned();
        let (old, _) = sqlite_enrolled(&service, &id_vault, &old_dir).await;
        let key_vault = Arc::new(TestVault::default());
        let restore = || {
            sqlite_restore(
                &service,
                &id_vault,
                &new_dir,
                &key_vault,
                crate::restore::restore_new(CONFIRMED),
            )
        };

        // Refused before it took anything: the store key and the database stay, and the
        // opening is no longer registered.
        let backup = home
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH)
            .unwrap();
        assert_eq!(refusal(restore().await), crate::RefusalKind::NoBackup);
        let key = key_vault.held_bytes().unwrap();
        let db = tmp.path().join("new").join(DB_FILENAME);
        assert!(db.metadata().unwrap().len() > 0);
        let slot = StoreSlot::Sqlite(canonicalize_for_slot(&new_dir).unwrap());
        assert_eq!(crate::signer::open_stages(&slot), 0);

        // Failing once the backup's records are committed, before its version is delivered:
        // the records stay, the same call is refused as set up, and an open goes on.
        home.files
            .lock()
            .unwrap()
            .insert(SIGNER_BACKUP_PATH.into(), backup);
        service.fail_next(Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        assert!(restore().await.is_err());
        assert_eq!(key_vault.held_bytes().unwrap(), key);
        assert_eq!(crate::signer::open_stages(&slot), 0);
        assert_eq!(refusal(restore().await), crate::RefusalKind::AlreadySetUp);
        let reopened = sqlite_restore(&service, &id_vault, &new_dir, &key_vault, Opener::Open)
            .await
            .unwrap();
        reopened.resume().await.unwrap();
        assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
        assert_eq!(key_vault.held_bytes().unwrap(), key);
        assert!(matches!(
            old.set_record_max_age(Some(3_600)).await,
            Err(SignerFfiError::NotNamed { install }) if install == reopened.install_id().unwrap()
        ));
        shutdown_sqlite_signers(new_dir).await.unwrap();
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_restore_on_a_store_set_up_is_refused_and_changes_nothing() {
        let (service, _, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("set-up").to_string_lossy().into_owned();
        let (signer, key_vault) = sqlite_enrolled(&service, &id_vault, &dir).await;
        let install = signer.install_id().unwrap();
        let version = signer.identity_doc().await.unwrap().unwrap().version;
        shutdown_sqlite_signers(dir.clone()).await.unwrap();
        let key = key_vault.held_bytes().unwrap();
        let result = sqlite_restore(
            &service,
            &id_vault,
            &dir,
            &key_vault,
            crate::restore::restore_new(CONFIRMED),
        )
        .await;
        assert_eq!(refusal(result), crate::RefusalKind::AlreadySetUp);
        assert_eq!(key_vault.held_bytes().unwrap(), key);
        let reopened = sqlite_restore(&service, &id_vault, &dir, &key_vault, Opener::Open)
            .await
            .unwrap();
        assert_eq!(reopened.install_id().unwrap(), install);
        assert_eq!(
            reopened.identity_doc().await.unwrap().unwrap().version,
            version
        );
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    /// Put a state that doesn't read in place of the one `signer` keeps in `dir`, whose store
    /// it shuts down first.
    #[cfg(feature = "test-fixtures")]
    async fn sqlite_damage(signer: &Signer, dir: &str, key_vault: &TestVault) {
        use pubky_dispatch_client::store::{StateStore, WriteBatch};

        let identity: [u8; 32] = signer.identity().unwrap().try_into().unwrap();
        shutdown_sqlite_signers(dir.into()).await.unwrap();
        let store_key = take_store_key(&mut key_vault.held_bytes().unwrap()).unwrap();
        let store = SqliteStore::open_existing(dir, store_key).unwrap();
        let mut batch = WriteBatch::new();
        let ns = pubky_dispatch_signer::state::signer_namespace(&identity);
        batch.put(&ns, b"state".to_vec(), b"{".to_vec()).unwrap();
        store.commit(batch).unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_restore_over_unusable_replaces_damaged_records() {
        let (service, _, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("damaged").to_string_lossy().into_owned();
        let (signer, key_vault) = sqlite_enrolled(&service, &id_vault, &dir).await;
        sqlite_damage(&signer, &dir, &key_vault).await;
        assert!(
            sqlite_restore(&service, &id_vault, &dir, &key_vault, Opener::Open)
                .await
                .is_err()
        );
        let restored = sqlite_restore(
            &service,
            &id_vault,
            &dir,
            &key_vault,
            crate::restore::restore_over_unusable(DISCARDED),
        )
        .await
        .unwrap();
        assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_role_calls_on_an_empty_directory_and_over_damaged_records() {
        use crate::RestoreConfirmation::ByOwnAction;
        use crate::role::SignHere;

        for own in [true, false] {
            let (service, _, id_vault) = restore_fixture();
            let tmp = tempfile::tempdir().unwrap();
            let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
            let new_dir = tmp.path().join("new").to_string_lossy().into_owned();
            let (old, _) = sqlite_enrolled(&service, &id_vault, &old_dir).await;
            let key_vault = Arc::new(TestVault::default());
            let call = async |signer_id: Vec<u8>| {
                let call = if own {
                    SignHere::own(&signer_id, ByOwnAction).unwrap()
                } else {
                    SignHere::take_over(ByOwnAction)
                };
                bind_signer_sqlite(
                    service.signer_env_factory(),
                    new_dir.clone(),
                    key_vault.boxed(),
                    id_vault.boxed(),
                    call,
                )
                .await
                .unwrap()
            };

            // An empty directory: the store and its key are made.
            let old_install = old.install_id().unwrap();
            let restored = call(old_install.clone()).await;
            assert_eq!(restored.signer.status().unwrap(), SignerStatus::Signing);
            assert!(restored.cut_off.is_empty() && !restored.records_replaced);
            let install = restored.signer.install_id().unwrap();
            assert_ne!(install, old_install);
            let store_key = key_vault.held_bytes();
            assert_eq!(store_key.as_ref().map(Vec::len), Some(32));

            // Its records no longer read: they are replaced, in the same store.
            sqlite_damage(&restored.signer, &new_dir, &key_vault).await;
            let repaired = call(install).await;
            assert_eq!(repaired.signer.status().unwrap(), SignerStatus::Signing);
            assert!(repaired.cut_off.is_empty() && repaired.records_replaced);
            assert_eq!(key_vault.held_bytes(), store_key);
            shutdown_sqlite_signers(new_dir.clone()).await.unwrap();
            shutdown_sqlite_signers(old_dir).await.unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_restore_own_refuses_a_malformed_signer_id_before_the_store() {
        use std::sync::atomic::Ordering::SeqCst;

        let env = test_env();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new");
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let (id_loads, held) = (id_vault.loads.load(SeqCst), id_vault.held_bytes());
        for signer_id in [vec![], vec![7; 15], vec![7; 17]] {
            let refused = env
                .restore_own_sqlite(
                    id_vault.boxed(),
                    dir.to_string_lossy().into_owned(),
                    key_vault.boxed(),
                    signer_id,
                    crate::RestoreConfirmation::ByOwnAction,
                )
                .await;
            assert!(matches!(
                refused,
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("16 bytes")
            ));
        }
        assert!(key_vault.held_bytes().is_none());
        assert_eq!(key_vault.loads.load(SeqCst), 0);
        assert_eq!(id_vault.loads.load(SeqCst), id_loads);
        assert_eq!(id_vault.held_bytes(), held);
        assert!(!dir.exists());
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_restore_over_unusable_refuses_a_missing_database_or_key() {
        let (service, _, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty").to_string_lossy().into_owned();
        let over = |dir: String, key_vault: Arc<TestVault>| {
            let (service, id_vault) = (service.clone(), id_vault.clone());
            async move {
                sqlite_restore(
                    &service,
                    &id_vault,
                    &dir,
                    &key_vault,
                    crate::restore::restore_over_unusable(DISCARDED),
                )
                .await
            }
        };
        let key_vault = Arc::new(TestVault::default());
        let result = over(empty.clone(), key_vault.clone()).await;
        assert_eq!(refusal(result), crate::RefusalKind::NotSetUp);
        assert!(key_vault.held_bytes().is_none());
        assert!(!tmp.path().join("empty").join(DB_FILENAME).exists());

        let dir = tmp.path().join("set-up").to_string_lossy().into_owned();
        sqlite_enrolled(&service, &id_vault, &dir).await;
        shutdown_sqlite_signers(dir.clone()).await.unwrap();
        assert!(matches!(
            over(dir, Arc::new(TestVault::default())).await,
            Err(SignerFfiError::StoreKey {
                kind: KeyFailure::Missing
            })
        ));
    }

    /// A survey of a recovery with the key alone on the built-in store in `dir`.
    #[cfg(feature = "test-fixtures")]
    async fn sqlite_survey(
        service: &crate::FixtureService,
        id_vault: &Arc<TestVault>,
        dir: &str,
        key_vault: &Arc<TestVault>,
    ) -> Result<Arc<crate::NewKeyRecovery>, SignerFfiError> {
        crate::NewKeyRecovery::on_sqlite(
            [
                Box::new(service.signer_env_factory()),
                Box::new(service.signer_env_factory()),
            ],
            id_vault.boxed(),
            dir.into(),
            key_vault.boxed(),
            None,
        )
        .await
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_on_an_empty_directory() {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

        let (service, home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
        let new_dir = tmp.path().join("new").to_string_lossy().into_owned();
        let (old, _) = sqlite_enrolled(&service, &id_vault, &old_dir).await;
        home.files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
        let key_vault = Arc::new(TestVault::default());
        let recovery = sqlite_survey(&service, &id_vault, &new_dir, &key_vault)
            .await
            .unwrap();
        // The survey released the directory, and the store key stays for the recovery.
        assert_eq!(
            crate::signer::open_stages(&StoreSlot::Sqlite(
                canonicalize_for_slot(&new_dir).unwrap()
            )),
            0
        );
        let key = key_vault.held_bytes();
        assert_eq!(key.as_ref().map(|key| key.len()), Some(32));
        assert_eq!(recovery.survey().unwrap().signer, old.install_id().unwrap());
        let recovered = recovery.recover(Vec::new(), CONFIRMED).await.unwrap();
        assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
        assert_eq!(key_vault.held_bytes(), key);
        let install = recovered.install_id().unwrap();
        shutdown_sqlite_signers(new_dir.clone()).await.unwrap();
        let reopened = sqlite_restore(&service, &id_vault, &new_dir, &key_vault, Opener::Open)
            .await
            .unwrap();
        assert_eq!(reopened.install_id().unwrap(), install);
        shutdown_sqlite_signers(new_dir).await.unwrap();
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_on_a_store_set_up_is_refused() {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

        let (service, home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("set-up").to_string_lossy().into_owned();
        let (signer, key_vault) = sqlite_enrolled(&service, &id_vault, &dir).await;
        home.files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
        // While the signer is open, the directory is its own.
        assert!(
            sqlite_survey(&service, &id_vault, &dir, &key_vault)
                .await
                .is_err()
        );
        assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(dir.clone()).await.unwrap();
        let key = key_vault.held_bytes();
        let result = sqlite_survey(&service, &id_vault, &dir, &key_vault).await;
        assert!(matches!(
            result,
            Err(SignerFfiError::Refused {
                kind: crate::RefusalKind::AlreadySetUp,
                ..
            })
        ));
        assert_eq!(key_vault.held_bytes(), key);
        let reopened = sqlite_restore(&service, &id_vault, &dir, &key_vault, Opener::Open)
            .await
            .unwrap();
        assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_refuses_another_identitys_key_before_the_store_key() {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
        use std::sync::atomic::Ordering::SeqCst;

        let (service, home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
        let new_dir = tmp.path().join("new").to_string_lossy().into_owned();
        let _old = sqlite_enrolled(&service, &id_vault, &old_dir).await;
        home.files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
        let key_vault = Arc::new(TestVault::default());
        let recovery = sqlite_survey(&service, &id_vault, &new_dir, &key_vault)
            .await
            .unwrap();
        let (loads, key) = (key_vault.loads.load(SeqCst), key_vault.held_bytes());
        // The vault now holds another identity's key: refused, with the store key vault
        // never read, and nothing left opening on the directory.
        let surveyed = id_vault.held_bytes();
        *id_vault.held.lock().unwrap() = Some(vec![0x43; 32]);
        assert!(matches!(
            recovery.recover(Vec::new(), CONFIRMED).await,
            Err(SignerFfiError::Key {
                kind: crate::KeyFailure::Mismatch
            })
        ));
        assert_eq!(key_vault.loads.load(SeqCst), loads);
        assert_eq!(key_vault.held_bytes(), key);
        assert_eq!(
            crate::signer::open_stages(&StoreSlot::Sqlite(
                canonicalize_for_slot(&new_dir).unwrap()
            )),
            0
        );
        *id_vault.held.lock().unwrap() = surveyed;
        shutdown_sqlite_signers(new_dir).await.unwrap();
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[cfg(all(unix, feature = "test-fixtures"))]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_refuses_a_directory_that_resolves_elsewhere() {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

        let (service, home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
        let _old = sqlite_enrolled(&service, &id_vault, &old_dir).await;
        home.files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
        let (first, second) = (tmp.path().join("first"), tmp.path().join("second"));
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let dir = link.to_string_lossy().into_owned();
        let key_vault = Arc::new(TestVault::default());
        let recovery = sqlite_survey(&service, &id_vault, &dir, &key_vault)
            .await
            .unwrap();
        // The link now leads to another directory: the recovery confirmed for the first is
        // refused, and the second is left as it was.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        assert!(matches!(
            recovery.recover(Vec::new(), CONFIRMED).await,
            Err(SignerFfiError::InvalidInput { reason }) if reason.contains("survey again")
        ));
        assert_eq!(std::fs::read_dir(&second).unwrap().count(), 0);
        assert_eq!(
            crate::signer::open_stages(&StoreSlot::Sqlite(canonicalize_for_slot(&dir).unwrap())),
            0
        );
        // A fresh survey of the directory the link leads to now goes on.
        let recovered = sqlite_survey(&service, &id_vault, &dir, &key_vault)
            .await
            .unwrap()
            .recover(Vec::new(), CONFIRMED)
            .await
            .unwrap();
        assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(dir).await.unwrap();
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_survey_refuses_a_malformed_origin_before_the_store() {
        // As `create_signer_sqlite` does: before the store key vault is read or written, or
        // the directory made.
        use std::sync::atomic::Ordering::SeqCst;

        let env = test_env();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new");
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let err = env
            .survey_key_recovery_new_sqlite(
                id_vault.boxed(),
                dir.to_string_lossy().into_owned(),
                key_vault.boxed(),
                Some("not a valid origin".into()),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::InvalidData {
                kind: CoreFailure::Invalid
            }
        ));
        assert!(key_vault.held_bytes().is_none());
        assert_eq!(key_vault.loads.load(SeqCst), 0);
        assert!(!dir.exists());
    }

    /// A provider loss surveyed on the built-in store in `dir`, at the scripted service.
    #[cfg(feature = "test-fixtures")]
    async fn sqlite_loss(
        service: &crate::FixtureService,
        id_vault: &Arc<TestVault>,
        dir: &str,
        key_vault: &Arc<TestVault>,
    ) -> Result<Arc<crate::KeyProviderLoss>, SignerFfiError> {
        crate::KeyProviderLoss::on_sqlite(
            [
                Box::new(service.signer_env_factory()),
                Box::new(service.signer_env_factory()),
            ],
            id_vault.boxed(),
            dir.into(),
            key_vault.boxed(),
            ORIGIN.into(),
        )
        .await
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_provider_loss_with_key_declares_on_a_new_directory() {
        let (service, _home, id_vault) = restore_fixture();
        let key_vault = Arc::new(TestVault::default());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new").to_string_lossy().into_owned();
        let loss = sqlite_loss(&service, &id_vault, &dir, &key_vault)
            .await
            .unwrap();
        let shown = loss.survey().unwrap();
        assert_eq!(
            shown.kind,
            crate::KeyRecoveryKindView::ProviderLoss { lost: None }
        );
        let recovered = loss.declare(Vec::new(), CONFIRMED).await.unwrap();
        assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_provider_loss_with_key_takes_a_directory_set_up() {
        let (service, _home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("set-up").to_string_lossy().into_owned();
        let (signer, key_vault) = sqlite_enrolled(&service, &id_vault, &dir).await;
        let install = signer.install_id().unwrap();
        shutdown_sqlite_signers(dir.clone()).await.unwrap();
        let loss = sqlite_loss(&service, &id_vault, &dir, &key_vault)
            .await
            .unwrap();
        let recovered = loss.declare(Vec::new(), CONFIRMED).await.unwrap();
        assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
        assert_eq!(recovered.install_id().unwrap(), install);
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_provider_loss_with_key_declares_over_damaged_records() {
        let (service, _home, id_vault) = restore_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("damaged").to_string_lossy().into_owned();
        let (signer, key_vault) = sqlite_enrolled(&service, &id_vault, &dir).await;
        sqlite_damage(&signer, &dir, &key_vault).await;
        let loss = sqlite_loss(&service, &id_vault, &dir, &key_vault)
            .await
            .unwrap();
        let recovered = loss.declare(Vec::new(), CONFIRMED).await.unwrap();
        assert_eq!(recovered.status().unwrap(), SignerStatus::Signing);
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_provider_loss_survey_refuses_a_malformed_origin_before_the_store() {
        // As `create_signer_sqlite` does: before the store key vault is read or written, or
        // the directory made.
        use std::sync::atomic::Ordering::SeqCst;

        let env = test_env();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new");
        let id_vault = new_identity_vault().await;
        let key_vault = Arc::new(TestVault::default());
        let err = env
            .survey_provider_loss_with_key_sqlite(
                id_vault.boxed(),
                dir.to_string_lossy().into_owned(),
                key_vault.boxed(),
                "not a valid origin".into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SignerFfiError::InvalidData {
                kind: CoreFailure::Invalid
            }
        ));
        assert!(key_vault.held_bytes().is_none());
        assert_eq!(key_vault.loads.load(SeqCst), 0);
        assert!(!dir.exists());
    }

    /// The host's Homeserver object over `home`, which tells where its last reference went:
    /// off the runtime workers or not.
    #[cfg(feature = "test-fixtures")]
    struct WatchedHome {
        home: Arc<TestHomeserver>,
        dropped: std::sync::mpsc::Sender<bool>,
    }

    #[cfg(feature = "test-fixtures")]
    #[async_trait::async_trait]
    impl HostHomeserver for WatchedHome {
        async fn get(
            &self,
            path: String,
            limit: u64,
        ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            HostHomeserver::get(&self.home, path, limit).await
        }
        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            HostHomeserver::put(&self.home, path, bytes).await
        }
        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            HostHomeserver::delete(&self.home, path).await
        }
    }

    #[cfg(feature = "test-fixtures")]
    impl Drop for WatchedHome {
        fn drop(&mut self) {
            // Not inside a task a worker polls: on a thread given to the work.
            let off_the_workers = tokio::task::try_id().is_none() || runtime::on_own_thread();
            let _ = self.dropped.send(off_the_workers);
        }
    }

    /// A recovery surveyed for `dir`, whose host then dropped its environment and the signer
    /// it enrolled with: the handle holds the last reference to the Homeserver object, which
    /// tells where it goes. Returns the handle, that report, and the enrolled directory.
    #[cfg(feature = "test-fixtures")]
    async fn surveyed_with_the_environment_gone(
        tmp: &Path,
        dir: &str,
    ) -> (
        Arc<crate::NewKeyRecovery>,
        std::sync::mpsc::Receiver<bool>,
        String,
    ) {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

        protocol::sample().unwrap();
        let seed = vec![0x42; 32];
        let home = Arc::new(TestHomeserver::default());
        let (told, dropped) = std::sync::mpsc::channel();
        let service = crate::FixtureService::new(
            seed.clone(),
            Box::new(WatchedHome {
                home: home.clone(),
                dropped: told,
            }),
        )
        .unwrap();
        let id_vault = TestVault::with_bytes(seed);
        let old_dir = tmp.join("old").to_string_lossy().into_owned();
        let (old, _) = sqlite_enrolled(&service, &id_vault, &old_dir).await;
        home.files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
        let recovery = sqlite_survey(&service, &id_vault, dir, &Arc::new(TestVault::default()))
            .await
            .unwrap();
        shutdown_sqlite_signers(old_dir.clone()).await.unwrap();
        drop((old, service));
        assert!(dropped.try_recv().is_err(), "the handle no longer holds it");
        (recovery, dropped, old_dir)
    }

    #[cfg(all(unix, feature = "test-fixtures"))]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_refused_another_directory_lets_the_homeserver_go_off_the_workers()
     {
        let tmp = tempfile::tempdir().unwrap();
        let (first, second) = (tmp.path().join("first"), tmp.path().join("second"));
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let dir = link.to_string_lossy().into_owned();
        let (recovery, dropped, old_dir) =
            surveyed_with_the_environment_gone(tmp.path(), &dir).await;
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        assert!(matches!(
            recovery.recover(Vec::new(), CONFIRMED).await,
            Err(SignerFfiError::InvalidInput { reason }) if reason.contains("survey again")
        ));
        assert_eq!(
            dropped.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the Homeserver object was let go on a runtime worker"
        );
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_key_recovery_stopped_before_it_starts_lets_the_homeserver_go_off_the_workers()
     {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new").to_string_lossy().into_owned();
        let (recovery, dropped, old_dir) =
            surveyed_with_the_environment_gone(tmp.path(), &dir).await;
        // A shutdown of the directory begins while the recovery resolves it: the recovery
        // never starts.
        let (entered, release) = gate_resolving(&dir);
        let recovering = tokio::spawn(async move { recovery.recover(Vec::new(), CONFIRMED).await });
        entered.notified().await;
        shutdown_sqlite_signers(dir.clone()).await.unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            recovering.await.unwrap(),
            Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
        ));
        assert_eq!(
            dropped.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the Homeserver object was let go on a runtime worker"
        );
        shutdown_sqlite_signers(old_dir).await.unwrap();
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_shutdown_stops_a_restore_and_releases_its_lock() {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

        // A restore on a new directory, and one over the damaged records of the directory
        // of an install that was shut down, each stopped where it reads the backup.
        for over_unusable in [false, true] {
            let RestoreCase {
                service,
                home,
                id_vault,
                tmp: _tmp,
                old,
                old_dir,
                dir,
                key_vault,
                opener,
            } = RestoreCase::new(over_unusable).await;
            let files = home.files.lock().unwrap().clone();
            *home.hold.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
            let restoring = tokio::spawn({
                let (service, id_vault, key_vault, dir) = (
                    service.clone(),
                    id_vault.clone(),
                    key_vault.clone(),
                    dir.clone(),
                );
                async move { sqlite_restore(&service, &id_vault, &dir, &key_vault, opener()).await }
            });
            home.entered.notified().await;
            tokio::time::timeout(Duration::from_secs(5), shutdown_sqlite_signers(dir.clone()))
                .await
                .expect("the shutdown answered promptly")
                .unwrap();
            assert!(matches!(
                restoring.await.unwrap(),
                Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")
            ));
            let slot = StoreSlot::Sqlite(canonicalize_for_slot(&dir).unwrap());
            assert_eq!(crate::signer::open_stages(&slot), 0);
            // Nothing was published, and an install that signs goes on signing.
            assert_eq!(*home.files.lock().unwrap(), files);
            if !over_unusable {
                assert_eq!(old.status().unwrap(), SignerStatus::Signing);
            }
            // The namespace's file lock is free: the same restore takes it and runs to its
            // end.
            let restored = sqlite_restore(&service, &id_vault, &dir, &key_vault, opener())
                .await
                .unwrap();
            assert_eq!(restored.status().unwrap(), SignerStatus::Signing);
            shutdown_sqlite_signers(dir).await.unwrap();
            shutdown_sqlite_signers(old_dir).await.unwrap();
        }
    }

    /// A restore on a new directory, or one over the damaged records of the directory of an
    /// install that was shut down.
    #[cfg(feature = "test-fixtures")]
    struct RestoreCase {
        service: Arc<crate::FixtureService>,
        home: Arc<TestHomeserver>,
        id_vault: Arc<TestVault>,
        tmp: tempfile::TempDir,
        old: Arc<Signer>,
        old_dir: String,
        dir: String,
        key_vault: Arc<TestVault>,
        opener: fn() -> Opener,
    }

    #[cfg(feature = "test-fixtures")]
    impl RestoreCase {
        async fn new(over_unusable: bool) -> Self {
            use pubky_dispatch_client::store::{StateStore, WriteBatch};

            let (service, home, id_vault) = restore_fixture();
            let tmp = tempfile::tempdir().unwrap();
            let old_dir = tmp.path().join("old").to_string_lossy().into_owned();
            let (old, old_key_vault) = sqlite_enrolled(&service, &id_vault, &old_dir).await;
            let (dir, key_vault, opener): (String, Arc<TestVault>, fn() -> Opener) =
                if over_unusable {
                    let identity: [u8; 32] = old.identity().unwrap().try_into().unwrap();
                    shutdown_sqlite_signers(old_dir.clone()).await.unwrap();
                    let store_key =
                        take_store_key(&mut old_key_vault.held_bytes().unwrap()).unwrap();
                    let store = SqliteStore::open_existing(&old_dir, store_key).unwrap();
                    let mut batch = WriteBatch::new();
                    let ns = pubky_dispatch_signer::state::signer_namespace(&identity);
                    batch.put(&ns, b"state".to_vec(), b"{".to_vec()).unwrap();
                    store.commit(batch).unwrap();
                    (old_dir.clone(), old_key_vault, || {
                        crate::restore::restore_over_unusable(DISCARDED)
                    })
                } else {
                    let new_dir = tmp.path().join("new").to_string_lossy().into_owned();
                    (new_dir, Arc::new(TestVault::default()), || {
                        crate::restore::restore_new(CONFIRMED)
                    })
                };
            Self {
                service,
                home,
                id_vault,
                tmp,
                old,
                old_dir,
                dir,
                key_vault,
                opener,
            }
        }
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_shutdown_wins_over_a_homeserver_answer_ready_with_it() {
        use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};
        const PROMPTLY: Duration = Duration::from_secs(5);

        // As on a host store: each Homeserver answer a restore waits for is ready on the
        // same wake as a close of the directory's signers, and the close wins, on a new
        // directory and over unusable records.
        for over_unusable in [false, true] {
            for (write, path, there) in [
                (false, SIGNER_BACKUP_PATH, true),
                (false, SIGNER_BACKUP_PATH, false),
                (true, SIGNER_BACKUP_PATH, true),
                (true, IDENTITY_PATH, true),
            ] {
                let RestoreCase {
                    service,
                    home,
                    id_vault,
                    tmp: _tmp,
                    old,
                    old_dir,
                    dir,
                    key_vault,
                    opener,
                } = RestoreCase::new(over_unusable).await;
                if !there {
                    home.files
                        .lock()
                        .unwrap()
                        .remove(SIGNER_BACKUP_PATH)
                        .unwrap();
                }
                let files = home.files.lock().unwrap().clone();
                home.begun.lock().unwrap().clear();
                *home.with_the_close.lock().unwrap() = Some((write, path.into(), dir.clone()));
                let answer = tokio::time::timeout(
                    PROMPTLY,
                    sqlite_restore(&service, &id_vault, &dir, &key_vault, opener()),
                )
                .await
                .expect("the restore answered promptly");
                let case =
                    format!("over_unusable={over_unusable} {path} write={write} there={there}");
                assert!(
                    matches!(&answer, Err(SignerFfiError::InvalidInput { reason }) if reason.contains("closed")),
                    "{case}: {:?}",
                    answer.as_ref().err()
                );
                // The shutdown the held call asked for answers once the restore let go of
                // the store, its own thread included.
                let closing = tokio::time::timeout(PROMPTLY, async {
                    loop {
                        if let Some(closing) = home.closing.lock().unwrap().take() {
                            break closing;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("the held call asked for the shutdown");
                tokio::task::spawn_blocking(move || closing.join().unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let slot = StoreSlot::Sqlite(canonicalize_for_slot(&dir).unwrap());
                assert_eq!(crate::signer::open_stages(&slot), 0);
                // No write began after the held call.
                let begun = home.begun.lock().unwrap().clone();
                if write {
                    assert_eq!(begun.last().map(String::as_str), Some(path), "{case}");
                } else {
                    assert_eq!(begun, Vec::<String>::new(), "{case}");
                    assert_eq!(*home.files.lock().unwrap(), files, "{case}");
                    if !over_unusable {
                        assert_eq!(old.status().unwrap(), SignerStatus::Signing);
                    }
                }
                shutdown_sqlite_signers(dir).await.unwrap();
                shutdown_sqlite_signers(old_dir).await.unwrap();
            }
        }
    }

    /// A take-over on the built-in store, interrupted before its delivery's answer, goes on
    /// after the store is closed and reopened with its key, and only with it (Dispatch wire
    /// 3.12); then the signer reopens as an ordinary one.
    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_take_over_interrupted_resumes_after_a_reopen() {
        use crate::hand_over::{self, tests as fixture};
        use crate::test_host::MemoryHost;
        use crate::{TakeOverError, UserConfirmation};

        let (service, _, old_vault) = fixture::world();
        let old = service
            .create_signer_with_joined_apps(
                old_vault.boxed(),
                MemoryHost::default().boxed(),
                ORIGIN.into(),
                1,
            )
            .await
            .unwrap();
        let (one_time, request) = fixture::asked(&service, 0).await;
        old.hand_over_to(request, UserConfirmation::ShownAndConfirmed)
            .await
            .unwrap();
        let identity = old.identity().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new").to_string_lossy().into_owned();
        let key_vault = fixture::TestVault::empty();
        let vault = fixture::TestVault::empty();
        let app_keys = || fixture::TestVault::holding(fixture::app_keys(0)).boxed();

        service.lose_next_identity_answer();
        let receive = hand_over::Receiving::receive(
            service.joined_app_receiving(0).unwrap(),
            app_keys(),
            one_time.boxed(),
        )
        .unwrap();
        let interrupted = hand_over::bind_receiving_sqlite(
            service.signer_env_factory(),
            dir.clone(),
            key_vault.boxed(),
            vault.boxed(),
            receive,
        )
        .await
        .unwrap_err();
        assert!(matches!(interrupted, TakeOverError::Failed { .. }));
        assert_eq!(key_vault.held().map(|key| key.len()), Some(32));
        assert_eq!(
            vault.held(),
            None,
            "not before the delivery is known to have won"
        );
        shutdown_sqlite_signers(dir.clone()).await.unwrap();

        // The encrypted store doesn't open without its key, and is left as it was.
        let resume = || hand_over::Receiving::resume(identity.clone(), one_time.boxed());
        let without_key = hand_over::bind_receiving_sqlite(
            service.signer_env_factory(),
            dir.clone(),
            fixture::TestVault::empty().boxed(),
            vault.boxed(),
            resume().unwrap(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            without_key,
            TakeOverError::Failed {
                error: SignerFfiError::StoreKey {
                    kind: KeyFailure::Missing
                }
            }
        ));

        let new = hand_over::bind_receiving_sqlite(
            service.signer_env_factory(),
            dir.clone(),
            key_vault.boxed(),
            vault.boxed(),
            resume().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        assert_eq!(vault.held(), Some(fixture::SEED.to_vec()));
        let install = new.install_id().unwrap();
        shutdown_sqlite_signers(dir.clone()).await.unwrap();

        let reopened = bind_signer_sqlite(
            service.signer_env_factory(),
            dir.clone(),
            key_vault.boxed(),
            vault.boxed(),
            Opener::Open,
        )
        .await
        .unwrap();
        assert_eq!(reopened.install_id().unwrap(), install);
        assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
        assert!(matches!(
            old.resume().await.unwrap_err(),
            SignerFfiError::HandedOver { .. }
        ));
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    /// A shutdown of the directory while a take-over's app-key read waits on the user
    /// stops it once the read returns, before the store key's vault is read (Dispatch wire
    /// 3.12): a second prompt never holds the shutdown up.
    #[cfg(feature = "test-fixtures")]
    #[tokio::test]
    async fn test_sqlite_take_over_shutdown_during_the_app_key_read_reads_no_store_key() {
        use crate::hand_over::tests as fixture;
        use crate::test_host::MemoryHost;
        use crate::{TakeOverError, UserConfirmation};

        let wait = Duration::from_secs(10);
        let (service, _, old_vault) = fixture::world();
        let old = service
            .create_signer_with_joined_apps(
                old_vault.boxed(),
                MemoryHost::default().boxed(),
                ORIGIN.into(),
                1,
            )
            .await
            .unwrap();
        let (one_time, request) = fixture::asked(&service, 0).await;
        old.hand_over_to(request, UserConfirmation::ShownAndConfirmed)
            .await
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new").to_string_lossy().into_owned();
        let key_vault = fixture::TestVault::empty();
        let vault = fixture::TestVault::empty();
        let (app_keys_vault, entered, release) = fixture::HeldVault::new();
        let receiving = {
            let (service, dir) = (service.clone(), dir.clone());
            let (key_vault, vault) = (key_vault.clone(), vault.clone());
            let app = service.joined_app_receiving(0).unwrap();
            tokio::spawn(async move {
                let call = crate::hand_over::Receiving::receive(
                    app,
                    Box::new(app_keys_vault),
                    one_time.boxed(),
                )
                .unwrap();
                crate::hand_over::bind_receiving_sqlite(
                    service.signer_env_factory(),
                    dir,
                    key_vault.boxed(),
                    vault.boxed(),
                    call,
                )
                .await
            })
        };
        tokio::time::timeout(wait, entered.notified())
            .await
            .unwrap();
        let shutdown = tokio::spawn(shutdown_sqlite_signers(dir.clone()));
        let slot = StoreSlot::Sqlite(canonicalize_for_slot(&dir).unwrap());
        let until = std::time::Instant::now() + wait;
        while !crate::signer::close_asked_on(&slot) {
            assert!(
                std::time::Instant::now() < until,
                "the shutdown never asked"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
        assert!(matches!(stopped, Err(TakeOverError::Failed { .. })));
        assert_eq!(key_vault.loads(), 0, "the store key's vault wasn't read");
        assert_eq!(key_vault.held(), None);
        assert_eq!(vault.held(), None);
    }

    /// A take-over on the built-in store whose fetch of the hand-over fails keeps nothing to
    /// resume, though the store key and the database may be made (Dispatch wire 3.12): a
    /// resume answers `NotSetUp`, and receiving it again takes the identity over.
    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_take_over_fetch_failure_is_received_again() {
        use crate::hand_over::{self, tests as fixture};
        use crate::test_host::MemoryHost;
        use crate::{TakeOverError, UserConfirmation};
        use pubky_dispatch_client::testing::Fault;

        let (service, _, old_vault) = fixture::world();
        let old = service
            .create_signer_with_joined_apps(
                old_vault.boxed(),
                MemoryHost::default().boxed(),
                ORIGIN.into(),
                1,
            )
            .await
            .unwrap();
        let (one_time, request) = fixture::asked(&service, 0).await;
        old.hand_over_to(request, UserConfirmation::ShownAndConfirmed)
            .await
            .unwrap();
        let identity = old.identity().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new").to_string_lossy().into_owned();
        let key_vault = fixture::TestVault::empty();
        let vault = fixture::TestVault::empty();
        let app_keys = || fixture::TestVault::holding(fixture::app_keys(0)).boxed();
        let receive = || {
            hand_over::bind_receiving_sqlite(
                service.signer_env_factory(),
                dir.clone(),
                key_vault.boxed(),
                vault.boxed(),
                hand_over::Receiving::receive(
                    service.joined_app_receiving(0).unwrap(),
                    app_keys(),
                    one_time.boxed(),
                )
                .unwrap(),
            )
        };

        service.fail_next(Fault::Unreachable {
            path: "/handover".into(),
            after: 0,
        });
        assert!(matches!(
            receive().await.unwrap_err(),
            TakeOverError::Failed { .. }
        ));
        assert!(key_vault.held().is_some(), "the store key was made");
        let db = std::path::Path::new(&dir).join(DB_FILENAME);
        assert!(db.exists(), "the database was made");
        let resumed = hand_over::bind_receiving_sqlite(
            service.signer_env_factory(),
            dir.clone(),
            key_vault.boxed(),
            vault.boxed(),
            hand_over::Receiving::resume(identity, one_time.boxed()).unwrap(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            resumed,
            TakeOverError::Failed {
                error: SignerFfiError::Refused {
                    kind: crate::RefusalKind::NotSetUp,
                    ..
                }
            }
        ));
        let new = receive().await.unwrap();
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        assert_eq!(vault.held(), Some(fixture::SEED.to_vec()));
        shutdown_sqlite_signers(dir).await.unwrap();
    }

    /// A hand-over on the built-in store whose answer was lost is kept across a close and a
    /// reopen of the encrypted store, sent again, and aborted (Dispatch wire 3.12).
    #[cfg(feature = "test-fixtures")]
    #[tokio::test(flavor = "current_thread")]
    async fn test_sqlite_hand_over_kept_across_a_reopen_then_aborted() {
        use crate::hand_over::tests as fixture;
        use crate::{HandOverAbortOutcome, UserConfirmation};

        let (service, _, old_vault) = fixture::world();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("old").to_string_lossy().into_owned();
        let key_vault = fixture::TestVault::empty();
        let open = |opener| {
            bind_signer_sqlite(
                service.signer_env_factory(),
                dir.clone(),
                key_vault.boxed(),
                old_vault.boxed(),
                opener,
            )
        };
        let old = open(Opener::Create(ORIGIN.into())).await.unwrap();
        old.resume().await.unwrap();
        service.join_apps(&old, 1).await.unwrap();
        let app_id = service.joined_app_ids()[0].clone();
        let handed = old.identity_doc().await.unwrap().unwrap();
        service.lose_next_hand_over_answer();
        let (_one_time, request) = fixture::asked(&service, 0).await;
        old.hand_over_to(request, UserConfirmation::ShownAndConfirmed)
            .await
            .unwrap_err();
        shutdown_sqlite_signers(dir.clone()).await.unwrap();

        let reopened = open(Opener::Open).await.unwrap();
        assert_eq!(
            reopened.status().unwrap(),
            SignerStatus::HandingOver { to_app: app_id }
        );
        reopened.resume().await.unwrap();
        let outcome = reopened
            .abort_hand_over(UserConfirmation::ShownAndConfirmed)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            HandOverAbortOutcome::Aborted {
                version: handed.version + 2
            }
        );
        assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
        assert_eq!(old_vault.held(), Some(fixture::SEED.to_vec()));
        shutdown_sqlite_signers(dir).await.unwrap();
    }
}
