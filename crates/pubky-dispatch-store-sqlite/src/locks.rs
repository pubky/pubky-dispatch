//! Cross-process exclusive namespace locks backed by OS file locks (`std::fs::File::try_lock`).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use pubky_dispatch_client::store::{AcquireOutcome, StoreError, StoreLease, StoreOwner};

const TX_LOCK_FILENAME: &str = "transaction.lock";
const INITIAL_BACKOFF: Duration = Duration::from_millis(1);
const MAX_BACKOFF: Duration = Duration::from_millis(25);

/// Open a lock file without ever replacing or truncating its inode.
pub(crate) fn open_lock_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Guard for a bounded exclusive lock (store initialization or unowned commit serialization).
pub(crate) struct BoundedLockGuard {
    file: File,
}

impl BoundedLockGuard {
    pub(crate) fn lock_timeout(path: &Path, timeout: Duration) -> std::io::Result<Self> {
        let file = open_lock_file(path)?;
        let deadline = Instant::now().checked_add(timeout);
        let mut backoff = INITIAL_BACKOFF;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if deadline.is_some_and(|limit| now >= limit) {
                        return Err(IoError::new(
                            ErrorKind::TimedOut,
                            "timed out waiting for store lock",
                        ));
                    }
                    let sleep_for = match deadline {
                        Some(limit) => backoff.min(limit.saturating_duration_since(now)),
                        None => backoff,
                    };
                    if !sleep_for.is_zero() {
                        std::thread::sleep(sleep_for);
                    }
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                }
                Err(TryLockError::Error(err)) => return Err(err),
            }
        }
    }
}

impl Drop for BoundedLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Temporary exclusive namespace lock held only for the duration of an unowned `commit`.
pub(crate) struct TempNamespaceLock {
    file: File,
}

impl Drop for TempNamespaceLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Exclusive ownership lease for one namespace, released only when its last holder drops.
pub(crate) struct SqliteLease {
    file: File,
    ns: String,
    owner: StoreOwner,
    table: Weak<LockTable>,
}

impl StoreLease for SqliteLease {}

impl Drop for SqliteLease {
    fn drop(&mut self) {
        // Release the OS file lock BEFORE taking `table.active` so another `acquire()` or
        // `lock_unowned()` on this handle that sees `strong_count() == 0` never observes a
        // transient `WouldBlock` while `Drop` waits for the mutex. Explicitly unlocking also
        // frees the lock immediately if a subprocess briefly inherited the descriptor.
        let _ = self.file.unlock();
        if let Some(table) = self.table.upgrade() {
            let mut active = table.active.lock();
            if active
                .get(&self.ns)
                .is_some_and(|(owner, weak)| *owner == self.owner && weak.strong_count() == 0)
            {
                active.remove(&self.ns);
            }
        }
    }
}

/// Tracks active namespace leases in this store handle and coordinates OS lock files.
pub(crate) struct LockTable {
    locks_dir: PathBuf,
    lock_timeout: Duration,
    active: Mutex<BTreeMap<String, (StoreOwner, Weak<SqliteLease>)>>,
}

impl LockTable {
    pub(crate) fn new(locks_dir: PathBuf, lock_timeout: Duration) -> Self {
        Self {
            locks_dir,
            lock_timeout,
            active: Mutex::new(BTreeMap::new()),
        }
    }

    /// Atomically acquire exclusive ownership of `ns` across handles, threads, and processes.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        ns: &str,
        lock_filename: &str,
        owner: StoreOwner,
    ) -> Result<AcquireOutcome, StoreError> {
        // Serialize briefly with unowned commits under a bounded timeout so a slow unowned
        // commit never stalls FFI blocking pools indefinitely.
        let _tx = BoundedLockGuard::lock_timeout(
            &self.locks_dir.join(TX_LOCK_FILENAME),
            self.lock_timeout,
        )
        .map_err(|_| StoreError::Unavailable)?;
        let mut active = self.active.lock();
        if let Some((_, weak)) = active.get(ns) {
            if weak.strong_count() > 0 {
                return Ok(AcquireOutcome::Busy);
            }
            active.remove(ns);
        }
        let file = open_lock_file(&self.locks_dir.join(lock_filename))
            .map_err(|_| StoreError::Unavailable)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(AcquireOutcome::Busy),
            Err(TryLockError::Error(_)) => return Err(StoreError::Unavailable),
        }
        let lease = Arc::new(SqliteLease {
            file,
            ns: ns.to_owned(),
            owner,
            table: Arc::downgrade(self),
        });
        active.insert(ns.to_owned(), (owner, Arc::downgrade(&lease)));
        Ok(AcquireOutcome::Acquired(lease))
    }

    /// Upgrade and return the live lease if `owner` currently owns `ns` through this handle.
    pub(crate) fn hold_owner(&self, ns: &str, owner: StoreOwner) -> Option<Arc<SqliteLease>> {
        let active = self.active.lock();
        active
            .get(ns)
            .filter(|(held, _)| *held == owner)
            .and_then(|(_, weak)| weak.upgrade())
    }

    /// Serialize an unowned `commit` across threads and processes, and verify that none of its
    /// namespaces are currently owned (`StoreError::InUse`).
    ///
    /// `namespaces` must be deduplicated and sorted to avoid lock-ordering deadlocks.
    pub(crate) fn lock_unowned(
        &self,
        namespaces: &[(String, String)],
    ) -> Result<(BoundedLockGuard, Vec<TempNamespaceLock>), StoreError> {
        let tx = BoundedLockGuard::lock_timeout(
            &self.locks_dir.join(TX_LOCK_FILENAME),
            self.lock_timeout,
        )
        .map_err(|_| StoreError::Unavailable)?;
        let active = self.active.lock();
        for (ns, _) in namespaces {
            if active
                .get(ns)
                .is_some_and(|(_, weak)| weak.strong_count() > 0)
            {
                return Err(StoreError::InUse);
            }
        }
        let mut guards = Vec::with_capacity(namespaces.len());
        for (_, lock_filename) in namespaces {
            let file = open_lock_file(&self.locks_dir.join(lock_filename))
                .map_err(|_| StoreError::Unavailable)?;
            match file.try_lock() {
                Ok(()) => guards.push(TempNamespaceLock { file }),
                Err(TryLockError::WouldBlock) => return Err(StoreError::InUse),
                Err(TryLockError::Error(_)) => return Err(StoreError::Unavailable),
            }
        }
        Ok((tx, guards))
    }
}
