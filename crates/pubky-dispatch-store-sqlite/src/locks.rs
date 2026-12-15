//! Cross-process exclusive namespace locks backed by OS file locks (`std::fs::File::try_lock`).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use parking_lot::Mutex;
use pubky_dispatch_client::store::{AcquireOutcome, StoreError, StoreLease, StoreOwner};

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

const TX_LOCK_FILENAME: &str = "transaction.lock";

/// Guard for a short-lived blocking lock (such as store initialization or unowned commit
/// serialization).
pub(crate) struct BlockingLockGuard {
    file: File,
}

impl BlockingLockGuard {
    pub(crate) fn lock(path: &Path) -> std::io::Result<Self> {
        let file = open_lock_file(path)?;
        file.lock()?;
        Ok(Self { file })
    }
}

impl Drop for BlockingLockGuard {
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
        if let Some(table) = self.table.upgrade() {
            let mut active = table.active.lock();
            // Explicitly unlock before dropping the handle so any subprocess that briefly
            // inherited the descriptor does not keep the OS lock held.
            let _ = self.file.unlock();
            if active
                .get(&self.ns)
                .is_some_and(|(owner, _)| *owner == self.owner)
            {
                active.remove(&self.ns);
            }
        } else {
            let _ = self.file.unlock();
        }
    }
}

/// Tracks active namespace leases in this store handle and coordinates OS lock files.
pub(crate) struct LockTable {
    locks_dir: PathBuf,
    active: Mutex<BTreeMap<String, (StoreOwner, Weak<SqliteLease>)>>,
}

impl LockTable {
    pub(crate) fn new(locks_dir: PathBuf) -> Self {
        Self {
            locks_dir,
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
        // Serialize briefly with unowned commits so a transient unowned commit does not cause a
        // spurious `Busy`, and an unowned commit cannot race past an acquisition.
        let _tx = BlockingLockGuard::lock(&self.locks_dir.join(TX_LOCK_FILENAME))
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
    ) -> Result<(BlockingLockGuard, Vec<TempNamespaceLock>), StoreError> {
        let tx = BlockingLockGuard::lock(&self.locks_dir.join(TX_LOCK_FILENAME))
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
