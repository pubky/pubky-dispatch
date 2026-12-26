//! A fault-injecting [`StateStore`] for crash tests. Test builds only (`test-support`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::{AcquireOutcome, CommitOutcome, StateStore, StoreError, StoreOwner, WriteBatch};

/// What a [`FaultStore`] does at its `n`th commit, counting from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Pass every call through.
    None,
    /// The `n`th commit fails with [`StoreError::Unavailable`] and applies nothing; later
    /// calls pass through.
    FailBefore(u64),
    /// The `n`th commit is applied, then answers [`StoreError::Unknown`]; later calls pass
    /// through.
    FailAfter(u64),
    /// The process stops before the `n`th commit: it applies nothing, and it and every
    /// later call fail with [`StoreError::Unavailable`].
    StopBefore(u64),
    /// The process stops after the `n`th commit: it is applied, and it and every later call
    /// fail with [`StoreError::Unavailable`].
    StopAfter(u64),
}

/// Puts a [`FaultStore`] refuses as too large: under a key prefix, of values over a size,
/// for a number of commits or, with `None`, for every one.
type TooLarge = (Vec<u8>, usize, Option<u32>);

/// A store that wraps another and fails, or stops, before or after a chosen commit.
///
/// A stopped store refuses every call, as a process that died would make none; the test then
/// "reopens" by using the wrapped store, which holds exactly what was committed.
pub struct FaultStore {
    inner: Arc<dyn StateStore>,
    fault: Fault,
    commits: AtomicU64,
    gets: AtomicU64,
    scans: AtomicU64,
    stopped: AtomicBool,
    /// Key prefixes whose scan fails with [`StoreError::Unavailable`], once each, after
    /// as many scans of it as given pass.
    failing_scans: Mutex<Vec<(Vec<u8>, usize, StoreError)>>,
    /// The key whose read fails with [`StoreError::Unavailable`], once, after as many reads
    /// of it as given pass.
    failing_get: Mutex<Option<(Vec<u8>, usize)>>,
    /// A key prefix whose puts of values over a size make a commit fail with
    /// [`StoreError::TooLarge`], as a write over the working sizes would.
    too_large: Mutex<Option<TooLarge>>,
    /// A key prefix whose next put makes its commit fail with [`StoreError::Unavailable`],
    /// applying nothing.
    failing_put: Mutex<Option<(Vec<u8>, StoreError)>>,
    /// A key prefix whose next put makes its commit apply, then answer
    /// [`StoreError::Unknown`].
    unknown_put: Mutex<Option<Vec<u8>>>,
    /// A key prefix whose next repeated put in one commit fails with
    /// [`StoreError::Unavailable`], applying nothing.
    duplicate_put: Mutex<Option<Vec<u8>>>,
}

impl std::fmt::Debug for FaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultStore")
            .field("fault", &self.fault)
            .field("commits", &self.commits())
            .field("stopped", &self.stopped())
            .finish()
    }
}

impl FaultStore {
    /// Wrap `inner` with `fault`.
    pub fn new(inner: Arc<dyn StateStore>, fault: Fault) -> Self {
        Self {
            inner,
            fault,
            commits: AtomicU64::new(0),
            gets: AtomicU64::new(0),
            scans: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            failing_scans: Mutex::new(Vec::new()),
            failing_get: Mutex::new(None),
            too_large: Mutex::new(None),
            failing_put: Mutex::new(None),
            unknown_put: Mutex::new(None),
            duplicate_put: Mutex::new(None),
        }
    }

    /// Refuse every commit that puts a key starting with `prefix` with
    /// [`StoreError::TooLarge`], applying nothing, as for writes over the working sizes;
    /// `None` stops refusing.
    pub fn refuse_puts_as_too_large(&self, prefix: Option<&[u8]>) {
        self.refuse_puts_as_too_large_over(prefix, 0);
    }

    /// As [`FaultStore::refuse_puts_as_too_large`], for puts of values over `size` bytes
    /// only, as a store with a smaller value size would.
    pub fn refuse_puts_as_too_large_over(&self, prefix: Option<&[u8]>, size: usize) {
        if let Ok(mut too_large) = self.too_large.lock() {
            *too_large = prefix.map(|prefix| (prefix.to_vec(), size, None));
        }
    }

    /// As [`FaultStore::refuse_puts_as_too_large`], for the next commit that puts a key
    /// starting with `prefix` only; later ones pass.
    pub fn refuse_puts_as_too_large_once(&self, prefix: &[u8]) {
        self.refuse_puts_as_too_large_times(prefix, 1);
    }

    /// As [`FaultStore::refuse_puts_as_too_large`], for the next `times` commits that put a
    /// key starting with `prefix` only; later ones pass.
    pub fn refuse_puts_as_too_large_times(&self, prefix: &[u8], times: u32) {
        if let Ok(mut too_large) = self.too_large.lock() {
            *too_large = Some((prefix.to_vec(), 0, Some(times)));
        }
    }

    /// Fail the next commit that puts a key starting with `prefix` with
    /// [`StoreError::Unavailable`], applying nothing, as a store that can't be written for
    /// a moment; later ones pass.
    pub fn fail_put_once(&self, prefix: &[u8]) {
        self.fail_put_once_with(prefix, StoreError::Unavailable);
    }

    /// [`FaultStore::fail_put_once`] with `error`, such as [`StoreError::Full`] for a store out
    /// of space.
    pub fn fail_put_once_with(&self, prefix: &[u8], error: StoreError) {
        if let Ok(mut failing) = self.failing_put.lock() {
            *failing = Some((prefix.to_vec(), error));
        }
    }

    /// Make the next commit that puts a key starting with `prefix` apply, then answer
    /// [`StoreError::Unknown`], as a write whose answer was lost; later ones pass.
    pub fn apply_put_once_as_unknown(&self, prefix: &[u8]) {
        if let Ok(mut unknown) = self.unknown_put.lock() {
            *unknown = Some(prefix.to_vec());
        }
    }

    /// Fail the next commit that puts a key starting with `prefix` more than once with
    /// [`StoreError::Unavailable`], applying nothing; later ones pass.
    pub fn fail_duplicate_put_once(&self, prefix: &[u8]) {
        if let Ok(mut duplicate) = self.duplicate_put.lock() {
            *duplicate = Some(prefix.to_vec());
        }
    }

    /// Fail a scan of exactly `prefix` with [`StoreError::Unavailable`], once, after `after`
    /// scans of it pass; other calls pass through.
    pub fn fail_scan(&self, prefix: &[u8], after: usize) {
        self.fail_scan_with(prefix, after, StoreError::Unavailable);
    }

    /// [`FaultStore::fail_scan`] with `error`, such as [`StoreError::Corrupt`] for a value
    /// failing the host's integrity check.
    pub fn fail_scan_with(&self, prefix: &[u8], after: usize, error: StoreError) {
        if let Ok(mut failing) = self.failing_scans.lock() {
            failing.push((prefix.to_vec(), after, error));
        }
    }

    /// Fail a read of `key` with [`StoreError::Unavailable`], once, after `after` reads of it
    /// pass; other calls pass through.
    pub fn fail_get(&self, key: &[u8], after: usize) {
        if let Ok(mut failing) = self.failing_get.lock() {
            *failing = Some((key.to_vec(), after));
        }
    }

    /// Withdraw a failure of [`FaultStore::fail_get`] still to come; returns whether one was.
    pub fn withdraw_failing_get(&self) -> bool {
        self.failing_get
            .lock()
            .is_ok_and(|mut failing| failing.take().is_some())
    }

    /// The wrapped store, as a restarted process finds it.
    pub fn inner(&self) -> Arc<dyn StateStore> {
        Arc::clone(&self.inner)
    }

    /// The commits attempted so far, the failed ones included.
    pub fn commits(&self) -> u64 {
        self.commits.load(Ordering::SeqCst)
    }

    /// The values read by their key so far.
    pub fn gets(&self) -> u64 {
        self.gets.load(Ordering::SeqCst)
    }

    /// The scans made so far, each page counted.
    pub fn scans(&self) -> u64 {
        self.scans.load(Ordering::SeqCst)
    }

    /// Whether the store has stopped.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn check_running(&self) -> Result<(), StoreError> {
        if self.stopped() {
            Err(StoreError::Unavailable)
        } else {
            Ok(())
        }
    }
}

impl StateStore for FaultStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.check_running()?;
        self.gets.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut failing) = self.failing_get.lock()
            && let Some((_, after)) = failing.as_mut().filter(|(k, _)| k.as_slice() == key)
        {
            if *after == 0 {
                *failing = None;
                return Err(StoreError::Unavailable);
            }
            *after -= 1;
        }
        self.inner.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<super::KeyValue>, StoreError> {
        self.check_running()?;
        self.scans.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut failing) = self.failing_scans.lock()
            && let Some(at) = failing.iter().position(|(p, _, _)| p.as_slice() == prefix)
        {
            match failing.get_mut(at) {
                Some((_, after, _)) if *after > 0 => *after -= 1,
                _ => {
                    let (_, _, error) = failing.remove(at);
                    return Err(error);
                }
            }
        }
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.committing(batch, |batch| {
            self.inner.commit(batch).map(|()| CommitOutcome::Applied)
        })
        .map(drop)
    }

    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
        self.check_running()?;
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: StoreOwner,
        batch: WriteBatch,
    ) -> Result<CommitOutcome, StoreError> {
        self.committing(batch, |batch| self.inner.commit_if(ns, owner, batch))
    }
}

impl FaultStore {
    fn committing(
        &self,
        batch: WriteBatch,
        apply: impl FnOnce(WriteBatch) -> Result<CommitOutcome, StoreError>,
    ) -> Result<CommitOutcome, StoreError> {
        self.check_running()?;
        if let Ok(mut duplicate) = self.duplicate_put.lock()
            && let Some(prefix) = duplicate.as_ref()
            && batch
                .writes()
                .iter()
                .filter(|write| {
                    matches!(write, super::Write::Put { key, .. } if key.starts_with(prefix.as_slice()))
                })
                .count()
                > 1
        {
            *duplicate = None;
            return Err(StoreError::Unavailable);
        }
        if let Ok(mut failing) = self.failing_put.lock()
            && let Some((prefix, _)) = failing.as_ref()
            && batch.writes().iter().any(|write| {
                matches!(write, super::Write::Put { key, .. } if key.starts_with(prefix.as_slice()))
            })
            && let Some((_, error)) = failing.take()
        {
            return Err(error);
        }
        if let Ok(mut unknown) = self.unknown_put.lock()
            && let Some(prefix) = unknown.as_ref()
            && batch.writes().iter().any(|write| {
                matches!(write, super::Write::Put { key, .. } if key.starts_with(prefix.as_slice()))
            })
        {
            *unknown = None;
            return match apply(batch)? {
                CommitOutcome::Applied => Err(StoreError::Unknown),
                CommitOutcome::NotOwner => Ok(CommitOutcome::NotOwner),
            };
        }
        if let Ok(mut too_large) = self.too_large.lock()
            && let Some((prefix, size, times)) = too_large.as_mut()
            && batch.writes().iter().any(|write| {
                matches!(write, super::Write::Put { key, value, .. }
                    if key.starts_with(prefix.as_slice()) && value.len() > *size)
            })
        {
            if let Some(times) = times {
                *times = times.saturating_sub(1);
                if *times == 0 {
                    *too_large = None;
                }
            }
            return Err(StoreError::TooLarge { size: 0, cap: 0 });
        }
        let n = self
            .commits
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        match self.fault {
            Fault::FailBefore(at) if at == n => Err(StoreError::Unavailable),
            Fault::StopBefore(at) if at == n => {
                self.stopped.store(true, Ordering::SeqCst);
                Err(StoreError::Unavailable)
            }
            Fault::FailAfter(at) if at == n => match apply(batch)? {
                CommitOutcome::Applied => Err(StoreError::Unknown),
                CommitOutcome::NotOwner => Ok(CommitOutcome::NotOwner),
            },
            Fault::StopAfter(at) if at == n => {
                let applied = apply(batch);
                self.stopped.store(true, Ordering::SeqCst);
                match applied? {
                    CommitOutcome::Applied => Err(StoreError::Unavailable),
                    CommitOutcome::NotOwner => Ok(CommitOutcome::NotOwner),
                }
            }
            _ => apply(batch),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    fn put(key: &str) -> WriteBatch {
        let mut batch = WriteBatch::new();
        batch
            .put("ns", key.as_bytes().to_vec(), b"v".to_vec())
            .unwrap();
        batch
    }

    fn held(store: &dyn StateStore) -> Vec<Vec<u8>> {
        store
            .scan("ns", b"", None, 100)
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    }

    #[test]
    fn test_fault_store_fails_before_a_commit_applying_nothing() {
        let store = FaultStore::new(Arc::new(MemoryStore::new()), Fault::FailBefore(2));
        store.commit(put("1")).unwrap();
        assert_eq!(store.commit(put("2")), Err(StoreError::Unavailable));
        store.commit(put("3")).unwrap();
        assert_eq!(held(&store), vec![b"1".to_vec(), b"3".to_vec()]);
        assert_eq!(store.commits(), 3);
    }

    #[test]
    fn test_fault_store_fails_after_a_commit_applying_it() {
        let store = FaultStore::new(Arc::new(MemoryStore::new()), Fault::FailAfter(1));
        assert_eq!(store.commit(put("1")), Err(StoreError::Unknown));
        assert_eq!(held(&store), vec![b"1".to_vec()]);
        assert!(!store.stopped());
    }

    #[test]
    fn test_fault_store_stops_before_a_commit() {
        let store = FaultStore::new(Arc::new(MemoryStore::new()), Fault::StopBefore(2));
        store.commit(put("1")).unwrap();
        assert_eq!(store.commit(put("2")), Err(StoreError::Unavailable));
        assert!(store.stopped());
        // A stopped process makes no further call.
        assert_eq!(store.get("ns", b"1"), Err(StoreError::Unavailable));
        assert_eq!(store.commit(put("3")), Err(StoreError::Unavailable));
        // Reopened: only the first commit is there.
        assert_eq!(held(store.inner().as_ref()), vec![b"1".to_vec()]);
    }

    #[test]
    fn test_fault_store_stops_after_a_commit() {
        let store = FaultStore::new(Arc::new(MemoryStore::new()), Fault::StopAfter(2));
        store.commit(put("1")).unwrap();
        assert_eq!(store.commit(put("2")), Err(StoreError::Unavailable));
        assert!(store.stopped());
        assert!(store.scan("ns", b"", None, 10).is_err());
        assert_eq!(
            held(store.inner().as_ref()),
            vec![b"1".to_vec(), b"2".to_vec()]
        );
    }

    #[test]
    fn test_fault_store_preserves_conditional_non_application() {
        let store = FaultStore::new(Arc::new(MemoryStore::new()), Fault::FailAfter(1));
        let owner = StoreOwner::new().unwrap();
        assert_eq!(
            store.commit_if("ns", owner, put("bad")),
            Ok(CommitOutcome::NotOwner)
        );
        assert!(held(&store).is_empty());
        let AcquireOutcome::Acquired(_lease) = store.acquire("ns", owner).unwrap() else {
            panic!("not acquired");
        };
        assert_eq!(
            store.commit_if("ns", owner, put("good")),
            Ok(CommitOutcome::Applied)
        );
        assert_eq!(held(&store), vec![b"good".to_vec()]);
    }

    #[test]
    fn test_fault_store_without_a_fault_passes_through() {
        let store = FaultStore::new(Arc::new(MemoryStore::new()), Fault::None);
        for key in ["1", "2", "3"] {
            store.commit(put(key)).unwrap();
        }
        assert_eq!(held(&store).len(), 3);
    }
}
