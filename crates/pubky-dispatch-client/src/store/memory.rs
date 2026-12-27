//! An in-memory [`StateStore`], for tests and for hosts that keep nothing across restarts.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::sync::{Arc, Mutex, MutexGuard};

use super::{
    AcquireOutcome, CommitOutcome, StateStore, StoreError, StoreLease, StoreOwner, Write,
    WriteBatch, check_owned_batch,
};

type Entries = BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>;

/// A [`StateStore`] in memory.
///
/// It is atomic, ordered and consistent within the process, and refuses a batch over the
/// working sizes as a host does. It isn't durable: everything is gone when it is dropped.
#[derive(Default)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    entries: Entries,
    owners: BTreeMap<String, StoreOwner>,
}

struct Lease {
    state: Arc<Mutex<State>>,
    namespace: String,
    owner: StoreOwner,
}

impl StoreLease for Lease {}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.owners.get(&self.namespace) == Some(&self.owner) {
            state.owners.remove(&self.namespace);
        }
    }
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MemoryStore({} namespaces)", self.lock().entries.len())
    }
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while the lock was held can't leave a batch half applied: commits apply
        // to a copy and swap it in. So a poisoned lock still guards consistent entries.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The number of keys in `ns`.
    pub fn len(&self, ns: &str) -> usize {
        self.lock().entries.get(ns).map_or(0, BTreeMap::len)
    }

    /// Whether `ns` holds no key.
    pub fn is_empty(&self, ns: &str) -> bool {
        self.len(ns) == 0
    }
}

impl StateStore for MemoryStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .lock()
            .entries
            .get(ns)
            .and_then(|keys| keys.get(key))
            .cloned())
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<super::KeyValue>, StoreError> {
        let entries = self.lock();
        let Some(keys) = entries.entries.get(ns) else {
            return Ok(Vec::new());
        };
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let start = match after {
            Some(cursor) if cursor >= prefix => Excluded(cursor),
            Some(_) | None => Included(prefix),
        };
        Ok(keys
            .range::<[u8], _>((start, Unbounded))
            .take_while(|(key, _)| key.starts_with(prefix))
            .take(limit)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        let mut state = self.lock();
        if batch
            .writes()
            .iter()
            .any(|write| state.owners.contains_key(write.ns()))
        {
            return Err(StoreError::InUse);
        }
        apply(&mut state.entries, batch);
        Ok(())
    }

    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
        let mut state = self.lock();
        if state.owners.contains_key(ns) {
            return Ok(AcquireOutcome::Busy);
        }
        state.owners.insert(ns.to_owned(), owner);
        Ok(AcquireOutcome::Acquired(Arc::new(Lease {
            state: Arc::clone(&self.state),
            namespace: ns.to_owned(),
            owner,
        })))
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: StoreOwner,
        batch: WriteBatch,
    ) -> Result<CommitOutcome, StoreError> {
        check_owned_batch(ns, &batch)?;
        let mut state = self.lock();
        if state.owners.get(ns) != Some(&owner) {
            return Ok(CommitOutcome::NotOwner);
        }
        apply(&mut state.entries, batch);
        Ok(CommitOutcome::Applied)
    }
}

fn apply(entries: &mut Entries, batch: WriteBatch) {
    let mut next = entries.clone();
    for write in batch.into_writes() {
        match write {
            Write::Put { ns, key, value } => {
                next.entry(ns).or_default().insert(key, value);
            }
            Write::Delete { ns, key } => {
                if let Some(keys) = next.get_mut(&ns) {
                    keys.remove(&key);
                }
            }
            Write::DeletePrefix { ns, prefix } => {
                if let Some(keys) = next.get_mut(&ns) {
                    keys.retain(|key, _| !key.starts_with(&prefix));
                }
            }
        }
    }
    next.retain(|_, keys| !keys.is_empty());
    *entries = next;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(f: impl FnOnce(&mut WriteBatch)) -> WriteBatch {
        let mut batch = WriteBatch::new();
        f(&mut batch);
        batch
    }

    #[test]
    fn test_memory_store_concurrent_acquisition_has_one_owner() {
        let store = Arc::new(MemoryStore::new());
        let start = Arc::new(std::sync::Barrier::new(8));
        let acquired = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (store, start, acquired) = (
                    Arc::clone(&store),
                    Arc::clone(&start),
                    Arc::clone(&acquired),
                );
                std::thread::spawn(move || {
                    let owner = StoreOwner::new().unwrap();
                    start.wait();
                    let result = store.acquire("ns", owner).unwrap();
                    // Every attempt finishes while the successful guard is still held.
                    acquired.wait();
                    matches!(result, AcquireOutcome::Acquired(_))
                })
            })
            .collect();
        let winners = threads
            .into_iter()
            .map(|thread| usize::from(thread.join().unwrap()))
            .sum::<usize>();
        assert_eq!(winners, 1);
    }

    #[test]
    fn test_memory_store_applies_a_batch_in_order() {
        let store = MemoryStore::new();
        store
            .commit(batch(|b| {
                b.put("ns", b"a".to_vec(), b"1".to_vec()).unwrap();
                b.put("ns", b"a".to_vec(), b"2".to_vec()).unwrap();
                b.put("ns", b"b".to_vec(), b"3".to_vec()).unwrap();
                b.delete("ns", b"b".to_vec()).unwrap();
            }))
            .unwrap();
        assert_eq!(store.get("ns", b"a").unwrap(), Some(b"2".to_vec()));
        assert_eq!(store.get("ns", b"b").unwrap(), None);
        assert_eq!(store.get("other", b"a").unwrap(), None);
    }

    #[test]
    fn test_memory_store_scans_by_prefix_after_and_limit() {
        let store = MemoryStore::new();
        store
            .commit(batch(|b| {
                for key in [&b"p/1"[..], b"p/2", b"p/3", b"q/1", b"p"] {
                    b.put("ns", key.to_vec(), key.to_vec()).unwrap();
                }
            }))
            .unwrap();
        let keys = |found: Vec<crate::store::KeyValue>| -> Vec<Vec<u8>> {
            found.into_iter().map(|(key, _)| key).collect()
        };
        assert_eq!(
            keys(store.scan("ns", b"p/", None, 10).unwrap()),
            vec![b"p/1".to_vec(), b"p/2".to_vec(), b"p/3".to_vec()]
        );
        assert_eq!(
            keys(store.scan("ns", b"p/", Some(b"a"), 1).unwrap()),
            vec![b"p/1".to_vec()]
        );
        assert_eq!(
            keys(store.scan("ns", b"p", Some(b"p"), 1).unwrap()),
            vec![b"p/1".to_vec()]
        );
        assert_eq!(
            keys(store.scan("ns", b"p/", Some(b"p/1"), 1).unwrap()),
            vec![b"p/2".to_vec()]
        );
        assert!(
            store
                .scan("ns", b"p/", Some(b"p/3"), 10)
                .unwrap()
                .is_empty()
        );
        assert!(store.scan("none", b"", None, 10).unwrap().is_empty());
        assert_eq!(store.scan("ns", b"", None, 0).unwrap().len(), 0);
    }

    #[test]
    fn test_memory_store_deletes_a_prefix() {
        let store = MemoryStore::new();
        store
            .commit(batch(|b| {
                b.put("ns", b"p/1".to_vec(), b"x".to_vec()).unwrap();
                b.put("ns", b"p/2".to_vec(), b"x".to_vec()).unwrap();
                b.put("ns", b"q".to_vec(), b"x".to_vec()).unwrap();
                b.put("other", b"p/1".to_vec(), b"x".to_vec()).unwrap();
            }))
            .unwrap();
        store
            .commit(batch(|b| {
                b.delete_prefix("ns", b"p/".to_vec()).unwrap();
            }))
            .unwrap();
        assert_eq!(store.len("ns"), 1);
        assert_eq!(store.len("other"), 1);
        store
            .commit(batch(|b| {
                b.delete_prefix("ns", Vec::new()).unwrap();
            }))
            .unwrap();
        assert!(store.is_empty("ns"));
    }
}
