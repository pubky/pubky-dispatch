//! A host store in memory for the crate's tests, with gates and faults a test sets
//! (Dispatch spec 3.1).

use crate::store::{HostStore, StoreAcquire, StoreCommit, StoreEntry, StoreFailure, StoreWrite};
use pubky_dispatch_client::store::{MemoryStore, StateStore, StoreError, Write, WriteBatch};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc as sync_channel;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard};
use tokio::sync::Notify;

/// Holds a host call until the test lets it go.
pub(crate) struct Gate {
    entered: Arc<Notify>,
    go: sync_channel::Receiver<Option<StoreFailure>>,
}

#[derive(Default)]
pub(crate) struct HostState {
    pub(crate) records: MemoryStore,
    pub(crate) owners: BTreeMap<String, Vec<u8>>,
    /// The next release fails so, once.
    pub(crate) fail_release: Option<StoreFailure>,
    /// So many releases after it fail as unavailable too.
    pub(crate) failing_releases: usize,
    /// The next release, owned commit or acquisition waits for the test.
    pub(crate) release_gate: Option<Gate>,
    pub(crate) commit_gate: Option<Gate>,
    pub(crate) acquire_gate: Option<Gate>,
    /// The names of the threads the store's id was read on, in order.
    pub(crate) store_id_threads: Vec<Option<String>>,
    /// The next acquisition takes the namespace and answers that its outcome is unknown.
    pub(crate) unknown_acquire: bool,
    /// Run inside the next owned commit, before it is applied.
    pub(crate) in_commit: Option<Box<dyn FnOnce() + Send>>,
    /// The calls made, other than for the store's id.
    pub(crate) calls: usize,
    /// The releases asked of it.
    pub(crate) releases: usize,
    id: u64,
}

/// A host store in memory; clones are handles of one store.
#[derive(Clone)]
pub(crate) struct MemoryHost(Arc<StdMutex<HostState>>);

impl Default for MemoryHost {
    fn default() -> Self {
        // An id no other store of this process ever had: a release one test leaves owed is
        // kept by its store's id, and must never be settled through another test's store.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(Arc::new(StdMutex::new(HostState {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            ..HostState::default()
        })))
    }
}

impl MemoryHost {
    pub(crate) fn state(&self) -> StdMutexGuard<'_, HostState> {
        self.0.lock().unwrap()
    }

    pub(crate) fn call(&self) -> StdMutexGuard<'_, HostState> {
        let mut state = self.state();
        state.calls += 1;
        state
    }

    pub(crate) fn held(&self) -> bool {
        !self.state().owners.is_empty()
    }

    pub(crate) fn boxed(&self) -> Box<dyn HostStore> {
        Box::new(self.clone())
    }

    /// Hold the next call of `which` until the returned sender answers.
    pub(crate) fn gate(
        &self,
        which: Held,
    ) -> (Arc<Notify>, sync_channel::Sender<Option<StoreFailure>>) {
        let entered = Arc::new(Notify::new());
        let (go, wait) = sync_channel::channel();
        let gate = Some(Gate {
            entered: entered.clone(),
            go: wait,
        });
        let mut state = self.state();
        match which {
            Held::Release => state.release_gate = gate,
            Held::Commit => state.commit_gate = gate,
            Held::Acquire => state.acquire_gate = gate,
        }
        (entered, go)
    }
}

/// The host call a test holds.
#[derive(Clone, Copy)]
pub(crate) enum Held {
    Release,
    // Only the tests with a scripted service get as far as a write they can hold.
    #[cfg_attr(not(feature = "test-fixtures"), allow(dead_code))]
    Commit,
    Acquire,
}

/// Wait at the gate, if one is set: the test's answer is the call's failure, if any.
fn pass(gate: Option<Gate>) -> Result<(), StoreFailure> {
    let Some(gate) = gate else { return Ok(()) };
    gate.entered.notify_one();
    match gate.go.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Some(failure)) => Err(failure),
        Ok(None) | Err(sync_channel::RecvTimeoutError::Disconnected) => Ok(()),
        Err(sync_channel::RecvTimeoutError::Timeout) => {
            panic!("a host call held by a test was never let go")
        }
    }
}

fn apply(records: &MemoryStore, writes: Vec<StoreWrite>) -> Result<(), StoreFailure> {
    let mut batch = WriteBatch::new();
    for write in writes.into_iter().map(Write::from) {
        match write {
            Write::Put { ns, key, value } => batch.put(&ns, key, value),
            Write::Delete { ns, key } => batch.delete(&ns, key),
            Write::DeletePrefix { ns, prefix } => batch.delete_prefix(&ns, prefix),
        }
        .map_err(StoreError::from)?;
    }
    Ok(records.commit(batch)?)
}

impl HostStore for MemoryHost {
    fn store_id(&self) -> Result<String, StoreFailure> {
        let thread = std::thread::current().name().map(str::to_owned);
        self.state().store_id_threads.push(thread);
        Ok(format!("memory-host-{}", self.state().id))
    }
    fn get(&self, ns: String, key: Vec<u8>) -> Result<Option<Vec<u8>>, StoreFailure> {
        Ok(self.call().records.get(&ns, &key)?)
    }
    fn scan(
        &self,
        ns: String,
        prefix: Vec<u8>,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StoreFailure> {
        let rows = self
            .call()
            .records
            .scan(&ns, &prefix, after.as_deref(), limit)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
    fn commit(&self, writes: Vec<StoreWrite>) -> Result<(), StoreFailure> {
        let state = self.call();
        apply(&state.records, writes)
    }
    fn acquire(&self, ns: String, owner: Vec<u8>) -> Result<StoreAcquire, StoreFailure> {
        let gate = self.call().acquire_gate.take();
        pass(gate)?;
        let mut state = self.state();
        if state.owners.contains_key(&ns) {
            return Ok(StoreAcquire::Busy);
        }
        state.owners.insert(ns, owner);
        if std::mem::take(&mut state.unknown_acquire) {
            return Err(StoreFailure::Unknown);
        }
        Ok(StoreAcquire::Acquired)
    }
    fn release(&self, ns: String, owner: Vec<u8>) -> Result<(), StoreFailure> {
        let gate = {
            let mut state = self.call();
            state.releases += 1;
            state.release_gate.take()
        };
        pass(gate)?;
        let mut state = self.state();
        if let Some(failure) = state.fail_release.take() {
            return Err(failure);
        }
        if state.failing_releases > 0 {
            state.failing_releases -= 1;
            return Err(StoreFailure::Unavailable);
        }
        if state.owners.get(&ns) == Some(&owner) {
            state.owners.remove(&ns);
        }
        Ok(())
    }
    fn commit_if(
        &self,
        ns: String,
        owner: Vec<u8>,
        writes: Vec<StoreWrite>,
    ) -> Result<StoreCommit, StoreFailure> {
        let (gate, hook) = {
            let mut state = self.call();
            (state.commit_gate.take(), state.in_commit.take())
        };
        pass(gate)?;
        if let Some(hook) = hook {
            hook();
        }
        let state = self.state();
        if state.owners.get(&ns) != Some(&owner) {
            return Ok(StoreCommit::NotOwner);
        }
        apply(&state.records, writes)?;
        Ok(StoreCommit::Applied)
    }
}

// Only the tests with a scripted service use it.
#[cfg(feature = "test-fixtures")]
/// A host whose store the test can change between two calls, as a host that serves its
/// active store behind one object would: every call goes to the store active at that call.
#[derive(Clone)]
pub(crate) struct SwitchingHost(Arc<StdMutex<MemoryHost>>);

#[cfg(feature = "test-fixtures")]
impl SwitchingHost {
    pub(crate) fn new(active: &MemoryHost) -> Self {
        Self(Arc::new(StdMutex::new(active.clone())))
    }

    pub(crate) fn switch_to(&self, active: &MemoryHost) {
        *self.0.lock().unwrap() = active.clone();
    }

    pub(crate) fn boxed(&self) -> Box<dyn HostStore> {
        Box::new(self.clone())
    }

    fn active(&self) -> MemoryHost {
        self.0.lock().unwrap().clone()
    }
}

#[cfg(feature = "test-fixtures")]
impl HostStore for SwitchingHost {
    fn store_id(&self) -> Result<String, StoreFailure> {
        self.active().store_id()
    }
    fn get(&self, ns: String, key: Vec<u8>) -> Result<Option<Vec<u8>>, StoreFailure> {
        self.active().get(ns, key)
    }
    fn scan(
        &self,
        ns: String,
        prefix: Vec<u8>,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StoreFailure> {
        self.active().scan(ns, prefix, after, limit)
    }
    fn commit(&self, writes: Vec<StoreWrite>) -> Result<(), StoreFailure> {
        self.active().commit(writes)
    }
    fn acquire(&self, ns: String, owner: Vec<u8>) -> Result<StoreAcquire, StoreFailure> {
        self.active().acquire(ns, owner)
    }
    fn release(&self, ns: String, owner: Vec<u8>) -> Result<(), StoreFailure> {
        self.active().release(ns, owner)
    }
    fn commit_if(
        &self,
        ns: String,
        owner: Vec<u8>,
        writes: Vec<StoreWrite>,
    ) -> Result<StoreCommit, StoreFailure> {
        self.active().commit_if(ns, owner, writes)
    }
}

// Only the tests with a scripted service use it.
#[cfg(feature = "test-fixtures")]
/// What a [`LoadHook`] runs.
type Hook = Box<dyn FnOnce() + Send>;

// Only the tests with a scripted service use it.
#[cfg(feature = "test-fixtures")]
/// A vault holding `seed` that runs the action the test set, once, at its next read.
#[derive(Clone)]
pub(crate) struct LoadHook {
    seed: [u8; 32],
    then: Arc<StdMutex<Option<Hook>>>,
}

#[cfg(feature = "test-fixtures")]
impl LoadHook {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            then: Arc::new(StdMutex::new(None)),
        }
    }

    pub(crate) fn then(&self, action: impl FnOnce() + Send + 'static) {
        *self.then.lock().unwrap() = Some(Box::new(action));
    }

    pub(crate) fn boxed(&self) -> Box<dyn crate::HostVault> {
        Box::new(self.clone())
    }
}

#[cfg(feature = "test-fixtures")]
impl crate::HostVault for LoadHook {
    fn load(&self) -> Result<Option<Vec<u8>>, crate::VaultFailure> {
        let action = self.then.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
        Ok(Some(self.seed.to_vec()))
    }
    fn add(&self, _: Vec<u8>) -> Result<crate::VaultAddOutcome, crate::VaultFailure> {
        Err(crate::VaultFailure::Locked)
    }
    fn delete(&self, _: Vec<u8>) -> Result<(), crate::VaultFailure> {
        Err(crate::VaultFailure::Locked)
    }
}

/// Hosts for tests that run against a scripted service.
#[cfg(feature = "test-fixtures")]
pub(crate) mod scripted {
    use crate::{HomeserverFailure, HostHomeserver, HostVault, VaultAddOutcome, VaultFailure};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// A fresh set of files per instance, shared with its clones (Dispatch spec 4.1).
    #[derive(Clone, Default)]
    pub(crate) struct Home {
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    #[async_trait::async_trait]
    impl HostHomeserver for Home {
        async fn get(
            &self,
            path: String,
            limit: u64,
        ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            let files = self.files.lock().unwrap();
            let bytes = files.get(&path);
            if bytes.is_some_and(|bytes| bytes.len() as u64 > limit) {
                return Err(HomeserverFailure::TooLarge { limit });
            }
            Ok(bytes.cloned())
        }
        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            self.files.lock().unwrap().insert(path, bytes);
            Ok(())
        }
        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.files.lock().unwrap().remove(&path);
            Ok(())
        }
    }

    /// Loads the first identity in the key vectors and refuses writes.
    pub(crate) struct ReadOnlyVault;

    impl ReadOnlyVault {
        pub(crate) const SEED: [u8; 32] = [
            0xf6, 0x98, 0x6c, 0xa5, 0x7b, 0xe7, 0x38, 0xd6, 0x81, 0x45, 0xe3, 0xc0, 0x6e, 0xf2,
            0xd1, 0xdc, 0x30, 0x25, 0x95, 0x2f, 0xc2, 0xbe, 0x9d, 0x62, 0x46, 0xc6, 0x49, 0x74,
            0x10, 0x51, 0x91, 0x42,
        ];
    }

    impl HostVault for ReadOnlyVault {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            Ok(Some(Self::SEED.to_vec()))
        }
        fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            Err(VaultFailure::Locked)
        }
        fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
            Err(VaultFailure::Locked)
        }
    }

    /// Acknowledges writes but always loads the same test identity.
    pub(crate) struct AcceptingVault;

    impl AcceptingVault {
        pub(crate) const SEED: [u8; 32] = [
            0xa2, 0xd4, 0xf5, 0x03, 0x88, 0xab, 0xcd, 0xad, 0x48, 0x49, 0x9c, 0xb7, 0x79, 0x87,
            0xf5, 0xdc, 0xea, 0x0b, 0xa0, 0xb5, 0x62, 0x12, 0x48, 0xfc, 0xa2, 0x59, 0xac, 0x2f,
            0x80, 0x47, 0x87, 0x52,
        ];
    }

    impl HostVault for AcceptingVault {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            Ok(Some(Self::SEED.to_vec()))
        }
        fn add(&self, _secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            Ok(VaultAddOutcome::Stored)
        }
        fn delete(&self, _expected: Vec<u8>) -> Result<(), VaultFailure> {
            Ok(())
        }
    }

    /// The longest a scripted test may take: each runs against in-memory hosts and a
    /// scripted service, so one that takes longer is stuck.
    const TEST_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

    pub(crate) async fn bounded(test: impl std::future::Future<Output = ()>) {
        tokio::time::timeout(TEST_BOUND, test)
            .await
            .expect("the test ended within its bound");
    }
}
