//! The signer of one identity, on one install (Dispatch spec 4.3).

use crate::environment::HostEnv;
use crate::store::{self, HostStore, StoreFailure, blocking_store, store_id};
use crate::vault::native_keyring;
use crate::{HostVault, SignerEnvironment, SignerFfiError, runtime};
use pubky_dispatch_client::store::{StoreError, StoreHandle};
use pubky_dispatch_signer::{
    IdentityKeyring, KeyError, KeyRecoveryConfirmed, RecordsDiscarded, RestoreConfirmed,
    Signer as NativeSigner, SignerEnv, SignerStatus as NativeStatus,
};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore, mpsc, watch};

/// Where the signer stands (Dispatch spec 4.3).
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SignerStatus {
    /// Set up, but no Dispatch has accepted a first `identity.json` yet, and `resume` finishes
    /// the enrollment (Dispatch wire 7.4.1).
    Enrolling,
    /// The identity was set up elsewhere, before this install signed a first creation or while
    /// that was pending: offer a confirmed `restore` (Dispatch account binding 3, Dispatch spec 12.8).
    FirstEnrollmentHeld,
    /// The selected service already held an account an install set up, or left with its backup
    /// written, or its mark, before this install signed a creation (Dispatch account binding 3).
    FirstAccountPresent,
    /// This install signs for the identity (Dispatch spec 4.3).
    Signing,
    /// Another install is the identity's signer, and this one signs nothing until the user
    /// has it take over (Dispatch spec 4.3, 12.8).
    ManagedBy {
        /// That install's signer ID (Dispatch spec 4.3).
        install: Vec<u8>,
    },
    /// The Dispatch or the Homeserver holds a newer version this install signed itself, and
    /// it signs nothing until its records are restored from the signer backup (Dispatch spec 4.3).
    RecordsBehind {
        /// That version (Dispatch spec 4.3).
        version: u64,
    },
    /// This install is handing the identity over to the app `to_app`, until the hand-over
    /// takes effect or is aborted (Dispatch wire 3.12).
    HandingOver {
        /// The new signer's App ID (Dispatch wire 3.12).
        to_app: Vec<u8>,
    },
    /// This install is taking the identity over, until its first delivery has won
    /// (Dispatch wire 3.12).
    TakingOver,
    /// A rollback or an equivocation was seen and its alert is held, or the Dispatch hasn't
    /// confirmed since that it holds this signer's newest version (Dispatch spec 4.3).
    Alarm,
    /// The identity's account at its Dispatch is being erased (Dispatch spec 12.7).
    Erasing,
    /// The erasure's request may have landed, and a check or a retry met an unsigned
    /// `404` at `since_ms`, with the erasure unconfirmed until the `404` has held for 24 hours
    /// without an answer the pinned key signs (Dispatch wire 7.4.16, spec 12.7 step 5).
    ErasedUnconfirmed {
        /// When a check first met the `404`, in Unix milliseconds, by the device clock
        /// (Dispatch wire 7.4.16).
        since_ms: u64,
    },
    /// The identity's account at its Dispatch is erased (Dispatch spec 12.7).
    Erased,
    /// A provider loss is declared and the service at `origin` hasn't taken the recovery's
    /// version yet (Dispatch spec 12.6 step 1).
    Recovering {
        /// The service the recovery goes to (Dispatch spec 12.6).
        origin: String,
    },
    /// The service at `origin` refused the recovery's version for good (Dispatch spec 12.6
    /// step 1).
    RecoveryRefused {
        /// The service that refused it (Dispatch spec 12.6).
        origin: String,
    },
    /// A status these bindings don't name (Dispatch spec 4.3).
    Unknown,
}

impl fmt::Debug for SignerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignerStatus(..)")
    }
}

impl From<NativeStatus> for SignerStatus {
    fn from(status: NativeStatus) -> Self {
        match status {
            NativeStatus::Enrolling => Self::Enrolling,
            NativeStatus::FirstEnrollmentHeld => Self::FirstEnrollmentHeld,
            NativeStatus::FirstAccountPresent => Self::FirstAccountPresent,
            NativeStatus::Signing => Self::Signing,
            NativeStatus::ManagedBy { install } => Self::ManagedBy {
                install: install.to_vec(),
            },
            NativeStatus::RecordsBehind { version } => Self::RecordsBehind { version },
            NativeStatus::HandingOver { to_app } => Self::HandingOver {
                to_app: to_app.to_vec(),
            },
            NativeStatus::TakingOver => Self::TakingOver,
            NativeStatus::Alarm => Self::Alarm,
            NativeStatus::Erasing => Self::Erasing,
            NativeStatus::ErasedUnconfirmed { since_ms } => Self::ErasedUnconfirmed { since_ms },
            NativeStatus::Erased => Self::Erased,
            NativeStatus::Recovering { origin } => Self::Recovering { origin },
            NativeStatus::RecoveryRefused { origin } => Self::RecoveryRefused { origin },
            _ => Self::Unknown,
        }
    }
}

/// The signer of one identity, on one install (Dispatch spec 4.3). A handle: every handle of one
/// signer reaches the same open signer, which [`shutdown_signers`] can end without one.
///
/// A call made from inside one of the host callbacks that serve the call this signer is
/// running waits for that call, but for the reads, and for [`Signer::shutdown`], which
/// stops that call:
/// [signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store).
#[derive(Clone, uniffi::Object)]
pub struct Signer {
    entry: Arc<Entry>,
    identity: [u8; 32],
    _handles: Arc<Handles>,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer(..)")
    }
}

/// How long a shutdown waits for the signer to be closed and its store's records released
/// before it answers [`SignerFfiError::Closing`].
pub(crate) const SHUTDOWN_WAIT: Duration = Duration::from_secs(30);

/// Which store owns a signer entry in [`OPEN`]. Host callback stores are keyed by their
/// host-chosen id; built-in SQLite stores are keyed by their canonical directory path so the
/// two spaces can never collide.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum StoreSlot {
    Host(String),
    #[cfg(feature = "sqlite-store")]
    Sqlite(std::path::PathBuf),
}

impl StoreSlot {
    fn owes(&self) -> bool {
        match self {
            Self::Host(id) => store::owes(id),
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite(_) => false,
        }
    }

    #[cfg(test)]
    fn fault_key(&self) -> Option<&str> {
        match self {
            Self::Host(id) => Some(id.as_str()),
            #[cfg(feature = "sqlite-store")]
            Self::Sqlite(_) => None,
        }
    }
}

/// The life of one signer in this process (Dispatch spec 3.1). It only moves forward:
/// `Opening`, `Open`, `Closing`, `Closed`.
enum State {
    /// The native create or open is running: it may hold the store's records already.
    Opening {
        /// A shutdown arrived meanwhile: the signer is closed as soon as it is open.
        close_asked: bool,
    },
    /// Open. The signer is absent while a call runs it.
    Open {
        signer: Option<NativeSigner>,
        /// The status as of the open or the last call that ended.
        status: SignerStatus,
        /// The signer ID as of then: a restore in place gives the install a new one.
        install_id: [u8; 16],
        /// Answers the release of the store's records, once the signer has let them go.
        released: Released,
    },
    /// Being closed: no call starts, and the closer takes the signer once the call that
    /// had it has given it back.
    Closing { signer: Option<NativeSigner> },
    /// Closed, with the close's failure or the release's. The store's records are released,
    /// or their release is recorded as owed.
    Closed(Result<(), SignerFfiError>),
}

/// The stage of a [`State`], as its waiters see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Opening,
    Open,
    Closing,
    Closed,
}

type Released = mpsc::UnboundedReceiver<Result<(), StoreFailure>>;

/// One signer, from before it takes the store's records until they are released: it is in
/// [`OPEN`] for exactly that long, so the records are never held without an entry a host can
/// reach through the store.
///
/// `state` is the one thing that decides what happens to it. Its lock is taken only inside
/// [`Entry::with`], by the short functions of this type, none of which awaits or calls the
/// host: it is never held across an await or a host callback.
struct Entry {
    /// The store whose records it owns.
    store_slot: StoreSlot,
    state: StdMutex<State>,
    /// The state's stage, for those who wait for it to change. A call selects on it, so it
    /// sees a close however late it looks.
    stage: watch::Sender<Stage>,
    /// Set once a shutdown asked the signer to close while it was opening, for an open that
    /// waits for its place to stop waiting.
    close_asked: watch::Sender<bool>,
    /// One call at a time, in the order they came. Closed with the move to `Closing`:
    /// every call waiting its turn then answers as on a closed signer, without running.
    turn: Arc<Semaphore>,
    /// Wakes the closer when the call that had the signer gives it back.
    given_back: Notify,
    /// The calls waiting their turn, for the tests to see a call queued.
    #[cfg(test)]
    waiting: std::sync::atomic::AtomicUsize,
    /// Held during each poll of an open's work, for the tests to ask for a close between two.
    #[cfg(test)]
    polls: StdMutex<()>,
}

impl Entry {
    fn with<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = change(&mut state);
        let stage = match *state {
            State::Opening { .. } => Stage::Opening,
            State::Open { .. } => Stage::Open,
            State::Closing { .. } => Stage::Closing,
            // Only `finish` publishes `Stage::Closed`, after dropping any remaining state
            // outside `self.state` and removing the entry from `OPEN`.
            State::Closed(_) => return answer,
        };
        self.stage
            .send_if_modified(|seen| std::mem::replace(seen, stage) != stage);
        answer
    }

    /// The status, while the signer is open.
    fn status(&self) -> Result<SignerStatus, SignerFfiError> {
        self.with(|state| match state {
            State::Open { status, .. } => Ok(status.clone()),
            _ => Err(closed()),
        })
    }

    /// The signer ID, while the signer is open.
    fn install_id(&self) -> Result<[u8; 16], SignerFfiError> {
        self.with(|state| match state {
            State::Open { install_id, .. } => Ok(*install_id),
            _ => Err(closed()),
        })
    }

    /// The opener's signer: the entry is open, or, with a close asked meanwhile, closing.
    /// Returns what the closer needs, if one is to start.
    fn opened(&self, signer: NativeSigner, released: Released) -> Option<Released> {
        self.with(|state| {
            let close_asked = matches!(state, State::Opening { close_asked: true });
            if close_asked {
                *state = State::Closing {
                    signer: Some(signer),
                };
                self.turn.close();
                return Some(released);
            }
            *state = State::Open {
                status: signer.status().into(),
                install_id: signer.install_id(),
                signer: Some(signer),
                released,
            };
            None
        })
    }

    /// Take the signer out for a call.
    fn take(&self) -> Result<NativeSigner, SignerFfiError> {
        self.with(|state| match state {
            State::Open { signer, .. } => signer.take().ok_or_else(closed),
            _ => Err(closed()),
        })
    }

    /// The call's signer comes back: to the open entry, or to the closer. Any returned
    /// signer that can no longer be placed (for instance if a failed closer drop already
    /// moved the entry to `Closed`) is dropped outside the `entry.state` lock.
    fn give_back(&self, returned: NativeSigner) {
        let stray = self.with(|state| match state {
            State::Open {
                signer,
                status,
                install_id,
                ..
            } => {
                *status = returned.status().into();
                *install_id = returned.install_id();
                signer.replace(returned)
            }
            State::Closing { signer } => {
                let prev = signer.replace(returned);
                self.given_back.notify_one();
                prev
            }
            State::Opening { .. } | State::Closed(_) => Some(returned),
        });
        drop(stray);
    }

    /// Move to `Closing`. Returns what the closer needs, if this call started the close.
    fn start_closing(&self) -> Option<Released> {
        self.with(|state| match state {
            State::Opening { close_asked } => {
                *close_asked = true;
                self.close_asked.send_replace(true);
                None
            }
            State::Open { .. } => {
                let open = std::mem::replace(state, State::Closing { signer: None });
                let State::Open {
                    signer, released, ..
                } = open
                else {
                    return None;
                };
                *state = State::Closing { signer };
                self.turn.close();
                self.given_back.notify_one();
                Some(released)
            }
            State::Closing { .. } | State::Closed(_) => None,
        })
    }

    /// The closer's signer, once the call that had it has given it back.
    fn take_closing(&self) -> Option<NativeSigner> {
        self.with(|state| match state {
            State::Closing { signer } => signer.take(),
            _ => None,
        })
    }

    /// Closed: its records are released, or their release is owed. Any remaining signer or
    /// release state is moved out under `self.state` and dropped before leaving [`OPEN`] and
    /// publishing [`Stage::Closed`], so foreign destructors never run while holding
    /// `self.state` and waiters see [`Stage::Closed`] only after `OPEN` removal completes.
    fn finish(self: &Arc<Self>, outcome: Result<(), SignerFfiError>) {
        struct FinishCleanup<'a>(&'a Arc<Entry>);
        impl Drop for FinishCleanup<'_> {
            fn drop(&mut self) {
                {
                    let mut open = open_signers();
                    if let Some(entries) = open.get_mut(&self.0.store_slot) {
                        entries.retain(|held| !Arc::ptr_eq(held, self.0));
                        if entries.is_empty() {
                            open.remove(&self.0.store_slot);
                        }
                    }
                }
                self.0.stage.send_if_modified(|seen| {
                    std::mem::replace(seen, Stage::Closed) != Stage::Closed
                });
            }
        }
        let _cleanup = FinishCleanup(self);
        let old = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *state, State::Closed(outcome))
        };
        drop(old);
    }

    /// Wait until the entry's stage is one `wanted` takes. It is level-triggered: a stage
    /// reached before the wait began is seen.
    async fn reached(&self, wanted: impl Fn(Stage) -> bool) {
        let mut stage = self.stage.subscribe();
        // The sender is the entry's own, so the wait only ends by the stage.
        let _ = stage.wait_for(|stage| wanted(*stage)).await;
    }

    /// The outcome of a closed entry, visible only once teardown has removed it from
    /// [`OPEN`] and published [`Stage::Closed`].
    fn outcome(&self) -> Option<Result<(), SignerFfiError>> {
        if *self.stage.borrow() != Stage::Closed {
            return None;
        }
        self.with(|state| match state {
            State::Closed(outcome) => Some(outcome.clone()),
            _ => None,
        })
    }
}

/// The signers of this process that may hold a store's records, by store slot.
static OPEN: StdMutex<BTreeMap<StoreSlot, Vec<Arc<Entry>>>> = StdMutex::new(BTreeMap::new());

fn open_signers() -> StdMutexGuard<'static, BTreeMap<StoreSlot, Vec<Arc<Entry>>>> {
    OPEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A new entry, in [`OPEN`] before its signer takes the store's records.
fn opening(store_slot: StoreSlot) -> Arc<Entry> {
    let entry = Arc::new(Entry {
        store_slot,
        state: StdMutex::new(State::Opening { close_asked: false }),
        stage: watch::Sender::new(Stage::Opening),
        close_asked: watch::Sender::new(false),
        turn: Arc::new(Semaphore::new(1)),
        given_back: Notify::new(),
        #[cfg(test)]
        waiting: std::sync::atomic::AtomicUsize::new(0),
        #[cfg(test)]
        polls: StdMutex::new(()),
    });
    open_signers()
        .entry(entry.store_slot.clone())
        .or_default()
        .push(entry.clone());
    entry
}

/// The entries of the same store that are closing.
fn closing_beside(entry: &Arc<Entry>) -> Vec<Arc<Entry>> {
    let open = open_signers();
    let others = open.get(&entry.store_slot).into_iter().flatten();
    others
        .filter(|other| !Arc::ptr_eq(other, entry) && *other.stage.borrow() == Stage::Closing)
        .cloned()
        .collect()
}

/// Close the entry: the one way a signer ends, whoever asks (a shutdown, an end through the
/// store, the last handle's drop). The first to ask starts the closer; the others find it
/// closing. Nothing here waits.
fn close(entry: &Arc<Entry>) {
    if let Some(released) = entry.start_closing() {
        start_closer(entry.clone(), released);
    }
}

/// The closer: wait for the signer, close it, which waits for any store call a stopped call
/// left running, wait for the release of the store's records, and record the outcome.
///
/// It runs on a thread of its own, outside the runtime's blocking pool, so that the host
/// objects the signer lets go, its vault among them, are dropped there and never on a
/// worker, and its wait for the release, which needs a thread of that pool, holds none of
/// them; its [`Finish`] records an outcome however it ends.
fn start_closer(entry: Arc<Entry>, released: Released) {
    let finish = Finish::new(entry.clone());
    let closer = move || async move {
        let signer = loop {
            if let Some(signer) = entry.take_closing() {
                break signer;
            }
            entry.given_back.notified().await;
        };
        #[cfg(test)]
        if let Some(id) = entry.store_slot.fault_key() {
            faults::closer(id);
        }
        let closing = signer.close().await;
        let release = release_outcome(&entry.store_slot, released).await;
        finish.record(closing.map_err(SignerFfiError::from).and(release));
    };
    // With no runtime, the closer is dropped unrun, and its Finish records the failure.
    let _ = runtime::spawn_on_thread(closer);
}

/// What the release of the records a signer or an opening took answered: the notice of that
/// release, or, with none sent, no records were taken unless a release is owed to the store,
/// as when an acquisition's outcome was unknown and its release failed.
async fn release_outcome(
    store_slot: &StoreSlot,
    mut released: Released,
) -> Result<(), SignerFfiError> {
    match released.recv().await {
        Some(release) => release.map_err(|failure| StoreError::from(failure).into()),
        None if store_slot.owes() => Err(StoreError::Unknown.into()),
        None => Ok(()),
    }
}

/// The one owner of an entry's outcome: it records it exactly once. One that goes without
/// recording, as when the work holding it panics or is dropped, records a failure: the
/// entry is never left opening or closing for good.
struct Finish(Option<Arc<Entry>>);

impl Finish {
    fn new(entry: Arc<Entry>) -> Self {
        Self(Some(entry))
    }

    fn record(mut self, outcome: Result<(), SignerFfiError>) {
        if let Some(entry) = self.0.take() {
            entry.finish(outcome);
        }
    }

    /// Another owner takes over: an open entry, whose closer will own its outcome.
    fn hand_over(mut self) {
        self.0 = None;
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        if let Some(entry) = self.0.take() {
            entry.finish(Err(SignerFfiError::Unknown {
                reason: "the signer's close stopped unexpectedly".into(),
            }));
        }
    }
}

/// Wait for the entry to be closed, and answer its outcome. One still closing at `until`
/// answers [`SignerFfiError::Closing`], and goes on closing.
async fn closed_by(entry: &Entry, until: tokio::time::Instant) -> Result<(), SignerFfiError> {
    let closed = entry.reached(|stage| stage == Stage::Closed);
    if tokio::time::timeout_at(until, closed).await.is_err() {
        return Err(SignerFfiError::Closing);
    }
    entry.outcome().unwrap_or(Err(SignerFfiError::Closing))
}

/// What every handle of one signer shares. When the last handle goes, the signer is closed
/// as a shutdown closes it, with nobody waiting for the answer: a release that isn't
/// confirmed stays owed.
struct Handles(Arc<Entry>);

impl Drop for Handles {
    fn drop(&mut self) {
        close(&self.0);
    }
}

#[uniffi::export]
impl SignerEnvironment {
    /// Set up the signer of a new identity, whose key the vault holds, to enroll at the
    /// service at `origin`: commit this install's signer ID and enrollment nonce before
    /// discovery (Dispatch spec 4.3, account binding 2-3). Nothing is sent to the service, and the
    /// Homeserver is read only over records that don't read or verify. Records of a
    /// first set-up that don't read or verify are replaced where they show nothing more and
    /// the Homeserver holds no `identity.json` and no signer backup. A first set-up not finished
    /// at another service is replaced too: the user chose `origin` in its place. Otherwise
    /// nothing is written (Dispatch spec 12.8), and the error says how to go on:
    ///
    /// - `UnreadableBackup` or `HomeserverCopyUnreadable`: call this again once the user removed
    ///   that file, sure that no other install signs, or it reads again;
    /// - `RecordsFailure::InvalidHeader`: another version of the app wrote the records, which
    ///   the updated app opens;
    /// - `open_signer`'s other errors: [`SignerEnvironment::restore_own`] repairs the records.
    ///   Where it answers `FlowInProgress` or `NoCopy`, make that call, then this one, on a
    ///   separate, empty store.
    pub async fn create_signer(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(
            |handle| self.signer_env(handle),
            store,
            vault,
            Opener::Create(origin),
        )
        .await
    }

    /// The signer whose records the store holds for the identity the vault holds the key of
    /// (Dispatch spec 4.3). Nothing is sent.
    pub async fn open_signer(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(|handle| self.signer_env(handle), store, vault, Opener::Open).await
    }
}

/// How a signer is bound to its store: set up, opened, or restored from the signer backup
/// (Dispatch spec 4.3, 12.8).
pub(crate) enum Opener {
    /// A new signer enrolling at the origin ([`NativeSigner::create`]).
    Create(String),
    /// The signer whose records the store holds ([`NativeSigner::open`]).
    Open,
    /// A signer restored on a store that holds no records for the identity
    /// ([`NativeSigner::restore_new`]).
    RestoreNew(RestoreConfirmed),
    /// A signer restored over records the restore proves unusable
    /// ([`NativeSigner::restore_over_unusable`]).
    RestoreOverUnusable(RecordsDiscarded),
    /// A signer that recovers from a provider loss with the identity key alone, whatever
    /// records the store holds ([`NativeSigner::declare_provider_loss_with_key`]).
    ProviderLoss(KeyRecoveryConfirmed),
}

/// A call that takes the store's records for the identity and the identity key: one that
/// binds a signer to them, or reads a survey from them (Dispatch spec 4.3, 12.8).
pub(crate) trait StoreCall: Send + 'static {
    /// What the native call gives.
    type Native: Send + 'static;
    /// What the export answers.
    type Answer: Send + 'static;

    /// The origin a set-up enrolls at, checked before the host is asked anything.
    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str>;

    /// Whether the call may start the built-in store, its database and its key, as a set-up
    /// does.
    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool;

    /// The native call, on the store `env` holds, with the key `keyring` holds.
    fn run(self, env: SignerEnv, keyring: IdentityKeyring) -> SignerWork<'static, Self::Native>;

    /// The key the call runs with, from the host's `vault`: by default the keyring of the
    /// key the vault holds ([`keyring_for`]). A vault read: called on the call's own thread.
    fn call_key(&mut self, vault: Box<dyn HostVault>) -> Result<CallKey, SignerFfiError>
    where
        Self: Sized,
    {
        keyring_for(self, vault).map(CallKey::Keyring)
    }

    /// The native call with `key`: by default [`StoreCall::run`] with its keyring.
    fn run_with(self, env: SignerEnv, key: CallKey) -> SignerWork<'static, Self::Native>
    where
        Self: Sized,
    {
        match key {
            CallKey::Keyring(keyring) => self.run(env, keyring),
            CallKey::Receiving(_) => Box::pin(async { Err(key_not_held()) }),
        }
    }

    /// Let go of what the native call gave, unused.
    #[cfg(feature = "sqlite-store")]
    fn discard(native: Self::Native) -> Pin<Box<dyn Future<Output = ()> + Send>>;

    /// The answer once the native call `run` has answered, with the entry `opening`
    /// registered for it.
    fn finish(
        opening: Opening,
        run: SignerWork<'static, Self::Native>,
    ) -> SignerWork<'static, Self::Answer>;

    /// What a survey read, which this call acts on: none for a call no survey leads to.
    fn surveyed(&self) -> Option<&Surveyed> {
        None
    }
}

/// The key a store call runs with (Dispatch spec 13.3).
pub(crate) enum CallKey {
    /// The keyring of the key the host's vault holds.
    Keyring(IdentityKeyring),
    /// A take-over's: the identity's vault, empty until the take-over has won (Dispatch wire
    /// 3.12), with the vault of the one-time key that opens the identity secret from the
    /// hand-over, and the receiving app where the hand-over is fetched now.
    Receiving(crate::hand_over::ReceivingKey),
}

impl CallKey {
    /// The identity's public key.
    pub(crate) fn public_key(&self) -> [u8; 32] {
        match self {
            Self::Keyring(keyring) => keyring.public_key(),
            Self::Receiving(key) => key.identity,
        }
    }
}

/// A call that runs only with a keyring was given none (Dispatch spec 13.3).
fn key_not_held() -> SignerFfiError {
    SignerFfiError::Unknown {
        reason: "the call needs the identity key".into(),
    }
}

/// What a survey read that its recovery must find again: the identity whose key the vault
/// held, and the store it read, as resolved (Dispatch spec 12.8). A recovery is confirmed for
/// that survey only: on another identity, or on a store that resolves elsewhere, it would
/// act under a confirmation the user never gave.
#[derive(Clone)]
pub(crate) struct Surveyed {
    /// The identity's public key.
    pub(crate) identity: [u8; 32],
    /// The store, as the survey resolved it.
    pub(crate) slot: StoreSlot,
}

/// The keyring `vault` opens for `call`. For a call a survey leads to, it must hold the key
/// of the surveyed identity: another is refused with `KeyFailure::Mismatch` before the store
/// or its key is touched.
pub(crate) fn keyring_for<C: StoreCall>(
    call: &C,
    vault: Box<dyn HostVault>,
) -> Result<IdentityKeyring, SignerFfiError> {
    let keyring = native_keyring(vault)?;
    match call.surveyed() {
        Some(surveyed) if surveyed.identity != keyring.public_key() => {
            Err(KeyError::Mismatch.into())
        }
        _ => Ok(keyring),
    }
}

/// Refuse an `origin` that isn't a Dispatch origin, before anything is read or made.
pub(crate) fn validate_origin(origin: &str) -> Result<(), SignerFfiError> {
    if !pubky_dispatch_core::records::is_origin(origin) {
        return Err(
            pubky_dispatch_signer::SignerError::from(pubky_dispatch_core::Error::Invalid(
                "invalid Dispatch origin".into(),
            ))
            .into(),
        );
    }
    Ok(())
}

/// Refuse a call a survey leads to on a store that now resolves to another than the one the
/// survey read, as a directory whose link was retargeted: nothing is opened.
pub(crate) fn same_slot<C: StoreCall>(call: &C, slot: &StoreSlot) -> Result<(), SignerFfiError> {
    match call.surveyed() {
        Some(surveyed) if surveyed.slot != *slot => Err(SignerFfiError::InvalidInput {
            reason: "the store resolves to another than the one the survey read: survey again"
                .into(),
        }),
        _ => Ok(()),
    }
}

impl StoreCall for Opener {
    type Native = NativeSigner;
    type Answer = Arc<Signer>;

    #[cfg(feature = "sqlite-store")]
    fn origin(&self) -> Option<&str> {
        match self {
            Self::Create(origin) => Some(origin),
            _ => None,
        }
    }

    #[cfg(feature = "sqlite-store")]
    fn starts_store(&self) -> bool {
        matches!(
            self,
            Self::Create(_) | Self::RestoreNew(_) | Self::ProviderLoss(_)
        )
    }

    fn run(self, env: SignerEnv, keyring: IdentityKeyring) -> SignerWork<'static, NativeSigner> {
        Box::pin(self.bind(env, keyring))
    }

    #[cfg(feature = "sqlite-store")]
    fn discard(signer: NativeSigner) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let _ = signer.close().await;
        })
    }

    fn finish(
        opening: Opening,
        run: SignerWork<'static, NativeSigner>,
    ) -> SignerWork<'static, Arc<Signer>> {
        Box::pin(open_entry(opening, run))
    }
}

impl Opener {
    /// The native signer, bound to the store `env` holds.
    pub(crate) async fn bind(
        self,
        env: SignerEnv,
        keyring: IdentityKeyring,
    ) -> Result<NativeSigner, SignerFfiError> {
        Ok(match self {
            Self::Create(origin) => NativeSigner::create(env, keyring, &origin).await?,
            Self::Open => NativeSigner::open(env, keyring).await?,
            Self::RestoreNew(confirmed) => {
                Box::pin(NativeSigner::restore_new(env, keyring, confirmed)).await?
            }
            Self::RestoreOverUnusable(confirmed) => {
                Box::pin(NativeSigner::restore_over_unusable(env, keyring, confirmed)).await?
            }
            Self::ProviderLoss(confirmed) => {
                let declared =
                    NativeSigner::declare_provider_loss_with_key(env, keyring, confirmed);
                Box::pin(declared).await?
            }
        })
    }
}

/// The answer of `call` on the store: a signer set up, opened or restored, or a survey
/// (Dispatch spec 4.3, 12.8). `environment` builds the signer's environment around the store.
///
/// Before anything a cancel could leave running on its own, on the thread that runs the
/// export's first poll (the host's, never one of the bindings'), the store's id is read and
/// the entry is put in [`OPEN`]: a shutdown through the store from then on finds it. A
/// failure after the store's records were taken answers once their release has.
pub(crate) async fn bind_signer<C: StoreCall>(
    environment: impl FnOnce(StoreHandle) -> HostEnv,
    store: Box<dyn HostStore>,
    vault: Box<dyn HostVault>,
    call: C,
) -> Result<C::Answer, SignerFfiError> {
    bind_on_host(environment, Arc::from(store), vault, call).await
}

/// [`bind_signer`] on a host store already shared.
pub(crate) async fn bind_on_host<C: StoreCall>(
    environment: impl FnOnce(StoreHandle) -> HostEnv,
    host: Arc<dyn HostStore>,
    vault: Box<dyn HostVault>,
    call: C,
) -> Result<C::Answer, SignerFfiError> {
    // Refused from inside a host callback before the host is asked anything.
    runtime::refuse_reentry()?;
    let id = store_id(host.as_ref()).map_err(StoreError::from)?;
    same_slot(&call, &StoreSlot::Host(id.clone()))?;
    let (notice, released) = mpsc::unbounded_channel();
    let env = environment(blocking_store(host, Some(notice), Some(id.clone())));
    let opening = Opening::new(StoreSlot::Host(id), released);
    let stop = opening.stop_asked();
    runtime::run(move || C::finish(opening, Box::pin(open_native(env, vault, call, stop)))).await
}

/// Run `call` as one counted signer call on its own blocking thread, stopping at any
/// checkpoint if `stop` asks it to close: while waiting for a place among the signer calls,
/// after `call_key` and `prepare_env`, or mid-execution via [`StopAsked::unless_asked`].
/// `finish_native` runs on the same blocking thread before returning.
pub(crate) async fn run_store_call<C, Prepare, Finish, Fut>(
    vault: Box<dyn HostVault>,
    mut call: C,
    stop: StopAsked,
    #[cfg(test)] place_gate: Option<runtime::PlaceGate>,
    prepare_env: Prepare,
    finish_native: Finish,
) -> Result<C::Native, SignerFfiError>
where
    C: StoreCall,
    Prepare: FnOnce(&C, &CallKey, &StopAsked) -> Result<HostEnv, SignerFfiError> + Send + 'static,
    Finish: FnOnce(C::Native) -> Fut + Send + 'static,
    Fut: Future<Output = Result<C::Native, SignerFfiError>> + Send + 'static,
{
    let waiter = stop.clone();
    let opened = runtime::run_call_unless(
        async move {
            let key = call
                .call_key(vault)
                .map_err(|failure| stop.or_closed(failure))?;
            stop.check()?;
            let env = prepare_env(&call, &key, &stop)?;
            let native = stop
                .unless_asked(call.run_with(env.of(key.public_key()), key))
                .await?;
            finish_native(native).await
        },
        async move { waiter.asked().await },
    );
    #[cfg(test)]
    let opened = runtime::PLACE_GATE.scope(place_gate, opened);
    opened.await?.ok_or_else(closed)?
}

/// The native call, which sets up, opens or restores a signer or reads a survey, as one
/// signer call: counted among the calls, with the vault read on the call's own thread. The
/// environment, and with it the store's handle, is gone when this has answered a failure.
///
/// A shutdown that asks this signer to close stops it at any point. While it waits for its
/// place among the calls, it stops having started nothing, so that a shutdown never waits for
/// calls of other stores. After the vault read, it checks once more. Once the call runs, the
/// shutdown drops it at the next wait, and the close wins over an answer ready at the same
/// time ([`StopAsked::unless_asked`]).
async fn open_native<C: StoreCall>(
    env: HostEnv,
    vault: Box<dyn HostVault>,
    call: C,
    stop: StopAsked,
) -> Result<C::Native, SignerFfiError> {
    run_store_call(
        vault,
        call,
        stop,
        #[cfg(test)]
        None,
        move |_, _, _| Ok(env),
        |native| async move { Ok(native) },
    )
    .await
}

/// An entry being opened, until it is open. If it goes before then, for a failure or
/// because it was dropped, it settles the entry: closed once the release of whatever the
/// opening took has answered.
pub(crate) struct Opening {
    entry: Arc<Entry>,
    finish: Option<Finish>,
    released: Option<Released>,
}

impl Opening {
    /// A new entry of `store_slot`, in [`OPEN`] from now on.
    pub(crate) fn new(store_slot: StoreSlot, released: Released) -> Self {
        let entry = opening(store_slot);
        Self {
            finish: Some(Finish::new(entry.clone())),
            entry,
            released: Some(released),
        }
    }

    /// A check the open can make before each step that would take or make something, so
    /// that it stops once a shutdown asked this signer to close.
    pub(crate) fn stop_asked(&self) -> StopAsked {
        StopAsked(self.entry.clone())
    }

    /// The store this opening is of.
    pub(crate) fn store_slot(&self) -> &StoreSlot {
        &self.entry.store_slot
    }

    /// What is needed to settle the entry or to open it, once.
    fn take(&mut self) -> Option<(Finish, Released)> {
        Some((self.finish.take()?, self.released.take()?))
    }

    /// Record the outcome of the release of what the opening took, and answer it.
    async fn settle(
        entry: Arc<Entry>,
        finish: Finish,
        released: Released,
    ) -> Result<(), SignerFfiError> {
        #[cfg(test)]
        if let Some(id) = entry.store_slot.fault_key() {
            faults::settlement(id);
        }
        let outcome = release_outcome(&entry.store_slot, released).await;
        finish.record(outcome.clone());
        outcome
    }
}

/// How many entries `slot` has in [`OPEN`], for the tests to see an opening registered.
#[cfg(all(test, feature = "sqlite-store"))]
pub(crate) fn open_stages(slot: &StoreSlot) -> usize {
    open_signers().get(slot).map_or(0, Vec::len)
}

/// Whether a shutdown asked an opening of `slot` to close, for the tests to see it asked.
#[cfg(all(test, any(feature = "sqlite-store", feature = "test-fixtures")))]
pub(crate) fn close_asked_on(slot: &StoreSlot) -> bool {
    let open = open_signers();
    open.get(slot)
        .into_iter()
        .flatten()
        .any(|entry| entry.with(|state| matches!(state, State::Opening { close_asked: true })))
}

/// Where a test keeps the thread of a shutdown a host callback asked for.
#[cfg(all(test, feature = "test-fixtures"))]
pub(crate) type Closing = StdMutex<Option<std::thread::JoinHandle<Result<(), SignerFfiError>>>>;

/// For a host callback in the tests: an answer that comes with a close of the signers of
/// `slot`. This asks for the close through `shutdown`, on a thread of its own that goes into
/// `closing` as it starts, and answers as soon as the close is asked, which is what stops the
/// signer's call that waits for the answer. The close is asked between two polls of that
/// call, and the next one starts only after the answer had time to arrive, so it finds both.
#[cfg(all(test, feature = "test-fixtures"))]
pub(crate) async fn answer_with_the_close(
    slot: StoreSlot,
    shutdown: std::pin::Pin<Box<dyn Future<Output = Result<(), SignerFfiError>> + Send>>,
    closing: &Closing,
) {
    let opening = open_signers()
        .get(&slot)
        .into_iter()
        .flatten()
        .find(|entry| entry.with(|state| matches!(state, State::Opening { .. })))
        .cloned();
    let held = opening.clone().map(StopAsked);
    *closing.lock().unwrap_or_else(PoisonError::into_inner) = Some(std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| SignerFfiError::RuntimeUnavailable)?;
        // No poll of the call runs or starts while this is held.
        let between_polls = held
            .as_ref()
            .map(|call| call.0.polls.lock().unwrap_or_else(PoisonError::into_inner));
        let closer = std::thread::spawn(move || runtime.block_on(shutdown));
        while !closer.is_finished() && held.as_ref().is_some_and(|call| !call.is_asked()) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Time for the answer to arrive: a call that looked at it before the close would take it.
        std::thread::sleep(Duration::from_millis(20));
        drop(between_polls);
        closer
            .join()
            .map_err(|_| SignerFfiError::RuntimeUnavailable)?
    }));
    if let Some(opening) = opening {
        StopAsked(opening).asked().await;
    }
}

/// Whether a shutdown asked an opening's signer to close (see [`Opening::stop_asked`]).
#[derive(Clone)]
pub(crate) struct StopAsked(Arc<Entry>);

impl StopAsked {
    /// Ends once a shutdown asked this signer to close, also when it asked before this
    /// began to wait.
    pub(crate) async fn asked(&self) {
        let mut asked = self.0.close_asked.subscribe();
        let _ = asked.wait_for(|asked| *asked).await;
    }

    /// Answer as on a closed signer once a shutdown asked this one to close.
    pub(crate) fn check(&self) -> Result<(), SignerFfiError> {
        if self.is_asked() {
            Err(closed())
        } else {
            Ok(())
        }
    }

    /// `work`, unless a shutdown asks this signer to close first: then `work` is dropped
    /// where it waits, and this answers as on a closed signer. The signer writes its records
    /// only in single atomic commits, and a commit a blocking store has started lands whole
    /// or not at all, so a drop leaves what a crash at that point would: records that
    /// `open_signer` and the next restore or `resume` go on from (Dispatch spec 12.8).
    /// What `work` held, its store lease included, is released once it is dropped. The close
    /// comes first at each wake, as for a call ([`stop_first`]): an answer ready on the wake
    /// that sees the close is never taken.
    pub(crate) async fn unless_asked<T>(
        &self,
        work: impl Future<Output = Result<T, SignerFfiError>>,
    ) -> Result<T, SignerFfiError> {
        // Held on the heap: a restore's future is large, and this one is polled inside
        // others.
        let answer = stop_first(self.asked(), Box::pin(work));
        #[cfg(test)]
        let answer = self.under_polls(answer);
        answer.await
    }

    /// `call`, each of its polls under [`Entry::polls`].
    #[cfg(test)]
    async fn under_polls<T>(&self, call: impl Future<Output = T>) -> T {
        let mut call = std::pin::pin!(call);
        std::future::poll_fn(|cx| {
            let _poll = self.0.polls.lock().unwrap_or_else(PoisonError::into_inner);
            call.as_mut().poll(cx)
        })
        .await
    }

    /// A failure of the open before it took anything, such as a vault read: once a shutdown
    /// asked this signer to close, the shutdown's answer wins, as on a closed signer.
    pub(crate) fn or_closed(&self, failure: SignerFfiError) -> SignerFfiError {
        if self.is_asked() { closed() } else { failure }
    }

    fn is_asked(&self) -> bool {
        self.0
            .with(|state| !matches!(state, State::Opening { close_asked: false }))
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        if let Some((finish, released)) = self.take() {
            let entry = self.entry.clone();
            // With no runtime, the settlement is dropped unrun, and its Finish records it.
            // Nobody waits for this one: its outcome is the entry's, which a shutdown through
            // the store answers.
            let _ = runtime::spawn_on_thread(move || async move {
                let _ = Self::settle(entry, finish, released).await;
            });
        }
    }
}

/// Run `open` as the opening of `opening`'s entry: it leaves [`OPEN`] only closed. An
/// `open` that fails answers once the release of whatever it took has answered.
pub(crate) async fn open_entry(
    mut opening: Opening,
    open: impl Future<Output = Result<NativeSigner, SignerFfiError>>,
) -> Result<Arc<Signer>, SignerFfiError> {
    let entry = opening.entry.clone();
    // A signer of this store that is closing lets its records go first, so an open right
    // after a drop or a shutdown finds them free. One that doesn't close in time is left
    // to the store, which answers whether the records are free.
    let until = tokio::time::Instant::now() + SHUTDOWN_WAIT;
    for other in closing_beside(&entry) {
        let _ = closed_by(&other, until).await;
    }
    let opened = open.await;
    let Some((finish, released)) = opening.take() else {
        return Err(SignerFfiError::RuntimeUnavailable);
    };
    let signer = match opened {
        Ok(signer) => signer,
        Err(failure) => {
            // The open's own failure is the answer; the release's outcome is the entry's,
            // which a shutdown through the store answers.
            let _ = Opening::settle(entry, finish, released).await;
            return Err(failure);
        }
    };
    let identity = signer.identity();
    // From here the entry's outcome is its closer's.
    finish.hand_over();
    if let Some(released) = entry.opened(signer, released) {
        // A shutdown through the store arrived while this was opening: it wins, and this
        // answers once the close is done.
        start_closer(entry.clone(), released);
        let until = tokio::time::Instant::now() + SHUTDOWN_WAIT;
        return match closed_by(&entry, until).await {
            Err(SignerFfiError::Closing) => Err(SignerFfiError::Closing),
            _ => Err(closed()),
        };
    }
    Ok(Arc::new(Signer {
        _handles: Arc::new(Handles(entry.clone())),
        entry,
        identity,
    }))
}

/// Run `run`, which opens no signer, as the work of `opening`'s entry: it answers once the
/// release of whatever `run` took has answered, and leaves [`OPEN`] then. A release that
/// fails is the answer when `run` succeeded, as for [`Signer::shutdown`]: the store's records
/// are still held, and the release stays owed. When `run` failed, its own failure is.
pub(crate) async fn settle_after<T>(
    mut opening: Opening,
    run: impl Future<Output = Result<T, SignerFfiError>>,
) -> Result<T, SignerFfiError> {
    let entry = opening.entry.clone();
    // As for an open: a signer of this store that is closing lets its records go first.
    let until = tokio::time::Instant::now() + SHUTDOWN_WAIT;
    for other in closing_beside(&entry) {
        let _ = closed_by(&other, until).await;
    }
    let done = run.await;
    let Some((finish, released)) = opening.take() else {
        return Err(SignerFfiError::RuntimeUnavailable);
    };
    let release = Opening::settle(entry, finish, released).await;
    let answer = done?;
    release?;
    Ok(answer)
}

/// The App ID's 16 bytes (Dispatch wire 1.3).
pub(crate) fn app_id(bytes: &[u8]) -> Result<[u8; 16], SignerFfiError> {
    bytes.try_into().map_err(|_| SignerFfiError::InvalidInput {
        reason: "an app ID must be 16 bytes".into(),
    })
}

pub(crate) fn closed() -> SignerFfiError {
    SignerFfiError::InvalidInput {
        reason: "the signer is closed".into(),
    }
}

/// A call's work on the open signer.
pub(crate) type SignerWork<'s, T> =
    Pin<Box<dyn Future<Output = Result<T, SignerFfiError>> + Send + 's>>;

impl Signer {
    /// Run `work` on the open signer, on the bindings' runtime, one call at a time. A
    /// shutdown that arrives while it runs, or while it waits its turn, stops it, and it
    /// answers as on a closed signer (Dispatch spec 4.3).
    pub(crate) async fn call<T, W>(&self, work: W) -> Result<T, SignerFfiError>
    where
        T: Send + 'static,
        W: for<'s> FnOnce(&'s mut NativeSigner) -> SignerWork<'s, T> + Send + 'static,
    {
        call_on(self.entry.clone(), work).await
    }

    /// A hold on this signer that keeps it open no longer than its handles do.
    pub(crate) fn weak(&self) -> SignerRef {
        SignerRef(Arc::downgrade(&self.entry))
    }
}

/// A hold on a signer that keeps it open no longer than its handles do: what a value the
/// signer handed out, such as one of its alerts, reaches it through. It holds neither a
/// handle nor the signer itself, so a host that keeps such a value past the signer's last
/// handle keeps neither the signer nor its hold on the store's records, and letting the
/// value go drops no host object (Dispatch spec 3.1).
pub(crate) struct SignerRef(Weak<Entry>);

impl SignerRef {
    /// [`Signer::call`] through this hold. Once the signer is gone, it answers as on a
    /// closed signer.
    pub(crate) async fn call<T, W>(&self, work: W) -> Result<T, SignerFfiError>
    where
        T: Send + 'static,
        W: for<'s> FnOnce(&'s mut NativeSigner) -> SignerWork<'s, T> + Send + 'static,
    {
        let entry = self.0.upgrade().ok_or_else(closed)?;
        call_on(entry, work).await
    }

    /// Whether nothing keeps the signer's entry any more.
    #[cfg(all(test, feature = "test-fixtures"))]
    pub(crate) fn is_gone(&self) -> bool {
        self.0.strong_count() == 0
    }
}

/// [`Signer::call`] on the entry `entry`.
async fn call_on<T, W>(entry: Arc<Entry>, work: W) -> Result<T, SignerFfiError>
where
    T: Send + 'static,
    W: for<'s> FnOnce(&'s mut NativeSigner) -> SignerWork<'s, T> + Send + 'static,
{
    /// Gives the signer back when the call ends, however it ends.
    struct Held(Arc<Entry>, Option<NativeSigner>);
    impl Drop for Held {
        fn drop(&mut self) {
            if let Some(signer) = self.1.take() {
                self.0.give_back(signer);
            }
        }
    }

    // The call holds the entry, never a handle: the last handle's drop closes the
    // signer, and so stops the call. Its work can hold what the host lent, as a fixture's
    // does: until it runs, it is let go off the workers, also when it never gets its turn.
    let work = runtime::OffWorkers::new(work);
    runtime::run(move || async move {
        #[cfg(test)]
        entry
            .waiting
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let turn = entry.turn.clone().acquire_owned().await;
        #[cfg(test)]
        entry
            .waiting
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let turn = turn.map_err(|_| closed())?;
        let call = entry.clone();
        let running = runtime::run_call(async move {
            // The turn is the call's for as long as it runs.
            let _turn = turn;
            let work = work.into_inner().ok_or_else(closed)?;
            let mut held = Held(call.clone(), Some(call.take()?));
            let signer = held.1.as_mut().ok_or_else(closed)?;
            // The signer's own rule: a call whose future is dropped part way leaves its
            // records to be read again before the next step, and a store call it left
            // running is waited for at close (Dispatch spec 3.1).
            stop_first(call.reached(|stage| stage != Stage::Open), work(signer)).await
        });
        // A close answers this call at once, also while it waits for a thread: the
        // call's own thread sees the close too, and gives the signer back.
        // Held on the heap: the call's thread and its wait are polled inside the caller's.
        stop_first(
            entry.reached(|stage| stage != Stage::Open),
            Box::pin(async move { running.await? }),
        )
        .await
    })
    .await
}

/// `work`, unless `stop` ends first: then `work` is dropped where it waits, and this answers
/// as on a closed signer. `stop` is polled first at every wake, so a close asked by the time
/// an answer `work` waits for is ready wins: once a wake sees the close, `work` takes no
/// further step and starts no further write.
pub(crate) async fn stop_first<T>(
    stop: impl Future<Output = ()>,
    work: impl Future<Output = Result<T, SignerFfiError>>,
) -> Result<T, SignerFfiError> {
    tokio::select! {
        biased;
        () = stop => Err(closed()),
        done = work => done,
    }
}

impl Signer {
    /// [`Signer::shutdown`], waiting at most `wait` for the close.
    async fn shutdown_within(&self, wait: Duration) -> Result<(), SignerFfiError> {
        let entry = self.entry.clone();
        runtime::run(move || async move {
            if entry.outcome().is_some() {
                return Err(closed());
            }
            close(&entry);
            closed_by(&entry, tokio::time::Instant::now() + wait).await
        })
        .await
    }
}

#[uniffi::export]
impl Signer {
    /// Finish the flow in progress, resending what it signed, then publish the newest
    /// version if it isn't published yet (Dispatch spec 4.3).
    pub async fn resume(&self) -> Result<(), SignerFfiError> {
        self.call(|signer| Box::pin(async move { Ok(signer.resume().await?) }))
            .await
    }

    /// Close the signer and wait for the release of the store's records (Dispatch spec 3.1).
    /// From the moment it is called, every call answers as on a closed signer: the call the
    /// signer is running is stopped, and the calls waiting their turn don't run. The step a
    /// stopped call was in may or may not have reached the service: the next open and
    /// `resume` read the records again and go on from them. A call to the host's Homeserver or
    /// for a grant is never cancelled: it goes on to its end, and its answer is dropped.
    ///
    /// It answers the close's failure, else the release's, and the signer is closed either
    /// way; [`SignerFfiError::Closing`] alone means the close is still going on.
    /// It answers for this signer only: a release another open of the same store left owed
    /// is reported by [`shutdown_signers`] and [`crate::release_owed_locks`].
    /// If the close isn't done in 30 seconds it answers [`SignerFfiError::Closing`], and the
    /// close goes on. A shutdown of a signer already closed answers as on a closed signer.
    /// What a host does in each case:
    /// [signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store).
    pub async fn shutdown(&self) -> Result<(), SignerFfiError> {
        self.shutdown_within(SHUTDOWN_WAIT).await
    }

    /// The identity (Dispatch spec 4.3). Answered at once, also while a call runs.
    pub fn identity(&self) -> Result<Vec<u8>, SignerFfiError> {
        self.entry.status()?;
        Ok(self.identity.to_vec())
    }

    /// This install's signer ID, as of the open or the last call that ended (Dispatch spec
    /// 4.3). Answered at once, also while a call runs. The host keeps it in the app's own
    /// backup, which tells a later restore whose install `identity.json` names. It saves the
    /// ID whenever a call returns a signer, and after [`Signer::restore`] and
    /// [`KeyRecovery::recover`](crate::KeyRecovery::recover), which give this signer a new one,
    /// also where they fail (Dispatch spec 12.8).
    pub fn install_id(&self) -> Result<Vec<u8>, SignerFfiError> {
        self.entry.install_id().map(|id| id.to_vec())
    }

    /// Where the signer stands, as of the open or the last call that ended (Dispatch spec
    /// 4.3). Answered at once, also while a call runs, whose changes it doesn't show yet.
    pub fn status(&self) -> Result<SignerStatus, SignerFfiError> {
        self.entry.status()
    }
}

/// Shut down every signer this process holds on the store, as [`Signer::shutdown`] does,
/// whether or not a handle to it is left, one still being created or opened included
/// (Dispatch spec 3.1). It is for a signer the host holds no handle to, as after a cancelled
/// `create_signer` or `open_signer`. Afterwards every handle of those signers answers as on
/// a closed signer.
///
/// It answers success only when every one of them is closed and no release is owed to the
/// store. Once all of them are closed, it tries once more every release still owed to the
/// store, whichever open of the store left it, also after a close that failed. Its answer is
/// the first failure: [`SignerFfiError::Closing`] for a signer not closed within 30 seconds,
/// and then nothing is retried, since that signer may still hold the records; else a
/// signer's close or release failure, even when the retry has freed the records since, and
/// then a second call answers success; else the retry's own failure. With none open, it
/// returns at once, having asked the store for its id only. Signers are found by the
/// store's id: two stores given one id are the host's error, and this then shuts down the
/// signers of both. What a host does:
/// [signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store).
#[uniffi::export]
pub async fn shutdown_signers(store: Box<dyn HostStore>) -> Result<(), SignerFfiError> {
    shutdown_signers_within(store, SHUTDOWN_WAIT).await
}

async fn shutdown_signers_within(
    store: Box<dyn HostStore>,
    wait: Duration,
) -> Result<(), SignerFfiError> {
    // Let go off the workers on every path, early returns included.
    let host = runtime::OffWorkers::new(Arc::<dyn HostStore>::from(store));
    runtime::run(move || async move {
        let naming = Arc::clone(&host);
        let store_id = runtime::blocking(move || store_id(naming.as_ref()))
            .await?
            .map_err(StoreError::from)?;
        let (mut first, all_closed) =
            close_slot_entries(&StoreSlot::Host(store_id.clone()), wait).await;
        // Once every signer is closed, whatever release is still owed to the store is tried
        // once more, also after a close that failed; the first failure stays the answer.
        if all_closed && store::owes(&store_id) {
            let releasing = Arc::clone(&host);
            let retried = runtime::blocking(move || store::release_owed_now(releasing.as_ref()));
            let retried = match retried.await {
                Ok(answer) => answer.map_err(|failure| StoreError::from(failure).into()),
                Err(failure) => Err(failure),
            };
            if first.is_ok() {
                first = retried;
            }
        }
        first
    })
    .await
}

/// Close every open signer registered under `slot` and wait up to `wait` for all of them to
/// finish closing. Returns `(first_failure, all_closed)`; while one is still closing the
/// answer is [`SignerFfiError::Closing`], whatever another one's close answered.
pub(crate) async fn close_slot_entries(
    slot: &StoreSlot,
    wait: Duration,
) -> (Result<(), SignerFfiError>, bool) {
    let entries = open_signers().get(slot).cloned().unwrap_or_default();
    for entry in &entries {
        close(entry);
    }
    let until = tokio::time::Instant::now() + wait;
    let mut first = Ok(());
    let mut all_closed = true;
    for entry in &entries {
        let ended = closed_by(entry, until).await;
        // Closed, whatever its outcome; one still closing may still hold the records.
        all_closed &= entry.outcome().is_some();
        if first.is_ok() {
            first = ended;
        }
    }
    if !all_closed {
        first = Err(SignerFfiError::Closing);
    }
    (first, all_closed)
}

/// Faults the tests put into a closer or an opening's settlement, by the store's id, so
/// that only the test's own store is hit. Never in a production build.
#[cfg(test)]
pub(crate) mod faults {
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    static CLOSER: Mutex<Option<String>> = Mutex::new(None);
    static SETTLEMENT: Mutex<Option<String>> = Mutex::new(None);
    static MEETING: (Mutex<Vec<String>>, Condvar) = (Mutex::new(Vec::new()), Condvar::new());

    /// The next closers of the stores `ids`, one each, wait for one another before they close,
    /// each holding the thread it runs on, for 30 seconds at most.
    pub(crate) fn meet_closers(ids: Vec<String>) {
        *MEETING.0.lock().unwrap() = ids;
    }

    fn meet(id: &str) {
        let (meeting, met) = &MEETING;
        let mut waiting = meeting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(at) = waiting.iter().position(|waiting| waiting == id) else {
            return;
        };
        waiting.remove(at);
        met.notify_all();
        let _ = met.wait_timeout_while(waiting, Duration::from_secs(30), |waiting| {
            !waiting.is_empty()
        });
    }

    /// The next closer of the store `id` panics.
    pub(crate) fn panic_closer(id: String) {
        *CLOSER.lock().unwrap() = Some(id);
    }

    /// The next settlement of an opening of the store `id` panics.
    pub(crate) fn panic_settlement(id: String) {
        *SETTLEMENT.lock().unwrap() = Some(id);
    }

    fn hit(fault: &Mutex<Option<String>>, id: &str) -> bool {
        let mut fault = fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fault.as_deref() == Some(id) && fault.take().is_some()
    }

    pub(super) fn closer(id: &str) {
        meet(id);
        if hit(&CLOSER, id) {
            panic!("a test's fault in a closer");
        }
    }

    pub(super) fn settlement(id: &str) {
        if hit(&SETTLEMENT, id) {
            panic!("a test's fault in a settlement");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_host::{Held, MemoryHost};
    use crate::{
        CoreFailure, HomeserverFailure, HostHomeserver, KeyFailure, RefusalKind, StoreErrorKind,
        TransportOptions, VaultAddOutcome, VaultFailure, protocol, release_owed_locks,
    };
    use tokio::sync::Notify;

    // The first identity in spec/vectors/keys.json, also used by the host programs.
    const SEED: [u8; 32] = [
        0xf6, 0x98, 0x6c, 0xa5, 0x7b, 0xe7, 0x38, 0xd6, 0x81, 0x45, 0xe3, 0xc0, 0x6e, 0xf2, 0xd1,
        0xdc, 0x30, 0x25, 0x95, 0x2f, 0xc2, 0xbe, 0x9d, 0x62, 0x46, 0xc6, 0x49, 0x74, 0x10, 0x51,
        0x91, 0x42,
    ];
    const ORIGIN: &str = "https://dispatch.example";
    const WAIT: Duration = Duration::from_secs(10);
    /// Long enough for work that isn't held to have answered.
    const SETTLE: Duration = Duration::from_millis(150);

    // Creating and opening a signer only need read access to its existing identity.
    struct Vault(Option<[u8; 32]>);

    impl HostVault for Vault {
        fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
            Ok(self.0.map(Vec::from))
        }
        fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
            Err(VaultFailure::Locked)
        }
        fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
            Err(VaultFailure::Locked)
        }
    }

    fn vault() -> Box<dyn HostVault> {
        Box::new(Vault(Some(SEED)))
    }

    #[derive(Default)]
    struct WriteGate {
        entered: Notify,
        release: Notify,
    }

    #[derive(Default)]
    struct Home {
        files: StdMutex<BTreeMap<String, Vec<u8>>>,
        first_write: StdMutex<Option<Arc<WriteGate>>>,
        /// The writes asked of it, and those it made.
        puts: Arc<std::sync::atomic::AtomicUsize>,
        written: Arc<std::sync::atomic::AtomicUsize>,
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
            self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let gate = self.first_write.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.entered.notify_one();
                let held = tokio::time::timeout(Duration::from_secs(30), gate.release.notified());
                held.await
                    .expect("a Homeserver write held by a test was never let go");
            }
            self.files.lock().unwrap().insert(path, bytes);
            self.written
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.files.lock().unwrap().remove(&path);
            Ok(())
        }
    }

    /// An environment whose service is never reached: enough to set up and open.
    fn offline() -> Arc<SignerEnvironment> {
        protocol::sample().unwrap();
        SignerEnvironment::new(Box::<Home>::default(), TransportOptions::default()).unwrap()
    }

    fn assert_closed<T>(result: Result<T, SignerFfiError>) {
        assert!(
            matches!(result, Err(SignerFfiError::InvalidInput { ref reason }) if reason == "the signer is closed"),
            "{:?}",
            result.err()
        );
    }

    fn assert_store<T>(result: Result<T, SignerFfiError>, expected: StoreErrorKind) {
        assert!(
            matches!(result, Err(SignerFfiError::Store { kind, .. }) if kind == expected),
            "{:?}",
            result.err()
        );
    }

    /// Wait, at most 10 seconds, until `ready` holds: a state the code under test reaches,
    /// seen rather than waited for by time.
    async fn until(what: &str, ready: impl Fn() -> bool) {
        let seen = tokio::time::timeout(WAIT, async {
            while !ready() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        seen.await.unwrap_or_else(|_| panic!("never saw: {what}"));
    }

    /// The stages of the entries of the store `host` in [`OPEN`].
    fn stages(host: &MemoryHost) -> Vec<Stage> {
        let slot = StoreSlot::Host(host.store_id().unwrap());
        let open = open_signers();
        let entries = open.get(&slot).into_iter().flatten();
        entries.map(|entry| *entry.stage.borrow()).collect()
    }

    /// The calls of `signer` waiting their turn.
    #[cfg(feature = "test-fixtures")]
    fn queued(signer: &Signer) -> usize {
        signer
            .entry
            .waiting
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether `task` is still running after work that isn't held would have answered.
    async fn held_up<T>(task: &mut tokio::task::JoinHandle<T>) -> bool {
        tokio::time::timeout(SETTLE, task).await.is_err()
    }

    async fn answer<T>(task: tokio::task::JoinHandle<T>) -> T {
        tokio::time::timeout(WAIT, task).await.unwrap().unwrap()
    }

    async fn entered(gate: &Notify) {
        tokio::time::timeout(WAIT, gate.notified()).await.unwrap();
    }

    #[tokio::test]
    async fn test_signer_setup_refusals() {
        let environment = offline();
        let host = MemoryHost::default();
        assert!(matches!(
            environment.open_signer(vault(), host.boxed()).await,
            Err(SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            })
        ));
        assert!(!host.held(), "a failed open waits for its release");
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        assert_store(
            environment.open_signer(vault(), host.boxed()).await,
            StoreErrorKind::InUse,
        );
        signer.shutdown().await.unwrap();
        assert!(matches!(
            environment
                .create_signer(vault(), host.boxed(), ORIGIN.into())
                .await,
            Err(SignerFfiError::Refused {
                kind: RefusalKind::AlreadySetUp,
                ..
            })
        ));
        assert!(!host.held(), "a failed creation waits for its release");
    }

    #[tokio::test]
    async fn test_entry_finish_drops_held_signer_before_leaving_open_and_publishing_closed() {
        struct DropBarrierVault {
            armed: Arc<std::sync::atomic::AtomicBool>,
            entered: StdMutex<Option<std::sync::mpsc::Sender<()>>>,
            release: StdMutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl HostVault for DropBarrierVault {
            fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
                Ok(Some(SEED.to_vec()))
            }
            fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
                Err(VaultFailure::Locked)
            }
            fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
                Err(VaultFailure::Locked)
            }
        }

        impl Drop for DropBarrierVault {
            fn drop(&mut self) {
                if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Some(tx) = self.entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release.lock().unwrap().take() {
                        let _ = rx.recv_timeout(WAIT);
                    }
                }
            }
        }

        let environment = offline();
        let host = MemoryHost::default();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let barrier_vault = DropBarrierVault {
            armed: armed.clone(),
            entered: StdMutex::new(Some(entered_tx)),
            release: StdMutex::new(Some(release_rx)),
        };

        let signer = environment
            .create_signer(Box::new(barrier_vault), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        let entry = signer.entry.clone();
        // Move to `Closing` without starting the closer so `State::Closing` still owns the
        // `NativeSigner` (the same leftover-state shape hit when closer startup fails).
        let released = entry.start_closing();
        assert!(released.is_some());
        armed.store(true, std::sync::atomic::Ordering::SeqCst);

        let finishing = entry.clone();
        let finish_thread = std::thread::spawn(move || finishing.finish(Ok(())));
        entered_rx
            .recv_timeout(WAIT)
            .expect("finish must drop the held signer outside entry.state");

        // While the old signer's destructor is still running:
        // 1. `entry.state` is unlocked (`try_lock` succeeds) and `status()` sees `Closed`,
        // 2. `with()` must NOT prematurely publish `Stage::Closed`,
        // 3. `outcome()` stays `None` (so `shutdown_within` / `close_slot_entries` still wait),
        // 4. the entry remains listed in `OPEN` until teardown finishes.
        assert!(
            entry.state.try_lock().is_ok(),
            "entry.state must not be held while dropping leftover signer resources"
        );
        assert_closed(entry.status());
        assert!(
            entry.outcome().is_none(),
            "outcome() must stay None until Stage::Closed is published"
        );
        assert_eq!(stages(&host), vec![Stage::Closing]);
        let waiting = entry.clone();
        let mut closed_waiter =
            tokio::spawn(async move { waiting.reached(|s| s == Stage::Closed).await });
        assert!(
            held_up(&mut closed_waiter).await,
            "Stage::Closed must not publish while leftover signer resources are still dropping"
        );
        // `close_slot_entries` with a short deadline must report `Closing` (not closed) while
        // the destructor is still running.
        let (slot_res, all_closed) =
            close_slot_entries(&entry.store_slot, Duration::from_millis(50)).await;
        assert!(!all_closed);
        assert!(matches!(slot_res, Err(SignerFfiError::Closing)));

        release_tx.send(()).unwrap();
        finish_thread.join().unwrap();
        answer(closed_waiter).await;
        assert!(entry.outcome().is_some());
        assert!(stages(&host).is_empty());
        drop(released);
        drop(signer);
        until("store lock released", || !host.held()).await;
    }

    #[tokio::test]
    async fn test_signer_invalid_origin_and_empty_vault() {
        let environment = offline();
        let host = MemoryHost::default();
        assert!(matches!(
            environment
                .create_signer(vault(), host.boxed(), "no origin".into())
                .await,
            Err(SignerFfiError::InvalidData {
                kind: CoreFailure::Invalid
            })
        ));
        assert!(matches!(
            environment
                .create_signer(Box::new(Vault(None)), host.boxed(), ORIGIN.into())
                .await,
            Err(SignerFfiError::Key {
                kind: KeyFailure::Missing
            })
        ));
        assert!(!host.held());
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        signer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_signer_failed_open_answers_after_its_release() {
        // An open that fails after it took the records: its release is held, and neither
        // the open nor a shutdown through the store answers before it.
        let environment = offline();
        let host = MemoryHost::default();
        let (released, go) = host.gate(Held::Release);
        let opening = environment.clone();
        let store = host.boxed();
        let mut open = tokio::spawn(async move { opening.open_signer(vault(), store).await });
        entered(&released).await;
        assert!(
            held_up(&mut open).await,
            "the open answered before its release"
        );
        let store = host.boxed();
        let mut ending = tokio::spawn(shutdown_signers(store));
        assert!(
            held_up(&mut ending).await,
            "a shutdown answered during the opening"
        );
        go.send(None).unwrap();
        assert!(matches!(
            answer(open).await,
            Err(SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            })
        ));
        answer(ending).await.unwrap();
        assert!(!host.held());
    }

    #[tokio::test]
    async fn test_signer_dropped_opening_ends_closed() {
        // An opening whose future is dropped part way: the entry stays until the release
        // of what it took has answered, and a shutdown through the store answers only then.
        let host = MemoryHost::default();
        let id = host.store_id().unwrap();
        let (lease, released) = mpsc::unbounded_channel();
        let opening = tokio::spawn(open_entry(
            Opening::new(StoreSlot::Host(id), released),
            std::future::pending(),
        ));
        until("the opening is in the table", || {
            stages(&host) == [Stage::Opening]
        })
        .await;
        let short = Duration::from_millis(100);
        let pending = shutdown_signers_within(host.boxed(), short).await;
        assert!(
            matches!(pending, Err(SignerFfiError::Closing)),
            "{pending:?}"
        );
        opening.abort();
        assert!(opening.await.unwrap_err().is_cancelled());
        // Dropped, with its lease not released yet.
        let pending = shutdown_signers_within(host.boxed(), short).await;
        assert!(
            matches!(pending, Err(SignerFfiError::Closing)),
            "{pending:?}"
        );
        lease.send(Err(StoreFailure::Unavailable)).unwrap();
        drop(lease);
        // The release answered, with a failure: whoever is waiting for the entry then gets
        // that failure, and once it is closed nothing is left to shut down.
        let ended = tokio::time::timeout(WAIT, async {
            loop {
                match shutdown_signers_within(host.boxed(), short).await {
                    Err(SignerFfiError::Closing) => {}
                    ended => break ended,
                }
            }
        })
        .await
        .unwrap();
        match ended {
            Ok(()) => {}
            failed => assert_store(failed, StoreErrorKind::Unavailable),
        }
        shutdown_signers(host.boxed()).await.unwrap();
    }

    #[tokio::test]
    async fn test_signer_shutdown_during_opening_wins() {
        // A create held at the store's acquisition: the shutdown stops it there, waits for
        // the acquisition it left running, and the create answers as on a closed signer.
        let environment = offline();
        let host = MemoryHost::default();
        let (acquiring, go) = host.gate(Held::Acquire);
        let creating = environment.clone();
        let store = host.boxed();
        let mut create =
            tokio::spawn(
                async move { creating.create_signer(vault(), store, ORIGIN.into()).await },
            );
        entered(&acquiring).await;
        let mut ending = tokio::spawn(shutdown_signers(host.boxed()));
        assert!(
            held_up(&mut ending).await,
            "a shutdown answered during the opening"
        );
        assert!(held_up(&mut create).await);
        go.send(None).unwrap();
        assert_closed(answer(create).await);
        answer(ending).await.unwrap();
        assert!(!host.held());
        // It committed nothing: the store holds no signer, and the create runs again.
        assert!(matches!(
            environment.open_signer(vault(), host.boxed()).await,
            Err(SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            })
        ));
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        signer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_signer_closed_answers() {
        let environment = offline();
        let host = MemoryHost::default();
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        let id = signer.install_id().unwrap();
        let identity = signer.identity().unwrap();
        signer.shutdown().await.unwrap();
        assert_closed(signer.resume().await);
        assert_closed(signer.status());
        assert_closed(signer.identity());
        assert_closed(signer.install_id());
        assert_closed(signer.shutdown().await);
        assert!(!host.held());

        let reopened = environment
            .open_signer(vault(), host.boxed())
            .await
            .unwrap();
        assert_eq!(reopened.install_id().unwrap(), id);
        assert_eq!(reopened.identity().unwrap(), identity);
        drop(reopened);
        // The last handle's drop closes the signer, and an open right after it waits for
        // that close.
        environment
            .open_signer(vault(), host.boxed())
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_signer_shutdown_waits_for_the_release() {
        let environment = offline();
        let host = MemoryHost::default();
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        let (releasing, go) = host.gate(Held::Release);
        let ending = signer.clone();
        let mut shutdown = tokio::spawn(async move { ending.shutdown().await });
        entered(&releasing).await;
        assert!(
            held_up(&mut shutdown).await,
            "shutdown answered before the release"
        );
        // Closed for every call from the moment the shutdown began.
        assert_closed(signer.status());
        assert_closed(signer.identity());
        assert_closed(signer.resume().await);
        // A second shutdown and one through the store join the same close.
        let again = signer.clone();
        let mut second = tokio::spawn(async move { again.shutdown().await });
        let mut through_store = tokio::spawn(shutdown_signers(host.boxed()));
        assert!(held_up(&mut second).await);
        assert!(held_up(&mut through_store).await);
        go.send(None).unwrap();
        answer(shutdown).await.unwrap();
        answer(second).await.unwrap();
        answer(through_store).await.unwrap();
        assert!(!host.held());
        assert_closed(signer.shutdown().await);
    }

    #[tokio::test]
    async fn test_signer_shutdown_answers_closing_while_another_still_closes() {
        // Two openings of one store: the first fails while the shutdown waits and its
        // release answers a failure, the second never finishes. The shutdown answers
        // `Closing`, not the first one's failure, since the second may still hold records.
        let host = MemoryHost::default();
        let slot = StoreSlot::Host(host.store_id().unwrap());
        let (lease, released) = mpsc::unbounded_channel();
        lease.send(Err(StoreFailure::Unavailable)).unwrap();
        let fail = Arc::new(Notify::new());
        let failing = tokio::spawn(open_entry(Opening::new(slot.clone(), released), {
            let fail = fail.clone();
            async move {
                fail.notified().await;
                Err(closed())
            }
        }));
        let (held, released) = mpsc::unbounded_channel();
        let stuck = tokio::spawn(open_entry(
            Opening::new(slot.clone(), released),
            std::future::pending(),
        ));
        until("both openings are in the table", || {
            stages(&host).len() == 2
        })
        .await;
        let ending = tokio::spawn(shutdown_signers_within(host.boxed(), SETTLE * 2));
        until("the shutdown asked both to close", || {
            open_signers()
                .get(&slot)
                .into_iter()
                .flatten()
                .all(|entry| {
                    entry.with(|state| matches!(state, State::Opening { close_asked: true }))
                })
        })
        .await;
        fail.notify_one();
        let ended = answer(ending).await;
        assert!(matches!(ended, Err(SignerFfiError::Closing)), "{ended:?}");
        drop(lease);
        assert!(failing.await.unwrap().is_err());
        stuck.abort();
        let _ = stuck.await;
        drop(held);
        until("the stuck opening settled", || stages(&host).is_empty()).await;
    }

    #[tokio::test]
    async fn test_signer_shutdown_answers_the_release_failure() {
        let environment = offline();
        let host = MemoryHost::default();
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        host.state().fail_release = Some(StoreFailure::Unavailable);
        assert_store(signer.shutdown().await, StoreErrorKind::Unavailable);
        assert_closed(signer.status());
        assert_closed(signer.shutdown().await);
        // The release stays owed until the host's own call settles it.
        assert!(host.held());
        release_owed_locks(host.boxed()).await.unwrap();
        assert!(!host.held());
        environment
            .open_signer(vault(), host.boxed())
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    }

    // The third read's points, each shown on the code as it is.

    #[tokio::test]
    async fn test_signer_unknown_acquisition_is_never_reported_closed() {
        // The host takes the namespace and answers that it doesn't know; its release fails
        // too, so the namespace stays held and a release is owed. A shutdown through the
        // store must not answer success while it is so.
        let environment = offline();
        let host = MemoryHost::default();
        host.state().unknown_acquire = true;
        host.state().fail_release = Some(StoreFailure::Unavailable);
        assert_store(
            environment.open_signer(vault(), host.boxed()).await,
            StoreErrorKind::Unknown,
        );
        assert!(host.held());
        // While the release keeps failing, a shutdown through the store says so.
        host.state().failing_releases = 1;
        let ended = shutdown_signers(host.boxed()).await;
        assert!(
            ended.is_err(),
            "shut down with the namespace still held: {ended:?}"
        );
        assert!(host.held());
        // Once it can be released, the shutdown releases it, and only then answers success.
        shutdown_signers(host.boxed()).await.unwrap();
        assert!(!host.held());
    }

    #[tokio::test]
    async fn test_signer_failed_open_with_an_owed_release_is_never_reported_closed() {
        // An open of an empty store takes the namespace, finds no signer, and its release
        // fails: the namespace stays held. A shutdown through the store must not answer
        // success while it is so.
        let environment = offline();
        let host = MemoryHost::default();
        host.state().fail_release = Some(StoreFailure::Unavailable);
        assert!(matches!(
            environment.open_signer(vault(), host.boxed()).await,
            Err(SignerFfiError::Refused {
                kind: RefusalKind::NotSetUp,
                ..
            })
        ));
        assert!(host.held());
        // While the release keeps failing, a shutdown through the store says so.
        host.state().failing_releases = 1;
        let ended = shutdown_signers(host.boxed()).await;
        assert!(
            ended.is_err(),
            "shut down with the namespace still held: {ended:?}"
        );
        assert!(host.held());
        // Once it can be released, the shutdown releases it, and only then answers success.
        shutdown_signers(host.boxed()).await.unwrap();
        assert!(!host.held());
    }

    #[tokio::test]
    async fn test_signer_cancelled_open_isnt_missed_by_a_shutdown() {
        // An open polled once is in the table already, before anything a cancel could leave
        // running. Its caller then stops waiting: the open goes on, and a shutdown through
        // the store finds it, waits for it and closes it.
        let environment = offline();
        let host = MemoryHost::default();
        environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
        let mut open = Box::pin(environment.open_signer(vault(), host.boxed()));
        tokio::select! {
            biased;
            _ = &mut open => panic!("opened in one poll"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(
            stages(&host),
            [Stage::Opening],
            "not listed after the first poll"
        );
        drop(open);
        shutdown_signers(host.boxed()).await.unwrap();
        assert!(stages(&host).is_empty());
        assert!(!host.held());
    }

    #[tokio::test]
    async fn test_signer_opener_that_loses_to_a_shutdown_answers_after_the_release() {
        // A shutdown through the store during a successful create wins. The create's
        // answer comes only once the records it took are released.
        let environment = offline();
        let host = MemoryHost::default();
        let (acquiring, go_acquire) = host.gate(Held::Acquire);
        let creating = environment.clone();
        let store = host.boxed();
        let mut create =
            tokio::spawn(
                async move { creating.create_signer(vault(), store, ORIGIN.into()).await },
            );
        entered(&acquiring).await;
        let ending = tokio::spawn(shutdown_signers(host.boxed()));
        until("the shutdown asked the opening to close", || {
            open_signers()
                .get(&StoreSlot::Host(host.store_id().unwrap()))
                .into_iter()
                .flatten()
                .any(|entry| {
                    entry.with(|state| matches!(state, State::Opening { close_asked: true }))
                })
        })
        .await;
        let (releasing, go_release) = host.gate(Held::Release);
        go_acquire.send(None).unwrap();
        entered(&releasing).await;
        assert!(
            held_up(&mut create).await,
            "the create answered with its records still held"
        );
        go_release.send(None).unwrap();
        assert_closed(answer(create).await);
        answer(ending).await.unwrap();
    }

    #[tokio::test]
    async fn test_signer_vault_is_let_go_off_the_runtime_workers() {
        // The last reference to the host's vault goes when the signer is closed: never on
        // one of the two workers, which a host object's teardown must not hold.
        #[derive(Clone, Default)]
        struct Watched(Arc<StdMutex<Option<bool>>>);
        impl HostVault for Watched {
            fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
                Ok(Some(SEED.to_vec()))
            }
            fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
                Err(VaultFailure::Locked)
            }
            fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
                Err(VaultFailure::Locked)
            }
        }
        struct Teardown(Watched);
        impl HostVault for Teardown {
            fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
                self.0.load()
            }
            fn add(&self, bytes: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
                self.0.add(bytes)
            }
            fn delete(&self, bytes: Vec<u8>) -> Result<(), VaultFailure> {
                self.0.delete(bytes)
            }
        }
        impl Drop for Teardown {
            fn drop(&mut self) {
                // Not inside a task a worker polls: on a thread given to the work.
                let off_the_workers = tokio::task::try_id().is_none() || runtime::on_own_thread();
                *self.0.0.lock().unwrap() = Some(off_the_workers);
            }
        }
        let environment = offline();
        let host = MemoryHost::default();
        let seen = Watched::default();
        let signer = environment
            .create_signer(
                Box::new(Teardown(seen.clone())),
                host.boxed(),
                ORIGIN.into(),
            )
            .await
            .unwrap();
        signer.shutdown().await.unwrap();
        assert_eq!(
            *seen.0.lock().unwrap(),
            Some(true),
            "the vault was let go on a runtime worker"
        );
    }

    #[tokio::test]
    async fn test_signer_store_id_is_read_on_the_callers_thread() {
        // The opening's first host call runs on the thread that polls the export, before
        // anything a cancel could detach: never one of the bindings' own threads.
        let environment = offline();
        let host = MemoryHost::default();
        let caller = std::thread::current().name().map(str::to_owned);
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        let named = host.state().store_id_threads.clone();
        assert_eq!(named.first().cloned().flatten(), caller);
        assert_ne!(caller.as_deref(), Some("pubky-dispatch-signer"));
        signer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_signer_closer_that_panics_still_ends_closed() {
        // A closer that panics records a failure: the entry doesn't stay closing, a shutdown
        // answers, and the store opens again.
        let environment = offline();
        let host = MemoryHost::default();
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        faults::panic_closer(host.store_id().unwrap());
        let ended = signer.shutdown().await;
        assert!(
            matches!(ended, Err(SignerFfiError::Unknown { .. })),
            "{ended:?}"
        );
        assert!(stages(&host).is_empty());
        shutdown_signers(host.boxed()).await.unwrap();
        environment
            .open_signer(vault(), host.boxed())
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_signer_settlement_that_panics_still_ends_closed() {
        // The settlement of an open that failed panics: the entry doesn't stay opening, a
        // shutdown through the store answers, and the store opens again.
        let environment = offline();
        let host = MemoryHost::default();
        faults::panic_settlement(host.store_id().unwrap());
        let opening = environment.clone();
        let store = host.boxed();
        let open = tokio::spawn(async move { opening.open_signer(vault(), store).await });
        // The open's settlement panics: the open answers that failure.
        let opened = tokio::time::timeout(WAIT, open).await.unwrap().unwrap();
        assert!(
            matches!(opened, Err(SignerFfiError::Unknown { .. })),
            "{:?}",
            opened.err()
        );
        until("the entry left the table", || stages(&host).is_empty()).await;
        shutdown_signers(host.boxed()).await.unwrap();
        environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_signer_shutdown_signers_retries_a_release_that_failed_once() {
        // An open signer's release fails once. A shutdown through the store tries it once
        // more after the close, and answers the close's failure though the namespace is free
        // by then: a second shutdown through the store then answers success.
        let environment = offline();
        let host = MemoryHost::default();
        let signer = environment
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        host.state().fail_release = Some(StoreFailure::Unavailable);
        assert_store(
            shutdown_signers(host.boxed()).await,
            StoreErrorKind::Unavailable,
        );
        assert_eq!(
            host.state().releases,
            2,
            "the owed release wasn't tried once more"
        );
        assert!(!host.held());
        assert_closed(signer.status());
        shutdown_signers(host.boxed()).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_signer_closers_for_every_thread_release_everything() {
        // As many closers at once as the pool has threads, all running before any closes:
        // each then waits for its own release, which needs a thread of the pool, and every
        // release runs.
        let _alone = runtime::CALLS_FILLED.lock().await;
        let environment = offline();
        let mut signers = Vec::new();
        for _ in 0..runtime::BLOCKING_THREADS {
            let host = MemoryHost::default();
            let signer = environment
                .create_signer(vault(), host.boxed(), ORIGIN.into())
                .await
                .unwrap();
            signers.push((host, signer));
        }
        faults::meet_closers(
            signers
                .iter()
                .map(|(host, _)| host.store_id().unwrap())
                .collect(),
        );
        let ending: Vec<_> = signers
            .iter()
            .map(|(_, signer)| {
                let signer = signer.clone();
                tokio::spawn(async move { signer.shutdown().await })
            })
            .collect();
        for ended in ending {
            let ended = tokio::time::timeout(Duration::from_secs(60), ended).await;
            ended.expect("a shutdown's answer").unwrap().unwrap();
        }
        for (host, _) in &signers {
            assert_eq!(host.state().releases, 1);
            assert!(!host.held());
            assert!(!store::owes(&host.store_id().unwrap()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_signer_call_refused_its_turn_lets_its_work_go_off_the_workers() {
        let host = MemoryHost::default();
        let signer = offline()
            .create_signer(vault(), host.boxed(), ORIGIN.into())
            .await
            .unwrap();
        signer.shutdown().await.unwrap();
        // A call whose work holds something, refused its turn on the closed signer: what it
        // holds goes off the workers.
        struct Capture(std::sync::mpsc::Sender<bool>);
        impl Drop for Capture {
            fn drop(&mut self) {
                let off_the_workers = tokio::task::try_id().is_none() && runtime::on_own_thread();
                let _ = self.0.send(off_the_workers);
            }
        }
        let (told, dropped) = std::sync::mpsc::channel();
        let capture = Capture(told);
        let answer = signer
            .call(move |_| {
                Box::pin(async move {
                    drop(capture);
                    Ok(())
                })
            })
            .await;
        assert_closed(answer);
        let where_dropped = dropped.recv_timeout(Duration::from_secs(10));
        assert_eq!(where_dropped, Ok(true), "let go late, or on a worker");
    }

    #[tokio::test]
    async fn test_signer_status_variants() {
        use NativeStatus as N;
        use SignerStatus as S;
        let id = [7; 16];
        for (native, expected) in [
            (N::Enrolling, S::Enrolling),
            (N::FirstEnrollmentHeld, S::FirstEnrollmentHeld),
            (N::FirstAccountPresent, S::FirstAccountPresent),
            (N::Signing, S::Signing),
            (
                N::ManagedBy { install: id },
                S::ManagedBy {
                    install: id.to_vec(),
                },
            ),
            (
                N::RecordsBehind { version: 31 },
                S::RecordsBehind { version: 31 },
            ),
            (
                N::HandingOver { to_app: id },
                S::HandingOver {
                    to_app: id.to_vec(),
                },
            ),
            (N::TakingOver, S::TakingOver),
            (N::Alarm, S::Alarm),
            (N::Erasing, S::Erasing),
            (
                N::ErasedUnconfirmed { since_ms: 987 },
                S::ErasedUnconfirmed { since_ms: 987 },
            ),
            (N::Erased, S::Erased),
            (
                N::Recovering {
                    origin: ORIGIN.into(),
                },
                S::Recovering {
                    origin: ORIGIN.into(),
                },
            ),
            (
                N::RecoveryRefused {
                    origin: ORIGIN.into(),
                },
                S::RecoveryRefused {
                    origin: ORIGIN.into(),
                },
            ),
        ] {
            assert_eq!(SignerStatus::from(native), expected);
        }
    }

    #[cfg(feature = "test-fixtures")]
    mod scripted {
        use super::*;
        use crate::{FixtureService, ServiceFailure, TransportFailure};

        /// A vault whose reads wait for the test once it is armed.
        #[derive(Clone, Default)]
        struct SlowVault {
            armed: Arc<std::sync::atomic::AtomicBool>,
            entered: Arc<Notify>,
            release: Arc<StdMutex<Option<std::sync::mpsc::Receiver<()>>>>,
        }

        impl HostVault for SlowVault {
            fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
                if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    self.entered.notify_one();
                    let release = self.release.lock().unwrap().take();
                    if let Some(release) = release {
                        let held = release.recv_timeout(Duration::from_secs(30));
                        assert!(
                            !matches!(held, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
                            "a vault read held by a test was never let go"
                        );
                    }
                }
                Ok(Some(SEED.to_vec()))
            }
            fn add(&self, _: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
                Err(VaultFailure::Locked)
            }
            fn delete(&self, _: Vec<u8>) -> Result<(), VaultFailure> {
                Err(VaultFailure::Locked)
            }
        }

        fn service(home: Home) -> Arc<FixtureService> {
            protocol::sample().unwrap();
            FixtureService::new(SEED.to_vec(), Box::new(home)).unwrap()
        }

        /// A service whose Homeserver holds its first write, with the writes asked of it
        /// and the writes it made.
        fn gated() -> (
            Arc<FixtureService>,
            Arc<WriteGate>,
            [Arc<std::sync::atomic::AtomicUsize>; 2],
        ) {
            let gate = Arc::new(WriteGate::default());
            let home = Home {
                first_write: StdMutex::new(Some(gate.clone())),
                ..Home::default()
            };
            let counts = [home.puts.clone(), home.written.clone()];
            (service(home), gate, counts)
        }

        async fn create(service: &FixtureService, host: &MemoryHost) -> Arc<Signer> {
            service
                .create_signer(vault(), host.boxed(), ORIGIN.into())
                .await
                .unwrap()
        }

        fn resuming(signer: &Arc<Signer>) -> tokio::task::JoinHandle<Result<(), SignerFfiError>> {
            let running = signer.clone();
            tokio::spawn(async move { running.resume().await })
        }

        /// Open the store's signer again and finish its enrollment: sent once in all.
        async fn enrolls_once(service: &FixtureService, host: &MemoryHost) {
            let reopened = service.open_signer(vault(), host.boxed()).await.unwrap();
            reopened.resume().await.unwrap();
            assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
            assert_eq!(service.enrollments(), 1);
            reopened.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn test_signer_enrollment() {
            let service = service(Home::default());
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            assert_eq!(service.enrollments(), 0);
            assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
            let key = crate::open_keyring(vault()).await.unwrap().public_key();
            assert_eq!(signer.identity().unwrap(), key);
            assert_eq!(signer.install_id().unwrap().len(), 16);
            signer.resume().await.unwrap();
            assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
            signer.shutdown().await.unwrap();
            let reopened = service.open_signer(vault(), host.boxed()).await.unwrap();
            assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
            reopened.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn test_signer_lost_enrollment_answer() {
            let service = service(Home::default());
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let id = signer.install_id().unwrap();
            service.lose_next_enroll_answer();
            assert!(matches!(
                signer.resume().await,
                Err(SignerFfiError::Service {
                    kind: ServiceFailure::Transport,
                    transport: Some(TransportFailure::Timeout),
                    ..
                })
            ));
            assert_eq!(service.enrollments(), 1);
            signer.shutdown().await.unwrap();
            let reopened = service.open_signer(vault(), host.boxed()).await.unwrap();
            assert_eq!(reopened.install_id().unwrap(), id);
            reopened.resume().await.unwrap();
            assert_eq!(reopened.status().unwrap(), SignerStatus::Signing);
            assert_eq!(service.enrollments(), 1);
            reopened.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn test_signer_reads_answer_while_a_call_runs() {
            let (service, gate, _) = gated();
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let resume = resuming(&signer);
            entered(&gate.entered).await;
            // The resume has the signer, and the reads don't wait for it.
            assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
            assert_eq!(signer.install_id().unwrap().len(), 16);
            assert_eq!(signer.identity().unwrap().len(), 32);
            gate.release.notify_one();
            answer(resume).await.unwrap();
            // The status is the one the call left.
            assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
            signer.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn test_signer_shutdown_stops_the_running_and_the_waiting_call() {
            let (service, gate, [puts, written]) = gated();
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let mut resume = resuming(&signer);
            entered(&gate.entered).await;
            // A second call waits its turn behind the one held at the Homeserver.
            let waiting = resuming(&signer);
            until("the second call waits its turn", || queued(&signer) == 1).await;
            assert!(held_up(&mut resume).await);
            tokio::time::timeout(WAIT, signer.shutdown())
                .await
                .unwrap()
                .unwrap();
            assert_closed(answer(resume).await);
            // The waiting call never ran: the Homeserver was asked for the one write the
            // stopped call was held at, and no other.
            assert_closed(answer(waiting).await);
            assert_eq!(puts.load(std::sync::atomic::Ordering::SeqCst), 1);
            // That write is still held: the call's own thread stopped waiting for it, and the
            // signer was closed and released without it.
            assert_eq!(written.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(!host.held());
            // The host's write goes on to its end. The next signer reads the records again and
            // finishes the step, its own write of that file after the late one.
            gate.release.notify_one();
            enrolls_once(&service, &host).await;
            let puts = puts.load(std::sync::atomic::Ordering::SeqCst);
            assert!(puts > 1);
            assert_eq!(written.load(std::sync::atomic::Ordering::SeqCst), puts);
        }

        #[tokio::test]
        async fn test_signer_open_after_the_last_handle_goes_mid_call_waits_for_its_close() {
            // The only handle goes while a call is inside a store write. The signer closes,
            // and an open of the same store waits for that close rather than finding the
            // records in use.
            let service = service(Home::default());
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let (writing, go) = host.gate(Held::Commit);
            let resume = resuming(&signer);
            entered(&writing).await;
            // The caller stops waiting for the call, and lets the last handle go.
            resume.abort();
            drop(signer);
            until("the last handle's drop began the close", || {
                stages(&host) == [Stage::Closing]
            })
            .await;
            let opening = service.clone();
            let store = host.boxed();
            let mut open = tokio::spawn(async move { opening.open_signer(vault(), store).await });
            let waited = held_up(&mut open).await;
            go.send(None).unwrap();
            let opened = answer(open).await;
            assert!(
                waited,
                "the open didn't wait for the close: {:?}",
                opened.as_ref().err()
            );
            // The stopped call ended after the close and put nothing back.
            let reopened = opened.unwrap();
            assert_eq!(stages(&host), [Stage::Open]);
            reopened.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn test_signer_shutdown_answers_a_waiting_call_at_once() {
            // The running call is inside a vault read, which runs on the call's own thread
            // and can't be stopped. A call waiting its turn answers as on a closed signer as
            // soon as the shutdown begins, not when the running call ends.
            let service = service(Home::default());
            let host = MemoryHost::default();
            let (release, wait) = std::sync::mpsc::channel();
            let vault = SlowVault::default();
            *vault.release.lock().unwrap() = Some(wait);
            let signer = service
                .create_signer(Box::new(vault.clone()), host.boxed(), ORIGIN.into())
                .await
                .unwrap();
            vault.armed.store(true, std::sync::atomic::Ordering::SeqCst);
            let resume = resuming(&signer);
            entered(&vault.entered).await;
            let waiting = resuming(&signer);
            until("the second call waits its turn", || queued(&signer) == 1).await;
            let short = Duration::from_millis(200);
            assert!(matches!(
                signer.shutdown_within(short).await,
                Err(SignerFfiError::Closing)
            ));
            // The vault read is still held, and the waiting call has its answer.
            // The vault read is held until after this answer, whatever the bound.
            let waited = tokio::time::timeout(WAIT, waiting).await;
            release.send(()).unwrap();
            assert_closed(waited.expect("the waiting call's answer").unwrap());
            assert_closed(answer(resume).await);
            shutdown_signers(host.boxed()).await.unwrap();
        }

        #[tokio::test]
        async fn test_signer_shutdown_answers_what_a_stopped_call_left() {
            let service = service(Home::default());
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let (writing, go) = host.gate(Held::Commit);
            let resume = resuming(&signer);
            entered(&writing).await;
            // The resume is stopped while its write is with the host: the close waits for
            // that write and answers its failure.
            let ending = signer.clone();
            let mut shutdown = tokio::spawn(async move { ending.shutdown().await });
            assert_closed(answer(resume).await);
            assert!(
                held_up(&mut shutdown).await,
                "shutdown answered before the write it waits for"
            );
            assert!(host.held());
            go.send(Some(StoreFailure::Unknown)).unwrap();
            assert_store(answer(shutdown).await, StoreErrorKind::Unknown);
            assert!(!host.held());
            enrolls_once(&service, &host).await;
        }

        #[tokio::test]
        async fn test_signer_last_handle_drop_waits_for_a_stopped_write() {
            // Only the running call holds a handle; the signer is stopped through the
            // store while its write is with the host. The call's handle goes, and the
            // close still waits for that write: no answer and no release before it.
            let service = service(Home::default());
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let (writing, go) = host.gate(Held::Commit);
            let resume = resuming(&signer);
            drop(signer);
            entered(&writing).await;
            let mut ending = tokio::spawn(shutdown_signers(host.boxed()));
            assert_closed(answer(resume).await);
            assert!(
                held_up(&mut ending).await,
                "the store's signers were reported closed with a write still running"
            );
            assert!(host.held());
            go.send(None).unwrap();
            answer(ending).await.unwrap();
            assert!(!host.held());
            enrolls_once(&service, &host).await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn test_signer_shutdown_awaited_by_a_store_callback_answers_closing() {
            // A store callback of the running call waits, on another thread, for the
            // signer's shutdown. The shutdown can't finish before the callback returns, so
            // it answers that the signer is closing; the close ends once the callback has
            // returned.
            let service = service(Home::default());
            let host = MemoryHost::default();
            let signer = create(&service, &host).await;
            let (told, heard) = std::sync::mpsc::channel();
            let ending = signer.clone();
            let runtime = tokio::runtime::Handle::current();
            host.state().in_commit = Some(Box::new(move || {
                // The shutdown's own bound ends this wait.
                let (answered, answer) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let ended =
                        runtime.block_on(ending.shutdown_within(Duration::from_millis(300)));
                    answered.send(ended).unwrap();
                });
                let ended = answer.recv_timeout(Duration::from_secs(30));
                told.send(ended.expect("the shutdown's answer, within its bound"))
                    .unwrap();
            }));
            assert_closed(signer.resume().await);
            let from_callback = tokio::task::spawn_blocking(move || heard.recv_timeout(WAIT))
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(from_callback, Err(SignerFfiError::Closing)),
                "{from_callback:?}"
            );
            // The callback has returned: the close ends, and a shutdown through the store
            // answers its outcome.
            shutdown_signers(host.boxed()).await.unwrap();
            assert!(!host.held());
            assert_closed(signer.shutdown().await);
            enrolls_once(&service, &host).await;
        }

        #[tokio::test]
        async fn test_signer_vault_calls_never_hold_the_runtime() {
            // As many signers as calls may run at once, each in a vault call that the host
            // holds. A signer's call, and the vault callbacks it makes, has a thread of its
            // own, so the runtime's workers still serve a timer and the wait of one more
            // caller, who is given up without having started.
            let _alone = runtime::CALLS_FILLED.lock().await;
            let mut held = Vec::new();
            for _ in 0..4 {
                let service = service(Home::default());
                let host = MemoryHost::default();
                let (release, wait) = std::sync::mpsc::channel();
                let vault = SlowVault::default();
                *vault.release.lock().unwrap() = Some(wait);
                let signer = service
                    .create_signer(Box::new(vault.clone()), host.boxed(), ORIGIN.into())
                    .await
                    .unwrap();
                vault.armed.store(true, std::sync::atomic::Ordering::SeqCst);
                let resume = resuming(&signer);
                entered(&vault.entered).await;
                held.push((signer, resume, release));
            }
            let timer = runtime::run(|| async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(7)
            });
            assert_eq!(tokio::time::timeout(WAIT, timer).await.unwrap().unwrap(), 7);
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let begun = ran.clone();
            let fifth = runtime::run(move || async move {
                let wait = Duration::from_millis(200);
                runtime::run_call_within(wait, async move {
                    begun.store(true, std::sync::atomic::Ordering::SeqCst);
                })
                .await
            });
            assert!(matches!(
                tokio::time::timeout(WAIT, fifth).await.unwrap(),
                Err(SignerFfiError::RuntimeUnavailable)
            ));
            assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
            for (signer, resume, release) in held {
                release.send(()).unwrap();
                answer(resume).await.unwrap();
                assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
                signer.shutdown().await.unwrap();
            }
        }

        #[tokio::test]
        async fn test_signer_shutdown_signers_ends_a_signer_without_a_handle() {
            let service = service(Home::default());
            let host = MemoryHost::default();
            service
                .create_signer_losing_handle(vault(), host.boxed(), ORIGIN.into())
                .await
                .unwrap();
            assert_store(
                service.open_signer(vault(), host.boxed()).await,
                StoreErrorKind::InUse,
            );
            // Owed releases can't free it: none is owed.
            release_owed_locks(host.boxed()).await.unwrap();
            assert!(host.held());
            shutdown_signers(host.boxed()).await.unwrap();
            assert!(!host.held());
            let signer = service.open_signer(vault(), host.boxed()).await.unwrap();
            // A signer with handles left: every handle answers as closed.
            let other = signer.clone();
            shutdown_signers(host.boxed()).await.unwrap();
            assert_closed(other.status());
            assert_closed(signer.shutdown().await);
            // Nothing open: nothing to shut down, and nothing asked of the store but its id.
            let calls = host.state().calls;
            shutdown_signers(host.boxed()).await.unwrap();
            assert_eq!(host.state().calls, calls);
            service
                .open_signer(vault(), host.boxed())
                .await
                .unwrap()
                .shutdown()
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn test_signer_debug_omits_records_and_keys() {
            let service = service(Home::default());
            let signer = create(&service, &MemoryHost::default()).await;
            assert_eq!(format!("{service:?}"), "FixtureService(..)");
            assert_eq!(format!("{signer:?}"), "Signer(..)");
            let status = SignerStatus::Recovering {
                origin: ORIGIN.into(),
            };
            assert_eq!(format!("{status:?}"), "SignerStatus(..)");
            signer.shutdown().await.unwrap();
        }
    }
}
