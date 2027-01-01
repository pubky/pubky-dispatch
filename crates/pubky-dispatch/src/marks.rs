//! The per-account mark store (Dispatch spec 6.5, Dispatch wire 7.3 "Accounts and marks", "The
//! store").
//!
//! For each identity it holds an account for, the service keeps one mark, apart from the
//! state a backup restores: the newest head it signed for the identity (generation, `seq`,
//! chain hash), the account's count of changed commits as of its last acknowledged one, the
//! time floor, the service key the account is answered with, and the time the account was
//! created. Beside the marks lie the retirements of generations, one-way, and the records of
//! erasures and their unresolved attempts (Dispatch wire 7.4.16). They lie in one store, under
//! one identity record, in
//! `accounts/` under the key store's directory, which no backup of the state restores:
//!
//! - `accounts/store-id`: the store's identity, 16 random bytes in hex, written with the
//!   directory. A directory without a readable one is a store that can't be read; a store
//!   rebuilt after its loss has a new one, and every mark, retirement and erasure's record in
//!   it is gone together (Dispatch wire 7.3, Table 3).
//! - `accounts/marks/<identity>`: the identity's mark, in JSON.
//! - `accounts/retired/<identity>.<generation>`: an empty file per retired generation.
//! - `accounts/erasures/<identity>`: the time of the identity's latest erasure's record, in
//!   Unix milliseconds, as decimal text. Only completed deletion is recorded here.
//! - `accounts/erasure-attempts/<identity>`: the exact authenticated attempt, in JSON,
//!   retained until its deletion outcome is durable. It authorizes no restored deletion.
//!
//! Every write is a temporary file, synced, renamed into place, then its directory synced,
//! and is durable before its call returns. A write that fails after its rename landed and
//! before its directory sync isn't taken up: the store keeps in memory what it last wrote
//! durably, so a retry writes and syncs again before it reports success, and the store
//! syncs its directories when it opens, before it reads them. Every read-check-write runs
//! under one lock inside a blocking task, which runs to its end even if its caller stops
//! waiting. A file no writer makes, in name or content, makes the store unreadable, apart
//! from a mark file that doesn't read as a mark, which Table 1 judges (Dispatch wire 7.3).
//!
//! A store that serves under an instance lock refuses every write once the lock's last
//! confirmed check is stale ([`MarkStore::gated`]): no mark is created, moved, taken, re-keyed
//! or deleted, and no erasure's record written, while another process may hold the database
//! (Dispatch spec 6.5).

pub(crate) mod coverage;
mod erasure;
use coverage::{Observed, RecoveryPosition, RecoverySource, RecoveryUpdate};
pub(crate) use erasure::ErasureAttempt;
use erasure::{attempt_from_bytes, read_attempts};

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use parking_lot::Mutex;
use pubky_dispatch_core::chain::{ChainTip, ZERO_HASH};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use crate::keys::Faults;
use crate::keys::{
    KeyStoreError, create_private_dir, hex_bytes, is_ledger_name, is_temp_file, rename_into_place,
    sync_dir,
};
use crate::store::LockFreshness;

/// The largest mark file the store reads, in bytes; a larger one doesn't read as a mark.
pub(crate) const MAX_MARK_FILE: u64 = 4096;

/// The largest erasure's record the store reads, in bytes: a `u64` in decimal.
const MAX_ERASURE_FILE: u64 = 20;

/// The store's directories under `accounts/`.
const STORE_DIRS: [&str; 4] = ["marks", "retired", "erasures", "erasure-attempts"];

/// How far the mark reserves past the time selected by step 3, in milliseconds. The
/// reservation survives a failed commit, even when the last answer carried an earlier
/// stamp (Dispatch wire 7.3, "Time base").
pub const TIME_FLOOR_STEP_MS: u64 = 60_000;

/// Independent evidence of the contents of a fresh enrollment (Dispatch account binding 3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CreationAnchor {
    /// No independently committed fresh enrollment is known.
    #[default]
    Unproven,
    /// The expected SQL contents. Their presence in committed SQL establishes creation.
    Bound {
        /// The creation to which the evidence belongs, including after a takeover.
        created_at_ms: u64,
        /// The nonzero content commitment.
        #[serde(with = "hex_bytes")]
        digest: [u8; 32],
        /// Whether the service observed the matching creation in committed SQL.
        confirmed: bool,
    },
}

impl CreationAnchor {
    /// The content commitment for precisely this creation.
    pub fn for_creation(self, created: u64) -> Option<[u8; 32]> {
        match self {
            Self::Bound {
                created_at_ms,
                digest,
                ..
            } if created == created_at_ms => Some(digest),
            _ => None,
        }
    }
}

/// An identity's mark (Dispatch wire 7.3, "Accounts and marks"): (generation, `seq`, chain
/// hash, count, tag). One that records no head is (0, 0) with count 0 and the zero tag, or,
/// at a serving account before its first chain item, its generation, `seq` 0 and the zero
/// hash with the count and tag it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountMark {
    /// The generation of the newest head signed for the identity, or of a count recorded
    /// before any head; 0 before either.
    pub generation: u64,
    /// That head's `seq`, 0 before any.
    pub seq: u64,
    /// The chain hash at `seq`, zero before any head.
    #[serde(with = "hex_bytes")]
    pub chain_hash: [u8; 32],
    /// The account's count of changed commits as of the last commit acknowledged under the
    /// mark, 0 before any (Dispatch wire 7.3, "The mark").
    pub state_version: u64,
    /// The tag written with that count, the zero tag before any.
    #[serde(with = "hex_bytes")]
    pub state_tag: [u8; 16],
    /// The initial SQL content commitment and the creation it covers.
    pub creation_anchor: CreationAnchor,
    /// The time floor, in Unix milliseconds: at or above every time an answer for the
    /// identity carried (Dispatch wire 7.3, "Trusted time").
    pub time_floor_ms: u64,
    /// The service key the account is answered with.
    #[serde(with = "hex_bytes")]
    pub key: [u8; 32],
    /// When the account was created, in Unix milliseconds.
    pub created_at_ms: u64,
}

impl From<&AccountMark> for crate::account::Mark {
    fn from(mark: &AccountMark) -> Self {
        Self {
            generation: mark.generation,
            seq: mark.seq,
            chain_hash: mark.chain_hash,
            count: crate::account::Count {
                version: mark.state_version,
                tag: mark.state_tag,
            },
            created_at_ms: mark.created_at_ms,
        }
    }
}

impl AccountMark {
    /// A mark that has recorded nothing: (0, 0), its count 0 and its tag zero and no time floor.
    pub fn zero(key: [u8; 32], created_at_ms: u64) -> Self {
        Self {
            generation: 0,
            seq: 0,
            chain_hash: ZERO_HASH,
            state_version: 0,
            state_tag: [0; 16],
            creation_anchor: Default::default(),
            time_floor_ms: 0,
            key,
            created_at_ms,
        }
    }

    /// The head it records, (0, 0) with the zero hash before any.
    pub fn head(&self) -> ChainTip {
        ChainTip {
            generation: self.generation,
            seq: self.seq,
            chain_hash: self.chain_hash,
        }
    }

    /// Whether it records a head: a `seq` of at least 1.
    pub fn records_head(&self) -> bool {
        self.seq != 0
    }

    /// Whether it records anything acknowledged: a head, or a count above 0 (Dispatch wire
    /// 7.3, Table 1, the rows without an account).
    pub fn records_acknowledged(&self) -> bool {
        self.records_head() || self.state_version != 0
    }

    /// Whether it is a mark some writer stores: (0, 0) with the zero hash, count 0 and the
    /// zero tag; a head at a generation and a `seq` of at least 1 each; or a generation of
    /// at least 1 with `seq` 0 and the zero hash, before the first head.
    fn is_valid(&self) -> bool {
        if let CreationAnchor::Bound {
            created_at_ms,
            digest,
            ..
        } = self.creation_anchor
            && (created_at_ms > self.created_at_ms || digest == [0; 32])
        {
            return false;
        }
        if self.time_floor_ms > pubky_dispatch_core::time::MAX_TIME_MS
            || (self.state_version == 0 && self.state_tag != [0; 16])
        {
            return false;
        }
        if self.generation == 0 {
            self.seq == 0 && self.chain_hash == ZERO_HASH && self.state_version == 0
        } else {
            self.seq != 0 || self.chain_hash == ZERO_HASH
        }
    }
}

/// Whether `head` is one a mark can move to: a generation of at least 1, at a `seq` of at
/// least 1 or, before the first head, at `seq` 0 with the zero hash.
fn is_position(head: &ChainTip) -> bool {
    head.generation != 0 && (head.seq != 0 || head.chain_hash == ZERO_HASH)
}

/// Whether `head` is a head: generation and `seq` at least 1 each.
fn is_head(head: &ChainTip) -> bool {
    head.generation != 0 && head.seq != 0
}

/// What a mark moves to once the commit that holds it is durable (Dispatch wire 7.3, "The
/// mark", "Moving it"): the committed chain head, or the position before the first, and the
/// account's count of changed commits and its tag as committed, and the time the commit stamped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkTarget {
    /// The committed chain head; before the first, the generation, `seq` 0 and the zero
    /// hash.
    pub head: ChainTip,
    /// The account's count of changed commits, as committed.
    pub state_version: u64,
    /// The tag written with that count.
    pub state_tag: [u8; 16],
    /// The service time the commit stamped, in Unix milliseconds.
    pub stamped_ms: u64,
}

impl MarkTarget {
    /// The target of a committed position: `tip`, the chain tip the next item links to, with
    /// the count and its tag. Before the first chain item there is one only at a serving
    /// account (`serving`) whose count has moved: its generation, `seq` 0 and the zero hash
    /// (Dispatch wire 7.3, "The mark"). `None` where there is nothing to cover.
    pub fn of(
        tip: ChainTip,
        state_version: u64,
        state_tag: [u8; 16],
        stamped_ms: u64,
        serving: bool,
    ) -> Option<Self> {
        let target = Self {
            head: tip,
            state_version,
            state_tag,
            stamped_ms,
        };
        if is_head(&tip) {
            return Some(target);
        }
        (serving && state_version != 0 && is_position(&tip)).then_some(target)
    }

    /// Whether a mark can move to it: a valid position, and a time the service can show.
    fn is_valid(&self) -> bool {
        is_position(&self.head) && self.stamped_ms <= pubky_dispatch_core::time::MAX_TIME_MS
    }

    /// The mark it makes, with `key`, `created_at_ms` and the time floor `time_floor_ms`, or
    /// the time the commit stamped where that is later.
    fn mark(&self, key: [u8; 32], created_at_ms: u64, time_floor_ms: u64) -> AccountMark {
        AccountMark {
            generation: self.head.generation,
            seq: self.head.seq,
            chain_hash: self.head.chain_hash,
            state_version: self.state_version,
            state_tag: self.state_tag,
            creation_anchor: Default::default(),
            time_floor_ms: time_floor_ms.max(self.stamped_ms),
            key,
            created_at_ms,
        }
    }
}

/// Where a move to `target` stands against the held mark (Dispatch wire 7.3, "The mark"). A
/// later generation moves it and an earlier one is overtaken. Within the mark's generation,
/// the head's `seq` and the count move together: neither lower and one higher moves it,
/// neither higher and one lower is overtaken, both equal with the mark's tag is the same
/// mark; another chain hash at the mark's `seq`, another tag at the mark's count, or one of
/// the two lower and the other higher, is a fork. The mark moved to carries `key` and keeps its time floor.
fn order(held: &AccountMark, target: &MarkTarget, key: [u8; 32]) -> Advance {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let moved = || {
        Advance::Moved(AccountMark {
            creation_anchor: held.creation_anchor,
            ..target.mark(key, held.created_at_ms, held.time_floor_ms)
        })
    };
    match target.head.generation.cmp(&held.generation) {
        Less => return Advance::Overtaken(*held),
        Greater => return moved(),
        Equal => {}
    }
    let seq = target.head.seq.cmp(&held.seq);
    let count = target.state_version.cmp(&held.state_version);
    if (seq == Equal && target.head.chain_hash != held.chain_hash)
        || (count == Equal && target.state_tag != held.state_tag)
    {
        return Advance::Fork(*held);
    }
    match (seq, count) {
        (Equal, Equal) => Advance::Unchanged(*held),
        (Less | Equal, Less | Equal) => Advance::Overtaken(*held),
        (Greater | Equal, Greater | Equal) => moved(),
        (Less, Greater) | (Greater, Less) => Advance::Fork(*held),
    }
}

/// What the store holds for an identity, when the store can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkRead {
    /// No mark.
    Missing,
    /// A file that doesn't read as a mark: corrupt, or of a shape no writer stores.
    NotAMark,
    /// The mark.
    Mark(AccountMark),
}

/// The outcome of a write that applies only to some of what the store holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkWrite {
    /// The store now holds this mark, durably.
    Written(AccountMark),
    /// The write doesn't apply to what the store holds, which it left as it is.
    Unchanged(MarkRead),
}

/// The outcome of [`MarkStore::advance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advance {
    /// The mark moved to the head, durably.
    Moved(AccountMark),
    /// The mark is at the head and count already, with its chain hash.
    Unchanged(AccountMark),
    /// The mark is past the target: a later move overtook it. The mark stays.
    Overtaken(AccountMark),
    /// The target doesn't follow on from the mark in its generation: another chain hash at
    /// the mark's `seq`, another tag at its count, or a head and a count one lower and one
    /// higher. Refused.
    Fork(AccountMark),
    /// The mark is another account's: created at another time than the account the move
    /// is for, which was erased, and another enrolled, since its commit. The mark stays.
    OtherAccount(AccountMark),
    /// The identity has no mark to move ([`MarkStore::write_anew`] writes one).
    NoMark(MarkRead),
}

/// What the mark store can fail at.
#[derive(Debug, thiserror::Error)]
pub enum MarkStoreError {
    /// The store can't be read: its directory or its identity record is missing, can't be
    /// read or changed, or it holds a file no writer makes.
    #[error("the mark store can't be read: {0}")]
    StoreUnreadable(String),
    /// An identity that can't name a file of the store.
    #[error("invalid identity")]
    InvalidIdentity,
    /// The proposed mark, head or time floor is invalid for this transition.
    #[error("invalid head for a mark")]
    InvalidHead,
    /// A retirement of generation 0, which no account serves (Dispatch wire 7.3, Table 3).
    #[error("a retirement of generation 0")]
    InvalidGeneration,
    /// The storage failed.
    #[error("mark store storage: {0}")]
    Io(#[from] std::io::Error),
    /// No randomness for the store's identity or a temporary file's name.
    #[error("no randomness")]
    Random,
    /// A write refused: the instance lock's last confirmed check is stale, and another
    /// process may hold the database (Dispatch spec 6.5).
    #[error("the instance lock isn't confirmed")]
    LockStale,
}

impl From<KeyStoreError> for MarkStoreError {
    fn from(error: KeyStoreError) -> Self {
        match error {
            KeyStoreError::Io(error) => Self::Io(error),
            KeyStoreError::Random => Self::Random,
            KeyStoreError::InvalidId => Self::InvalidIdentity,
            other => Self::Io(std::io::Error::other(other.to_string())),
        }
    }
}

/// The readiness check of the mark store: its identity record and directories read, as
/// every request at an account needs them to.
#[derive(Clone, Debug)]
pub struct MarkStoreReadiness(pub MarkStore);

impl crate::admin::ReadinessCheck for MarkStoreReadiness {
    fn name(&self) -> &str {
        "marks"
    }

    fn check(&self) -> crate::admin::CheckFuture<'_> {
        Box::pin(async move {
            let read = self.0.identity().await;
            read.map(drop)
                .map_err(|_| "the mark store in accounts/ can't be read".to_string())
        })
    }
}

/// The per-account mark store, in `accounts/` under the key store's directory.
///
/// One process at a time may use the directory: the key store's lock
/// ([`crate::keys::FileKeyStore::lock_dir`]) holds it.
#[derive(Clone)]
pub struct MarkStore {
    inner: Arc<Inner>,
    /// The instance lock every write waits for no stale check of, if the store serves under
    /// one ([`MarkStore::gated`]).
    gate: Option<LockFreshness>,
}

impl std::fmt::Debug for MarkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MarkStore")
            .field("root", &self.inner.root)
            .finish_non_exhaustive()
    }
}

/// Validated 16-byte mark store identity (32 lowercase hex characters on disk).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct StoreId(pub(super) [u8; 16]);

impl std::fmt::Debug for StoreId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&hex::encode(self.0), f)
    }
}

/// Per-identity records read after confirming the store's erasure and attempt records.
pub(crate) struct ConfirmedIdentityInputs {
    pub(crate) mark: Result<MarkRead, MarkStoreError>,
    pub(crate) erasure_at_ms: Option<u64>,
    pub(crate) attempt: Option<ErasureAttempt>,
}

/// Atomic pre-SQL snapshot of the readable store identity plus per-identity verdict inputs.
/// Keeping `store_id` separate from per-identity record confirmation preserves `MarkStore::identity()`
/// semantics when the store itself is readable but one identity's erasure/attempt file is corrupt.
pub(crate) struct IdentityInputs {
    pub(crate) store_id: [u8; 16],
    pub(crate) records: Result<ConfirmedIdentityInputs, MarkStoreError>,
}

/// Per-identity confirmation read after verifying erasure and attempt records.
pub(crate) struct ConfirmedVerdictCheck {
    pub(crate) attempt: Option<ErasureAttempt>,
    pub(crate) retired: Option<Result<bool, MarkStoreError>>,
}

/// Atomic post-SQL confirmation of the readable store identity, pending erasure attempt,
/// and selected generation retirement read under a single mark-store lock.
pub(crate) struct VerdictCheck {
    pub(crate) store_id: [u8; 16],
    pub(crate) records: Result<ConfirmedVerdictCheck, MarkStoreError>,
}

/// One of the four record subdirectories under `accounts/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordDir {
    Marks,
    Retired,
    Erasures,
    Attempts,
}

/// Routine calls read only the identity's records. Enumeration and maintenance validate
/// the complete store (Dispatch wire 7.3, Table 1).
#[derive(Clone, Copy)]
enum RecordScope<'a> {
    Identity(&'a str),
    All,
}

/// In-memory durable observations and pending-sync changes, guarded by one mutex so every
/// read-check-write sees a single consistent snapshot and no lock-order inversion is possible.
#[derive(Default)]
struct StoreState {
    /// The last readable store identity. Loss within that store preserves observations;
    /// a rebuilt store invalidates them together before any record is used.
    store_id: Option<StoreId>,
    /// What the store last held durably for each identity read. Reads compare the live
    /// file, and only a successful directory sync publishes a changed mark.
    marks: HashMap<String, Observed>,
    /// Retirements last read or written durably, checked against their live files.
    retired: HashMap<String, BTreeSet<u64>>,
    /// Erasure records last read or written durably, checked against their live files.
    erasures: HashMap<String, u64>,
    /// Authenticated erasures whose deletion outcome is not yet published.
    attempts: HashMap<String, ErasureAttempt>,
    /// Renames and removals that landed but whose directory sync has not succeeded. Only
    /// these exact bytes may differ from the last durable value without being a lost or
    /// changed record. A successful sync publishes all changes it covers.
    pending: HashMap<PathBuf, Option<Vec<u8>>>,
}

struct Inner {
    /// The key store's directory.
    root: PathBuf,
    /// Serializes every read-check-write and protects all cached durable state inside the
    /// blocking task that runs it. A caller that stops waiting can't release it early: the
    /// task runs to its end, so writes land in the order they were checked.
    state: Mutex<StoreState>,
    /// A test waiting until a write reaches the serialized boundary.
    #[cfg(test)]
    write_waiting: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Fails directory syncs and tracks what a crash would undo, for tests.
    #[cfg(test)]
    faults: Arc<Mutex<Faults>>,
}

impl MarkStore {
    /// Open the mark store under the key store's directory `root`. Where `accounts/`
    /// doesn't exist, it is made whole with a new identity record, in a temporary directory
    /// renamed into place, so a crash never leaves a directory without one. A store that
    /// exists and can't be read opens all the same: each call answers
    /// [`MarkStoreError::StoreUnreadable`] until it can be read.
    ///
    /// # Errors
    ///
    /// When `root` or a new store can't be made.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, MarkStoreError> {
        Self::start(Inner::new(root.into()))
    }

    #[cfg(test)]
    fn open_with_faults(
        root: impl Into<PathBuf>,
        faults: Arc<Mutex<Faults>>,
    ) -> Result<Self, MarkStoreError> {
        let mut inner = Inner::new(root.into());
        inner.faults = faults;
        Self::start(inner)
    }

    fn start(inner: Inner) -> Result<Self, MarkStoreError> {
        create_private_dir(&inner.root)?;
        inner.remove_leftover_temp_dirs();
        match fs::symlink_metadata(inner.accounts()) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => inner.create_store()?,
            // Read again, and refused, by the first call.
            Err(_) => {}
        }
        {
            let mut state = inner.state.lock();
            // A store that can't be read yet stays so; each call tries again.
            let _ = inner.readable_locked(&mut state);
        }
        Ok(Self {
            inner: Arc::new(inner),
            gate: None,
        })
    }

    /// The same store, its every write refused with [`MarkStoreError::LockStale`] once
    /// `freshness`'s last confirmed check is stale: what a service serving under the instance
    /// lock writes through, so no path that creates, moves, takes, re-keys or deletes a mark,
    /// or writes an erasure's record, can skip the check (Dispatch spec 6.5).
    #[must_use]
    pub fn gated(&self, freshness: LockFreshness) -> Self {
        Self {
            inner: self.inner.clone(),
            gate: Some(freshness),
        }
    }

    async fn write<T: Send + 'static>(
        &self,
        work: impl FnOnce(Option<LockFreshness>) -> Result<T, MarkStoreError> + Send + 'static,
    ) -> Result<T, MarkStoreError> {
        let gate = self.gate.clone();
        let active = gate.as_ref().and_then(LockFreshness::track_work);
        blocking(move || {
            let _active = active;
            work(gate)
        })
        .await
    }

    /// Refuse a write while the instance lock isn't confirmed.
    fn check_gate(&self) -> Result<(), MarkStoreError> {
        match &self.gate {
            Some(freshness) if !freshness.is_fresh() => Err(MarkStoreError::LockStale),
            _ => Ok(()),
        }
    }

    /// Make the store inside an `accounts/` that holds nothing, as a volume newly mounted
    /// there does: no entry but a file system's `lost+found` and what a call that stopped
    /// part way left (empty store directories, a temporary file). `false` where anything
    /// else is there, or where this process read a store there before, and nothing is changed
    /// then. For a start while the database expects no mark store
    /// ([`crate::store::Store::expects_a_mark_store`]; Dispatch wire 7.3, "The store").
    pub(crate) async fn set_up_empty(&self) -> Result<bool, MarkStoreError> {
        let inner = self.inner.clone();
        self.write(move |gate| {
            let mut state = inner.state.lock();
            if gate.is_some_and(|gate| !gate.is_fresh()) {
                return Err(MarkStoreError::LockStale);
            }
            inner.set_up_empty(&mut state)
        })
        .await
    }

    /// The current readable mark-store identity, confirmed under its store lock.
    /// This identifies a store; it does not prove an identity's prior account history
    /// (Dispatch account binding 2).
    ///
    /// # Errors
    ///
    /// [`MarkStoreError::StoreUnreadable`] if the existing store cannot be confirmed.
    pub async fn identity(&self) -> Result<[u8; 16], MarkStoreError> {
        let inner = self.inner.clone();
        blocking(move || {
            let mut state = inner.state.lock();
            Ok(inner.readable_locked(&mut state)?.0)
        })
        .await
    }

    /// Read `identity`'s store identity, mark, erasure record, and pending erasure attempt
    /// under a single store lock so pre-SQL verdict inputs come from one consistent snapshot.
    ///
    /// # Errors
    ///
    /// [`MarkStoreError::InvalidIdentity`] before touching disk for an unnameable identity;
    /// [`MarkStoreError::StoreUnreadable`] if the store itself cannot be confirmed.
    pub(crate) async fn read_identity_inputs(
        &self,
        identity: &str,
    ) -> Result<IdentityInputs, MarkStoreError> {
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        blocking(move || {
            let mut state = inner.state.lock();
            let id = inner.readable_locked(&mut state)?;
            let records = match inner.confirm_records(&mut state, RecordScope::Identity(&identity))
            {
                Ok(()) => Ok(ConfirmedIdentityInputs {
                    mark: inner.load_mark(&mut state, &identity, id),
                    erasure_at_ms: state.erasures.get(&identity).copied(),
                    attempt: state.attempts.get(&identity).cloned(),
                }),
                Err(error) => Err(error),
            };
            Ok(IdentityInputs {
                store_id: id.0,
                records,
            })
        })
        .await
    }

    /// Confirm post-SQL verdict inputs under a single store lock: store identity, pending
    /// erasure attempt, and (when `attempt` matches `expected_attempt` and a generation is
    /// selected) whether that generation is retired.
    ///
    /// # Errors
    ///
    /// [`MarkStoreError::InvalidIdentity`] before touching disk for an unnameable identity;
    /// [`MarkStoreError::StoreUnreadable`] if the store itself cannot be confirmed.
    pub(crate) async fn confirm_verdict(
        &self,
        identity: &str,
        expected_attempt: Option<Option<ErasureAttempt>>,
        retirement_generation: Option<u64>,
    ) -> Result<VerdictCheck, MarkStoreError> {
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        blocking(move || {
            let mut state = inner.state.lock();
            let id = inner.readable_locked(&mut state)?;
            let records = match inner.confirm_records(&mut state, RecordScope::Identity(&identity))
            {
                Ok(()) => {
                    let attempt = state.attempts.get(&identity).cloned();
                    let attempt_ok = expected_attempt.as_ref().is_some_and(|exp| exp == &attempt);
                    let retired = if attempt_ok && let Some(generation) = retirement_generation {
                        Some(inner.retirement(&state, &identity, generation))
                    } else {
                        None
                    };
                    Ok(ConfirmedVerdictCheck { attempt, retired })
                }
                Err(error) => Err(error),
            };
            Ok(VerdictCheck {
                store_id: id.0,
                records,
            })
        })
        .await
    }

    /// The identity's mark: [`MarkRead::Missing`], [`MarkRead::NotAMark`] or the mark.
    ///
    /// # Errors
    ///
    /// The store can't be read; [`MarkStoreError::InvalidIdentity`].
    pub async fn read(&self, identity: &str) -> Result<MarkRead, MarkStoreError> {
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        blocking(move || inner.read_sync(&identity)).await
    }

    /// Read the complete independent predecessor selected for the locked transaction.
    /// Stamping the request may already have raised its time floor.
    pub(crate) async fn recovery_position(
        &self,
        identity: &str,
        judged: AccountMark,
    ) -> Result<Option<RecoveryPosition>, MarkStoreError> {
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        blocking(move || {
            inner.reading(RecordScope::Identity(&identity), |state, id| {
                let MarkRead::Mark(current) = inner.load_mark(state, &identity, id)? else {
                    return Ok(None);
                };
                if current.time_floor_ms < judged.time_floor_ms
                    || current
                        != (AccountMark {
                            time_floor_ms: current.time_floor_ms,
                            ..judged
                        })
                    || state.erased_after(&identity, current.created_at_ms)
                {
                    return Ok(None);
                }
                Ok(state
                    .marks
                    .get(&identity)
                    .cloned()
                    .map(|before| RecoveryPosition {
                        store_id: id.0,
                        before,
                    }))
            })
        })
        .await
    }

    /// Write (0, 0) with `key` and `created_at_ms` where the identity has no mark, or a file
    /// that doesn't read as one (Dispatch wire 7.3, Table 3: an enrollment that creates an
    /// account at an identity without a mark). A mark it holds stays.
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn create_zero(
        &self,
        identity: &str,
        key: [u8; 32],
        created_at_ms: u64,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.write_sync(gate.as_ref(), &identity, |held, _| match held {
                MarkRead::Missing | MarkRead::NotAMark => {
                    Some(AccountMark::zero(key, created_at_ms))
                }
                MarkRead::Mark(_) => None,
            })
        })
        .await
    }

    /// Create the first mark from the fresh SQL transaction, before that transaction commits.
    pub(crate) async fn create_anchored(
        &self,
        identity: &str,
        store_id: [u8; 16],
        key: [u8; 32],
        created_at_ms: u64,
        anchor: [u8; 32],
        recovery: Option<RecoverySource>,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        if anchor == [0; 32] {
            return Err(MarkStoreError::InvalidHead);
        }
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.write_sync_in_store(
                gate.as_ref(),
                &identity,
                Some(store_id),
                recovery,
                |held, _| {
                    (held == MarkRead::Missing).then_some(AccountMark {
                        creation_anchor: CreationAnchor::Bound {
                            created_at_ms,
                            digest: anchor,
                            confirmed: false,
                        },
                        ..AccountMark::zero(key, created_at_ms)
                    })
                },
            )
        })
        .await
    }

    /// Seal an observed SQL creation in its independent mark. The caller verified the
    /// committed opening receipt while holding the identity lock (account binding 3).
    pub(crate) async fn confirm_creation(
        &self,
        identity: &str,
        store_id: [u8; 16],
        read: AccountMark,
    ) -> Result<bool, MarkStoreError> {
        let CreationAnchor::Bound {
            created_at_ms,
            digest,
            confirmed,
        } = read.creation_anchor
        else {
            return Ok(false);
        };
        if created_at_ms != read.created_at_ms {
            return Ok(false);
        }
        if confirmed {
            return Ok(true);
        }
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            let sealed = AccountMark {
                creation_anchor: CreationAnchor::Bound {
                    created_at_ms,
                    digest,
                    confirmed: true,
                },
                ..read
            };
            let result = inner.write_sync_in_store(
                gate.as_ref(),
                &identity,
                Some(store_id),
                None,
                |held, state| {
                    (held == MarkRead::Mark(read) && !state.erased_after(&identity, created_at_ms))
                        .then_some(sealed)
                },
            )?;
            Ok(result == MarkWrite::Written(sealed))
        })
        .await
    }

    /// A new account takes the identity's mark `read`, the one it was judged with: its
    /// generation, `seq` and chain hash stay, as do the time floor and the identity's retirements; its key and
    /// creation time become `key` and `created_at_ms`, and its count and tag the new
    /// account's, 0 and the zero tag (Dispatch wire 7.3, Table 3, "The mark"). A mark that
    /// records no head then records nothing: it becomes (0, 0). Where the
    /// store holds another mark than `read`, or none, nothing changes.
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn take(
        &self,
        identity: &str,
        read: AccountMark,
        key: [u8; 32],
        created_at_ms: u64,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.write_sync(gate.as_ref(), &identity, |held, _| match held {
                MarkRead::Mark(mark) if mark == read && !mark.records_head() => Some(AccountMark {
                    time_floor_ms: mark.time_floor_ms,
                    creation_anchor: mark.creation_anchor,
                    ..AccountMark::zero(key, created_at_ms)
                }),
                MarkRead::Mark(mark) if mark == read => Some(AccountMark {
                    key,
                    created_at_ms,
                    state_version: 0,
                    state_tag: [0; 16],
                    ..mark
                }),
                MarkRead::Mark(_) | MarkRead::Missing | MarkRead::NotAMark => None,
            })
        })
        .await
    }

    /// Replace an exact older lifetime only with the committed head and count of an
    /// authorized recovery of the selected newer SQL lifetime (Dispatch account binding 3.2),
    /// its time floor the older mark's or the time the recovery stamped, whichever is later
    /// (Dispatch wire 7.3, "Trusted time").
    pub(crate) async fn recover_older(
        &self,
        identity: &str,
        read: AccountMark,
        store_id: [u8; 16],
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        if !target.is_valid()
            || !is_head(&target.head)
            || target.head.generation <= read.generation
            || created_at_ms <= read.created_at_ms
            || created_at_ms > pubky_dispatch_core::time::MAX_TIME_MS
        {
            return Err(MarkStoreError::InvalidHead);
        }
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.write_sync_in_store(gate.as_ref(), &identity, Some(store_id), None, |held, _| {
                (held == MarkRead::Mark(read)).then_some(AccountMark {
                    creation_anchor: read.creation_anchor,
                    ..target.mark(key, created_at_ms, read.time_floor_ms)
                })
            })
        })
        .await
    }

    /// The mark's key becomes `key`, all else staying (Dispatch wire 7.3, Table 3: an
    /// enrollment at a staged account that no document names yet, after a service key
    /// change). Only the mark at `read`'s position and creation changes, `read` being the
    /// account's own mark as the caller judged it under the account's lock, whose time floor
    /// may have risen since: a mark that moved, one of another creation, none, or one with
    /// that key already is left as it is. The caller never passes an older unassociated mark
    /// beside the account (Dispatch account binding 3.2).
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn set_key(
        &self,
        identity: &str,
        read: AccountMark,
        key: [u8; 32],
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.write_sync(gate.as_ref(), &identity, |held, _| match held {
                MarkRead::Mark(mark)
                    if mark.key != key
                        && mark.created_at_ms == read.created_at_ms
                        && mark.head() == read.head()
                        && mark.state_version == read.state_version
                        && mark.state_tag == read.state_tag =>
                {
                    Some(AccountMark { key, ..mark })
                }
                MarkRead::Mark(_) | MarkRead::Missing | MarkRead::NotAMark => None,
            })
        })
        .await
    }

    /// Raise the time floor of the mark of the identity's account created at
    /// `created_at_ms` to `floor_ms`, durably, before the commit of a time step 3 stamped
    /// past it (Dispatch wire 7.3, "Trusted time"). The floor only rises: at or above
    /// `floor_ms` already, nothing changes, nor without a mark, with another account's, or
    /// with a file that doesn't read as one.
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`];
    /// [`MarkStoreError::InvalidHead`] for a floor past the latest time the service shows.
    pub async fn raise_floor(
        &self,
        identity: &str,
        created_at_ms: u64,
        floor_ms: u64,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        if floor_ms > pubky_dispatch_core::time::MAX_TIME_MS {
            return Err(MarkStoreError::InvalidHead);
        }
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.write_sync(gate.as_ref(), &identity, |held, _| match held {
                MarkRead::Mark(mark)
                    if mark.created_at_ms == created_at_ms && mark.time_floor_ms < floor_ms =>
                {
                    Some(AccountMark {
                        time_floor_ms: floor_ms,
                        ..mark
                    })
                }
                MarkRead::Mark(_) | MarkRead::Missing | MarkRead::NotAMark => None,
            })
        })
        .await
    }

    /// Move the mark of the identity's account created at `created_at_ms` to `target`,
    /// answered with `key`, once the commit that holds it is durable (Dispatch wire 7.3,
    /// "Moving it"). The mark moves only forward, by generation, then `seq` and count,
    /// durably before this returns, its time floor kept or raised to the time the commit
    /// stamped; at the same head and count it stays, behind a later move it stays, and a
    /// fork is refused.
    ///
    /// A move runs after its commit, outside the identity's lock: the account may have been
    /// erased, and another enrolled, meanwhile. Every writer keeps a mark's creation time
    /// equal to its account's, so a mark of another creation time is another account's: it
    /// stays, and the move answers [`Advance::OtherAccount`].
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`];
    /// [`MarkStoreError::InvalidHead`] for a head at generation 0, or at `seq` 0 with another
    /// hash than the zero hash, or a stamp past the latest service time.
    pub async fn advance(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
    ) -> Result<Advance, MarkStoreError> {
        self.advance_with_source(identity, target, key, created_at_ms, None)
            .await
    }

    pub(crate) async fn advance_with_source(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
        source: Option<Arc<RecoveryUpdate>>,
    ) -> Result<Advance, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        if !target.is_valid() {
            return Err(MarkStoreError::InvalidHead);
        }
        self.write(move |gate| {
            inner.advance_sync(
                gate.as_ref(),
                &identity,
                target,
                key,
                created_at_ms,
                source.as_deref(),
            )
        })
        .await
    }

    /// Write the mark anew at `target`, with `key` and `created_at_ms`, its time floor the
    /// time the commit stamped, where the identity's mark is lost: missing, or a file that doesn't read as a mark (Dispatch wire 7.3,
    /// Table 3: a delivery that starts a generation where the mark is lost). A mark it
    /// holds stays: [`MarkStore::advance`] moves it. Nothing is written for an account an
    /// erasure's record covers, one created at or before the record: it was erased since
    /// the commit that holds the head, and a mark written for it would be a leftover.
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`];
    /// [`MarkStoreError::InvalidHead`] for a head at generation or `seq` 0, or a stamp past
    /// the latest time the service shows.
    pub async fn write_anew(
        &self,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        if !target.is_valid() || !is_head(&target.head) {
            return Err(MarkStoreError::InvalidHead);
        }
        self.write(move |gate| {
            inner.write_sync(gate.as_ref(), &identity, |held, state| match held {
                // Read under the store lock, as the record is written.
                MarkRead::Missing | MarkRead::NotAMark
                    if state.erased_after(&identity, created_at_ms) =>
                {
                    None
                }
                MarkRead::Missing | MarkRead::NotAMark => Some(target.mark(key, created_at_ms, 0)),
                MarkRead::Mark(_) => None,
            })
        })
        .await
    }

    /// Delete the identity's mark, or the file that doesn't read as one, durably. The
    /// identity's retirements stay.
    ///
    /// # Errors
    ///
    /// The store can't be read or the removal failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn delete(&self, identity: &str) -> Result<(), MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner
                .delete_sync(gate.as_ref(), &identity, None)
                .map(|_| ())
        })
        .await
    }

    /// Delete the identity's mark, durably, only where it was created at or before `at_ms`
    /// (Dispatch wire 7.3, Table 3: an account erased again deletes only a mark its erasure's
    /// record covers; a later account's mark stays). Answers whether it deleted one; a file
    /// that doesn't read as a mark stays.
    ///
    /// # Errors
    ///
    /// The store can't be read or the removal failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn delete_created_by(
        &self,
        identity: &str,
        at_ms: u64,
    ) -> Result<bool, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| inner.delete_sync(gate.as_ref(), &identity, Some(at_ms)))
            .await
    }

    /// Record the retirement of `generation` for the identity, durably (Dispatch spec 6.5).
    /// One-way: nothing removes it but a rebuilt store. Also where the identity has no
    /// mark.
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`];
    /// [`MarkStoreError::InvalidGeneration`] for generation 0 (Dispatch wire 7.3, Table 3).
    pub async fn retire(&self, identity: &str, generation: u64) -> Result<(), MarkStoreError> {
        self.check_gate()?;
        if generation == 0 {
            return Err(MarkStoreError::InvalidGeneration);
        }
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| inner.retire_sync(gate.as_ref(), &identity, generation))
            .await
    }

    /// Whether `generation` is retired for `identity`, reading that record now. A pending
    /// retirement whose directory sync failed does not count until a sync succeeds.
    ///
    /// # Errors
    ///
    /// The store or this identity's record cannot be read; [`MarkStoreError::InvalidIdentity`].
    pub async fn is_retired(
        &self,
        identity: &str,
        generation: u64,
    ) -> Result<bool, MarkStoreError> {
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        blocking(move || {
            inner.reading(RecordScope::Identity(&identity), |state, _| {
                inner.retirement(state, &identity, generation)
            })
        })
        .await
    }

    /// The identity's retired generations, ascending, after validating the complete
    /// ledgers. A verdict uses [`MarkStore::is_retired`] for its selected generation.
    ///
    /// # Errors
    ///
    /// The store can't be read; [`MarkStoreError::InvalidIdentity`].
    pub async fn retired(&self, identity: &str) -> Result<Vec<u64>, MarkStoreError> {
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        blocking(move || {
            inner.reading(RecordScope::All, |state, _| {
                Ok(state
                    .retired
                    .get(&identity)
                    .map(|generations| generations.iter().copied().collect())
                    .unwrap_or_default())
            })
        })
        .await
    }

    /// Every identity with a mark file, a file that doesn't read as a mark included,
    /// ascending.
    ///
    /// # Errors
    ///
    /// The store can't be read, or its marks directory holds a file that names no
    /// identity.
    pub async fn list(&self) -> Result<Vec<String>, MarkStoreError> {
        let inner = self.inner.clone();
        blocking(move || inner.reading(RecordScope::All, |_, _| list_marks(&inner.marks_dir())))
            .await
    }

    /// Record, durably, that `identity`'s account is erased at `erased_at_ms` (Dispatch wire
    /// 7.4.16, 7.3 Table 3): the store keeps the latest time, so an older one never replaces
    /// a newer one. Answers the time it held before, for [`MarkStore::withdraw_erasure`].
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn record_erasure(
        &self,
        identity: &str,
        erased_at_ms: u64,
    ) -> Result<Option<u64>, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| inner.record_erasure_sync(gate.as_ref(), &identity, erased_at_ms))
            .await
    }

    /// Take back the record of an erasure at `erased_at_ms` whose deletion didn't commit
    /// (Dispatch wire 7.3, Table 3): the store holds `previous` for `identity` again, durably.
    /// A later record left in its place meanwhile stays.
    ///
    /// # Errors
    ///
    /// The store can't be read or the write failed; [`MarkStoreError::InvalidIdentity`].
    pub async fn withdraw_erasure(
        &self,
        identity: &str,
        erased_at_ms: u64,
        previous: Option<u64>,
    ) -> Result<(), MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        let identity = valid_identity(identity)?;
        self.write(move |gate| {
            inner.withdraw_erasure_sync(gate.as_ref(), &identity, erased_at_ms, previous)
        })
        .await
    }

    /// The time of the erasure's record for `identity`, if any; none for an identity no file
    /// can name, which [`MarkStore::record_erasure`] refuses.
    ///
    /// # Errors
    ///
    /// The store can't be read.
    pub async fn erasure(&self, identity: &str) -> Result<Option<u64>, MarkStoreError> {
        let Ok(identity) = valid_identity(identity) else {
            return Ok(None);
        };
        let inner = self.inner.clone();
        blocking(move || {
            inner.reading(RecordScope::Identity(&identity), |state, _| {
                Ok(state.erasures.get(&identity).copied())
            })
        })
        .await
    }

    /// Every erasure's record the store holds: each identity, with the time of its latest
    /// record, ascending.
    ///
    /// # Errors
    ///
    /// The store can't be read.
    pub async fn erasures(&self) -> Result<Vec<(String, u64)>, MarkStoreError> {
        let inner = self.inner.clone();
        blocking(move || {
            inner.reading(RecordScope::All, |state, _| {
                let mut all: Vec<(String, u64)> = state
                    .erasures
                    .iter()
                    .map(|(identity, at)| (identity.clone(), *at))
                    .collect();
                all.sort_unstable();
                Ok(all)
            })
        })
        .await
    }

    /// Forget the erasures recorded before `before_ms`, whose accounts no database backup
    /// the operator keeps can hold any more (Dispatch spec 6.5); the number forgotten. The
    /// caller deletes the leftover marks a record covers first (Dispatch wire 7.3, Table 3);
    /// a record that still covers a mark, one created at or before it, stays for the next
    /// pass, also when the mark was written after the caller's deletion: without its record
    /// the leftover would read as a lost account's mark.
    ///
    /// # Errors
    ///
    /// The store can't be read or a removal failed.
    pub async fn forget_erasures_before(&self, before_ms: u64) -> Result<usize, MarkStoreError> {
        self.check_gate()?;
        let inner = self.inner.clone();
        self.write(move |gate| inner.forget_erasures_sync(gate.as_ref(), before_ms))
            .await
    }
}

impl StoreState {
    /// Whether an erasure's record covers an account of `identity` created at
    /// `created_at_ms`: one dated at or after it, every record being dated no earlier than
    /// the creation it erases (Dispatch wire 7.3, Table 3).
    fn erased_after(&self, identity: &str, created_at_ms: u64) -> bool {
        self.erasures
            .get(identity)
            .is_some_and(|at_ms| created_at_ms <= *at_ms)
    }
}

impl Inner {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            state: Mutex::new(StoreState::default()),
            #[cfg(test)]
            write_waiting: Mutex::default(),
            #[cfg(test)]
            faults: Arc::default(),
        }
    }

    fn accounts(&self) -> PathBuf {
        self.root.join("accounts")
    }

    fn marks_dir(&self) -> PathBuf {
        self.accounts().join("marks")
    }

    fn retired_dir(&self) -> PathBuf {
        self.accounts().join("retired")
    }

    fn erasures_dir(&self) -> PathBuf {
        self.accounts().join("erasures")
    }

    fn classify_dir(&self, dir: &Path) -> Option<RecordDir> {
        if dir == self.marks_dir() {
            Some(RecordDir::Marks)
        } else if dir == self.retired_dir() {
            Some(RecordDir::Retired)
        } else if dir == self.erasures_dir() {
            Some(RecordDir::Erasures)
        } else if dir == self.attempts_dir() {
            Some(RecordDir::Attempts)
        } else {
            None
        }
    }

    fn mark_path(&self, identity: &str) -> PathBuf {
        self.marks_dir().join(identity)
    }

    fn retired_path(&self, identity: &str, generation: u64) -> PathBuf {
        self.retired_dir().join(format!("{identity}.{generation}"))
    }

    /// Sync `dir` without publishing pending entries (used only while creating a brand-new
    /// store before any records exist).
    fn sync_dir_bare(&self, dir: &Path) -> Result<(), MarkStoreError> {
        #[cfg(test)]
        if self.faults.lock().fails(dir) {
            return Err(std::io::Error::other("injected directory sync failure").into());
        }
        sync_dir(dir)?;
        #[cfg(test)]
        self.faults.lock().synced(dir);
        Ok(())
    }

    /// Sync `dir`, so a rename or a removal in it is durable, then publish every pending
    /// record in `dir` into `state`.
    fn sync_dir(&self, state: &mut StoreState, dir: &Path) -> Result<(), MarkStoreError> {
        self.sync_dir_bare(dir)?;
        let covered: Vec<_> = state
            .pending
            .iter()
            .filter(|(path, _)| path.parent() == Some(dir))
            .map(|(path, bytes)| (path.clone(), bytes.clone()))
            .collect();
        for (path, bytes) in &covered {
            if read_record_file(path, MAX_MARK_FILE)? != *bytes {
                return Err(MarkStoreError::StoreUnreadable(
                    "a pending record changed".into(),
                ));
            }
        }
        let kind = self.classify_dir(dir);
        for (path, bytes) in covered {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(MarkStoreError::InvalidIdentity)?;
            match kind {
                Some(RecordDir::Marks) => {
                    state
                        .marks
                        .insert(name.to_string(), Observed::read(bytes.as_deref()));
                }
                Some(RecordDir::Retired) => {
                    let (identity, generation) = retirement_name(name)?;
                    state
                        .retired
                        .entry(identity)
                        .or_default()
                        .insert(generation);
                }
                Some(RecordDir::Erasures) => match erasure_from_bytes(bytes.as_deref())? {
                    Some(at) => {
                        state.erasures.insert(name.to_string(), at);
                    }
                    None => {
                        state.erasures.remove(name);
                    }
                },
                Some(RecordDir::Attempts) => match attempt_from_bytes(bytes.as_deref())? {
                    Some(attempt) => {
                        state.attempts.insert(name.to_string(), attempt);
                    }
                    None => {
                        state.attempts.remove(name);
                    }
                },
                None => {}
            }
            state.pending.remove(&path);
        }
        Ok(())
    }

    /// Write `bytes` to `path` atomically and durably: a temporary file, synced, renamed
    /// into place, then the directory synced.
    fn write_atomic(
        &self,
        state: &mut StoreState,
        path: &Path,
        bytes: &[u8],
    ) -> Result<(), MarkStoreError> {
        let dir = path
            .parent()
            .ok_or_else(|| MarkStoreError::Io(std::io::Error::other("path without a directory")))?;
        #[cfg(test)]
        let before = fs::read(path).ok();
        rename_into_place(dir, path, bytes, false)?;
        #[cfg(test)]
        self.faults.lock().changed(path, before);
        state
            .pending
            .insert(path.to_path_buf(), Some(bytes.to_vec()));
        self.sync_dir(state, dir)
    }

    /// Remove the file at `path` if it is there, then sync its directory, also when it was
    /// already gone: an earlier removal may have landed without its sync.
    fn remove_durably(&self, state: &mut StoreState, path: &Path) -> Result<(), MarkStoreError> {
        #[cfg(test)]
        let before = fs::read(path).ok();
        match fs::remove_file(path) {
            Ok(()) => {
                #[cfg(test)]
                self.faults.lock().changed(path, before);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let dir = path
            .parent()
            .ok_or_else(|| MarkStoreError::Io(std::io::Error::other("path without a directory")))?;
        state.pending.insert(path.to_path_buf(), None);
        self.sync_dir(state, dir)
    }

    /// Temporary directories of a store creation a crash cut short.
    fn remove_leftover_temp_dirs(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with(".accounts.")
                && name.ends_with(".tmp")
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    /// Make `accounts/` with a new identity record and all required subdirectories: built
    /// in a temporary directory, synced, renamed into place and the root synced.
    fn create_store(&self) -> Result<(), MarkStoreError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| MarkStoreError::Random)?;
        let id = hex::encode(raw);
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|_| MarkStoreError::Random)?;
        let temp = self
            .root
            .join(format!(".accounts.{}.tmp", hex::encode(suffix)));
        let result: Result<(), MarkStoreError> = (|| {
            create_private_dir(&temp)?;
            for dir in STORE_DIRS {
                create_private_dir(&temp.join(dir))?;
                self.sync_dir_bare(&temp.join(dir))?;
            }
            rename_into_place(&temp, &temp.join("store-id"), id.as_bytes(), false)?;
            self.sync_dir_bare(&temp)?;
            fs::rename(&temp, self.accounts())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temp);
        }
        result?;
        self.sync_dir_bare(&self.root)
    }

    /// [`MarkStore::set_up_empty`]. The directory is the operator's mount, so it keeps its
    /// permissions, and the identity record is written last: until then the store can't
    /// be read.
    fn set_up_empty(&self, state: &mut StoreState) -> Result<bool, MarkStoreError> {
        // A store read once in this process went away since: it isn't missing, but unmounted.
        if state.store_id.is_some() {
            return Ok(false);
        }
        let accounts = self.accounts();
        for entry in fs::read_dir(&accounts)? {
            let entry = entry?;
            // The entry's own type: a symbolic link is neither a directory nor a file here.
            let kind = entry.file_type()?;
            let holds_nothing = match entry.file_name().to_str() {
                Some("lost+found") => kind.is_dir(),
                Some(name) if STORE_DIRS.contains(&name) => {
                    kind.is_dir() && fs::read_dir(entry.path())?.next().is_none()
                }
                Some(name) => kind.is_file() && is_temp_file(name),
                None => false,
            };
            if !holds_nothing {
                return Ok(false);
            }
        }
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| MarkStoreError::Random)?;
        for dir in STORE_DIRS {
            create_private_dir(&accounts.join(dir))?;
            self.sync_dir(state, &accounts.join(dir))?;
        }
        let id = hex::encode(raw);
        rename_into_place(&accounts, &accounts.join("store-id"), id.as_bytes(), true)?;
        self.sync_dir(state, &accounts)?;
        self.sync_dir(state, &self.root)?;
        Ok(true)
    }

    /// Cached records belong only to this readable store. Loss of its identity or any
    /// directory is unknown, even where the requested mark is already in memory.
    fn confirm_store(
        &self,
        state: &mut StoreState,
        expected: StoreId,
    ) -> Result<(), MarkStoreError> {
        if read_store_id(&self.accounts())? != expected {
            // A different identity names a rebuilt store. Loss within the same store
            // keeps the old observations, so a retry cannot adopt a rollback.
            state.store_id = None;
            state.pending.clear();
            return Err(MarkStoreError::StoreUnreadable(
                "the store's identity changed".into(),
            ));
        }
        for name in STORE_DIRS {
            let path = self.accounts().join(name);
            if fs::read_dir(&path).is_err() {
                return Err(MarkStoreError::StoreUnreadable(format!(
                    "{} isn't a readable directory",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// The store's identity, reading the store first where it couldn't be read. The caller
    /// holds `state`.
    fn readable_locked(&self, state: &mut StoreState) -> Result<StoreId, MarkStoreError> {
        if let Some(id) = state.store_id {
            self.confirm_store(state, id)?;
            return Ok(id);
        }
        // An earlier process, or an earlier call, may have landed a rename or a removal
        // and stopped before its directory sync: sync every directory before reading any.
        let accounts = self.accounts();
        for dir in [
            self.marks_dir(),
            self.retired_dir(),
            self.erasures_dir(),
            self.attempts_dir(),
            accounts.clone(),
        ] {
            self.sync_dir(state, &dir).map_err(|error| {
                MarkStoreError::StoreUnreadable(format!("{}: {error}", dir.display()))
            })?;
        }
        self.sync_dir(state, &self.root)?;
        let id = read_store_id(&accounts)?;
        let retired = read_retired(&self.retired_dir())?;
        let erasures = read_erasures(&self.erasures_dir())?;
        let attempts = read_attempts(&self.attempts_dir())?;
        state.retired = retired;
        state.erasures = erasures;
        state.attempts = attempts;
        state.marks.clear();
        state.store_id = Some(id);
        Ok(id)
    }

    /// Compare live ledgers with the durable values and exact writes still awaiting a
    /// sync. Missing, malformed or replaced records make this store unknown (wire 7.3).
    fn confirm_all_records(&self, state: &mut StoreState) -> Result<(), MarkStoreError> {
        let mut expected_retired = state.retired.clone();
        let mut expected_erasures = state.erasures.clone();
        let mut expected_attempts = state.attempts.clone();
        let mut pending_erasure = false;
        let mut pending_attempt = false;
        for (path, bytes) in &state.pending {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(MarkStoreError::InvalidIdentity)?;
            let kind = path.parent().and_then(|dir| self.classify_dir(dir));
            match kind {
                Some(RecordDir::Retired) => {
                    let (identity, generation) = retirement_name(name)?;
                    expected_retired
                        .entry(identity)
                        .or_default()
                        .insert(generation);
                }
                Some(RecordDir::Attempts) => {
                    pending_attempt = true;
                    match attempt_from_bytes(bytes.as_deref())? {
                        Some(attempt) => {
                            expected_attempts.insert(name.to_string(), attempt);
                        }
                        None => {
                            expected_attempts.remove(name);
                        }
                    }
                }
                Some(RecordDir::Erasures) => {
                    pending_erasure = true;
                    match erasure_from_bytes(bytes.as_deref())? {
                        Some(at) => {
                            expected_erasures.insert(name.to_string(), at);
                        }
                        None => {
                            expected_erasures.remove(name);
                        }
                    }
                }
                Some(RecordDir::Marks) | None => {}
            }
        }
        if read_retired(&self.retired_dir())? != expected_retired
            || read_erasures(&self.erasures_dir())? != expected_erasures
            || read_attempts(&self.attempts_dir())? != expected_attempts
        {
            return Err(MarkStoreError::StoreUnreadable(
                "a durable record changed".into(),
            ));
        }
        if pending_attempt {
            self.sync_dir(state, &self.attempts_dir())?;
        }
        if pending_erasure {
            // An uncertain erasure intent is taken up only once this barrier succeeds.
            self.sync_dir(state, &self.erasures_dir())?;
        }
        Ok(())
    }

    /// Check the record this identity's verdict uses, without walking other identities.
    /// A directory sync still covers all known pending changes in that directory.
    fn confirm_records(
        &self,
        state: &mut StoreState,
        scope: RecordScope<'_>,
    ) -> Result<(), MarkStoreError> {
        let RecordScope::Identity(identity) = scope else {
            return self.confirm_all_records(state);
        };
        self.confirm_attempt(state, identity)?;
        let path = self.erasures_dir().join(identity);
        let bytes = read_record_file(&path, MAX_ERASURE_FILE)?;
        let pending = state.pending.get(&path).cloned();
        let expected = match &pending {
            Some(bytes) => bytes.clone(),
            None => state
                .erasures
                .get(identity)
                .map(|at| at.to_string().into_bytes()),
        };
        if bytes != expected {
            return Err(MarkStoreError::StoreUnreadable(
                "an erasure record changed".into(),
            ));
        }
        if pending.is_some() {
            // An uncertain erasure intent counts only after its durability barrier.
            self.sync_dir(state, &self.erasures_dir())?;
        }
        Ok(())
    }

    /// Table 1 consults the mark's generation, or the account's when its mark is lost.
    /// Never replace an observed one-way retirement with absence or an unexpected file.
    fn retirement(
        &self,
        state: &StoreState,
        identity: &str,
        generation: u64,
    ) -> Result<bool, MarkStoreError> {
        let path = self.retired_path(identity, generation);
        let bytes = read_record_file(&path, 0)?;
        let retired = state
            .retired
            .get(identity)
            .is_some_and(|held| held.contains(&generation));
        let expected = state
            .pending
            .get(&path)
            .cloned()
            .unwrap_or_else(|| retired.then(Vec::new));
        if bytes != expected {
            return Err(MarkStoreError::StoreUnreadable(
                "a retirement record changed".into(),
            ));
        }
        Ok(retired)
    }

    /// Serialize live reads with file changes and publication of their durability.
    fn reading<T>(
        &self,
        scope: RecordScope<'_>,
        read: impl FnOnce(&mut StoreState, StoreId) -> Result<T, MarkStoreError>,
    ) -> Result<T, MarkStoreError> {
        let mut state = self.state.lock();
        let id = self.readable_locked(&mut state)?;
        self.confirm_records(&mut state, scope)?;
        read(&mut state, id)
    }

    /// Run `write` under `state`, once the store can be read and the instance lock is
    /// still fresh after any wait for the blocking pool or this lock (Dispatch spec 6.5).
    fn writing<T>(
        &self,
        gate: Option<&LockFreshness>,
        scope: RecordScope<'_>,
        write: impl FnOnce(&mut StoreState, StoreId) -> Result<T, MarkStoreError>,
    ) -> Result<T, MarkStoreError> {
        #[cfg(test)]
        if let Some(waiting) = self.write_waiting.lock().take() {
            let _ = waiting.send(());
        }
        let mut state = self.state.lock();
        let id = self.readable_locked(&mut state)?;
        self.confirm_records(&mut state, scope)?;
        if gate.is_some_and(|freshness| !freshness.is_fresh()) {
            return Err(MarkStoreError::LockStale);
        }
        write(&mut state, id)
    }

    /// Validate the live mark before using cached authority. A known unsuccessful sync
    /// may leave exactly its pending bytes; any other changed valid mark has lost the
    /// authority of the one held, just as a malformed mark has (wire 7.3, Table 1).
    fn load_mark(
        &self,
        state: &mut StoreState,
        identity: &str,
        store_id: StoreId,
    ) -> Result<MarkRead, MarkStoreError> {
        if read_store_id(&self.accounts())? != store_id {
            return Err(MarkStoreError::StoreUnreadable(
                "the store's identity changed".into(),
            ));
        }
        let path = self.mark_path(identity);
        let bytes = read_record_file(&path, MAX_MARK_FILE)?;
        let observed = Observed::read(bytes.as_deref()).checked(identity, &store_id);
        let read = if let Some(held) = state.marks.get(identity) {
            if state
                .pending
                .get(&path)
                .is_some_and(|pending| *pending == bytes)
            {
                held.position
            } else if matches!(observed.position, MarkRead::Mark(_)) && observed != *held {
                MarkRead::NotAMark
            } else {
                observed.position
            }
        } else {
            // An absent file for an arbitrary identity is no durable authority to retain.
            let position = observed.position;
            if position != MarkRead::Missing {
                state.marks.insert(identity.to_string(), observed);
            }
            position
        };
        if let MarkRead::Mark(mark) = read {
            self.retirement(state, identity, mark.generation)?;
        }
        Ok(read)
    }

    fn read_sync(&self, identity: &str) -> Result<MarkRead, MarkStoreError> {
        self.reading(RecordScope::Identity(identity), |state, id| {
            self.load_mark(state, identity, id)
        })
    }

    /// Write what `next` makes of the mark held, if anything, durably, then hold it.
    fn write_sync(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        next: impl FnOnce(MarkRead, &StoreState) -> Option<AccountMark>,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.write_sync_in_store(gate, identity, None, None, next)
    }

    fn write_sync_in_store(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        expected_store: Option<[u8; 16]>,
        recovery: Option<RecoverySource>,
        next: impl FnOnce(MarkRead, &StoreState) -> Option<AccountMark>,
    ) -> Result<MarkWrite, MarkStoreError> {
        self.writing(gate, RecordScope::Identity(identity), |state, id| {
            if expected_store.is_some_and(|expected| expected != id.0) {
                return Err(MarkStoreError::StoreUnreadable(
                    "the store's identity changed".into(),
                ));
            }
            let held = self.load_mark(state, identity, id)?;
            match next(held, state) {
                Some(mark) => {
                    self.retirement(state, identity, mark.generation)?;
                    // A real write retains its prior durable absence until directory sync.
                    state
                        .marks
                        .entry(identity.to_string())
                        .or_insert_with(|| held.into());
                    self.put_mark(state, identity, held, mark, recovery.as_ref())?;
                    Ok(MarkWrite::Written(mark))
                }
                None => Ok(MarkWrite::Unchanged(held)),
            }
        })
    }

    /// Write `mark` durably, then hold it in memory. The caller holds `state` and loaded
    /// the identity's mark first.
    fn put_mark(
        &self,
        state: &mut StoreState,
        identity: &str,
        read: MarkRead,
        mark: AccountMark,
        recovery: Option<&RecoverySource>,
    ) -> Result<(), MarkStoreError> {
        // Confirmation, a time-only write and a key-only write (a staged account's mark taking
        // the current key, [`MarkStore::set_key`]) preserve the material at the same position:
        // the evidence is of the account's lifetime and position, not of its key. Across a
        // change of lifetime or count, only newly established evidence applies.
        let previous = state.marks.get(identity).and_then(|held| {
            let MarkRead::Mark(before) = read else {
                return None;
            };
            if before.head() == mark.head()
                && before.state_version == mark.state_version
                && before.state_tag == mark.state_tag
                && before.created_at_ms == mark.created_at_ms
            {
                held.recovery.clone()
            } else {
                None
            }
        });
        let bytes = Observed::encode(mark, recovery.or(previous.as_deref()))?;
        self.write_atomic(state, &self.mark_path(identity), &bytes)
    }

    fn advance_sync(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        target: MarkTarget,
        key: [u8; 32],
        created_at_ms: u64,
        source: Option<&RecoveryUpdate>,
    ) -> Result<Advance, MarkStoreError> {
        self.writing(gate, RecordScope::Identity(identity), |state, id| {
            if source.is_some_and(|update| !update.source.belongs_to(identity, &id)) {
                return Err(MarkStoreError::StoreUnreadable(
                    "the recovery source belongs to another store or identity".into(),
                ));
            }
            let mark = match self.load_mark(state, identity, id)? {
                MarkRead::Mark(mark) => mark,
                held => return Ok(Advance::NoMark(held)),
            };
            if mark.created_at_ms != created_at_ms {
                return Ok(Advance::OtherAccount(mark));
            }
            match (order(&mark, &target, key), source) {
                (Advance::Moved(moved), source) => {
                    self.retirement(state, identity, moved.generation)?;
                    let matched = source.filter(|update| {
                        state.marks.get(identity) == Some(&update.before)
                            && !state.erased_after(identity, created_at_ms)
                    });
                    self.put_mark(
                        state,
                        identity,
                        MarkRead::Mark(mark),
                        moved,
                        matched.map(|u| u.source.as_ref()),
                    )?;
                    Ok(Advance::Moved(moved))
                }
                (Advance::Unchanged(current), Some(update)) => {
                    // A different reader may already have acknowledged this exact
                    // position through SQL. It can now acquire its complete source.
                    let expected = match update.before.position {
                        MarkRead::Mark(prior) => matches!(order(&prior, &target, key),
                            Advance::Moved(result) | Advance::Unchanged(result) if result == current && result.key == key),
                        _ => false,
                    };
                    if expected
                        && !state.erased_after(identity, created_at_ms)
                        && state
                            .marks
                            .get(identity)
                            .is_some_and(|held| held.recovery.is_none())
                    {
                        self.put_mark(
                            state,
                            identity,
                            MarkRead::Mark(current),
                            current,
                            Some(&update.source),
                        )?;
                    }
                    Ok(Advance::Unchanged(current))
                }
                (held, _) => Ok(held),
            }
        })
    }

    fn delete_sync(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        created_by: Option<u64>,
    ) -> Result<bool, MarkStoreError> {
        self.writing(gate, RecordScope::Identity(identity), |state, id| {
            let held = self.load_mark(state, identity, id)?;
            if let Some(at_ms) = created_by {
                match held {
                    MarkRead::Mark(mark) if mark.created_at_ms <= at_ms => {}
                    MarkRead::Mark(_) | MarkRead::NotAMark | MarkRead::Missing => {
                        return Ok(false);
                    }
                }
            }
            // Removed and synced also when memory holds it missing: the barrier costs a
            // sync, and an earlier removal may have landed without one.
            self.remove_durably(state, &self.mark_path(identity))?;
            Ok(!matches!(held, MarkRead::Missing))
        })
    }

    fn retire_sync(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        generation: u64,
    ) -> Result<(), MarkStoreError> {
        self.writing(gate, RecordScope::Identity(identity), |state, _| {
            let held = self.retirement(state, identity, generation)?;
            if held {
                // Memory holds only a retirement whose file is durable.
                return Ok(());
            }
            self.write_atomic(state, &self.retired_path(identity, generation), b"")
        })
    }

    /// Keep the latest erasure time: an account created before it is erased again after a
    /// restore (Dispatch spec 6.5). Answers the time the store held before.
    fn record_erasure_sync(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        erased_at_ms: u64,
    ) -> Result<Option<u64>, MarkStoreError> {
        self.writing(gate, RecordScope::Identity(identity), |state, _| {
            let path = self.erasures_dir().join(identity);
            let recorded = read_erasure_file(&path)?;
            let written = if recorded.is_some_and(|recorded| recorded >= erased_at_ms) {
                // A prior rename may have landed without its directory sync.
                self.sync_dir(state, &self.erasures_dir())
            } else {
                self.write_atomic(state, &path, erased_at_ms.to_string().as_bytes())
            };
            // Only a landed change is pending. The next read checks its exact bytes
            // and syncs it; a failed rename authorizes no deletion.
            written?;
            Ok(recorded)
        })
    }

    /// Put `previous` back as `identity`'s record where the store holds `erased_at_ms`,
    /// durably, then in memory.
    fn withdraw_erasure_sync(
        &self,
        gate: Option<&LockFreshness>,
        identity: &str,
        erased_at_ms: u64,
        previous: Option<u64>,
    ) -> Result<(), MarkStoreError> {
        self.writing(gate, RecordScope::Identity(identity), |state, _| {
            let path = self.erasures_dir().join(identity);
            // Memory holds what the files hold, and a record whose file's removal landed
            // without its directory sync: the retry syncs it.
            let held = state.erasures.get(identity).copied();
            if held != Some(erased_at_ms) || previous == Some(erased_at_ms) {
                // A later record took its place, or the record was there before: it stays.
                return Ok(());
            }
            match previous {
                Some(at) => self.write_atomic(state, &path, at.to_string().as_bytes())?,
                None => self.remove_durably(state, &path)?,
            }
            Ok(())
        })
    }

    /// Remove the records of erasures before `before_ms`, each removal durable before its
    /// entry leaves memory.
    fn forget_erasures_sync(
        &self,
        gate: Option<&LockFreshness>,
        before_ms: u64,
    ) -> Result<usize, MarkStoreError> {
        self.writing(gate, RecordScope::All, |state, id| {
            let aged: Vec<(String, u64)> = state
                .erasures
                .iter()
                .filter(|(_, at)| **at < before_ms)
                .map(|(identity, at)| (identity.clone(), *at))
                .collect();
            let mut old = Vec::with_capacity(aged.len());
            for (identity, at_ms) in aged {
                let covers_a_mark = matches!(
                    self.load_mark(state, &identity, id)?,
                    MarkRead::Mark(mark) if mark.created_at_ms <= at_ms
                );
                if !covers_a_mark {
                    old.push(identity);
                }
            }
            let dir = self.erasures_dir();
            for identity in &old {
                #[cfg(test)]
                let before = fs::read(dir.join(identity)).ok();
                match fs::remove_file(dir.join(identity)) {
                    Ok(()) => {
                        #[cfg(test)]
                        self.faults.lock().changed(&dir.join(identity), before);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                state.pending.insert(dir.join(identity), None);
            }
            if !old.is_empty() {
                self.sync_dir(state, &dir)?;
            }
            Ok(old.len())
        })
    }
}

/// A read-only view of the mark store, for an operator's check beside a running service: it
/// creates, writes, syncs and locks nothing, and reads each mark as its file is then. The
/// retirements and erasure records are read again when asked for.
#[derive(Debug)]
pub struct MarkView {
    accounts: PathBuf,
    store_id: StoreId,
    /// Retirement is one-way within this store, including records observed after open.
    retired: Mutex<HashMap<String, BTreeSet<u64>>>,
}

impl MarkView {
    /// Open the view of the mark store under the key store's directory `root`.
    ///
    /// # Errors
    ///
    /// [`MarkStoreError::StoreUnreadable`] when the store isn't there or can't be read.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, MarkStoreError> {
        let accounts = root.as_ref().join("accounts");
        let store_id = read_store_id(&accounts)?;
        let retired = read_retired(&accounts.join("retired"))?;
        read_erasures(&accounts.join("erasures"))?;
        read_attempts(&accounts.join("erasure-attempts"))?;
        Ok(Self {
            accounts,
            store_id,
            retired: Mutex::new(retired),
        })
    }

    /// The current erasure record for `identity`.
    ///
    /// # Errors
    ///
    /// The store or record can't be read, or the store identity changed.
    pub fn erasure(&self, identity: &str) -> Result<Option<u64>, MarkStoreError> {
        let identity = valid_identity(identity)?;
        self.confirm_store()?;
        Ok(read_erasures(&self.accounts.join("erasures"))?
            .get(&identity)
            .copied())
    }

    fn confirm_store(&self) -> Result<(), MarkStoreError> {
        if read_store_id(&self.accounts)? != self.store_id {
            return Err(MarkStoreError::StoreUnreadable(
                "the store's identity changed".into(),
            ));
        }
        for name in STORE_DIRS {
            fs::read_dir(self.accounts.join(name))
                .map_err(|error| MarkStoreError::StoreUnreadable(error.to_string()))?;
        }
        read_attempts(&self.accounts.join("erasure-attempts"))?;
        Ok(())
    }

    /// The identity's mark as its file holds it now.
    ///
    /// # Errors
    ///
    /// The store can't be read, or its identity changed since the view opened;
    /// [`MarkStoreError::InvalidIdentity`].
    pub fn read(&self, identity: &str) -> Result<MarkRead, MarkStoreError> {
        let identity = valid_identity(identity)?;
        self.confirm_store()?;
        if read_attempts(&self.accounts.join("erasure-attempts"))?.contains_key(&identity) {
            return Err(MarkStoreError::StoreUnreadable(
                "an erasure outcome is unresolved".into(),
            ));
        }
        let bytes = read_record_file(&self.accounts.join("marks").join(&identity), MAX_MARK_FILE)?;
        Ok(Observed::read(bytes.as_deref())
            .checked(&identity, &self.store_id)
            .position)
    }

    /// The identity's current retired generations, ascending.
    ///
    /// # Errors
    ///
    /// The store or a retirement can't be read, or the store identity changed.
    pub fn retired(&self, identity: &str) -> Result<Vec<u64>, MarkStoreError> {
        let identity = valid_identity(identity)?;
        self.confirm_store()?;
        let mut observed = self.retired.lock();
        let current = read_retired(&self.accounts.join("retired"))?;
        if observed.iter().any(|(id, generations)| {
            current
                .get(id)
                .is_none_or(|held| !generations.is_subset(held))
        }) {
            return Err(MarkStoreError::StoreUnreadable(
                "an observed retirement disappeared".into(),
            ));
        }
        let generations = current
            .get(&identity)
            .map(|generations| generations.iter().copied().collect())
            .unwrap_or_default();
        *observed = current;
        Ok(generations)
    }

    /// Identities with a current mark or a recorded erasure attempt, in ascending order.
    ///
    /// # Errors
    ///
    /// The store can't be read.
    pub fn list(&self) -> Result<Vec<String>, MarkStoreError> {
        self.confirm_store()?;
        let mut identities = list_marks(&self.accounts.join("marks"))?;
        identities.extend(read_attempts(&self.accounts.join("erasure-attempts"))?.into_keys());
        identities.sort();
        identities.dedup();
        Ok(identities)
    }
}

/// Run blocking file work off the async runtime; it runs to its end even if the caller
/// stops waiting.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, MarkStoreError> + Send + 'static,
) -> Result<T, MarkStoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| MarkStoreError::Io(std::io::Error::other(error.to_string())))?
}

fn valid_identity(identity: &str) -> Result<String, MarkStoreError> {
    if is_ledger_name(identity) {
        Ok(identity.to_string())
    } else {
        Err(MarkStoreError::InvalidIdentity)
    }
}

/// The store's identity record in `accounts`: 32 lowercase hex characters.
fn read_store_id(accounts: &Path) -> Result<StoreId, MarkStoreError> {
    let bytes = fs::read(accounts.join("store-id"))
        .map_err(|error| MarkStoreError::StoreUnreadable(format!("store-id: {error}")))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| MarkStoreError::StoreUnreadable("store-id isn't UTF-8".into()))?;
    if text.len() == 32
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && let Ok(decoded) = hex::decode(&text)
        && let Ok(raw) = <[u8; 16]>::try_from(decoded)
    {
        Ok(StoreId(raw))
    } else {
        Err(MarkStoreError::StoreUnreadable(
            "store-id isn't 16 bytes in hex".into(),
        ))
    }
}

/// The name of each entry in the store's directory `dir`, `what` naming it, but a write's
/// temporary file: each a regular file whose name is UTF-8. Anything else, which no writer
/// makes, makes the store unreadable.
fn store_files(dir: &Path, what: &str) -> Result<Vec<(String, PathBuf)>, MarkStoreError> {
    let unreadable = |why: String| MarkStoreError::StoreUnreadable(format!("{what}: {why}"));
    let entries = fs::read_dir(dir).map_err(|error| unreadable(error.to_string()))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| unreadable(error.to_string()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(unreadable("a file name isn't UTF-8".into()));
        };
        if is_temp_file(name) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|error| unreadable(error.to_string()))?;
        if !kind.is_file() {
            return Err(unreadable(format!("{name} isn't a file")));
        }
        files.push((name.to_string(), entry.path()));
    }
    Ok(files)
}

fn retirement_name(name: &str) -> Result<(String, u64), MarkStoreError> {
    name.split_once('.')
        .and_then(|(identity, generation)| {
            let value = generation.parse::<u64>().ok()?;
            (is_ledger_name(identity) && value != 0 && value.to_string() == generation)
                .then(|| (identity.to_string(), value))
        })
        .ok_or_else(|| {
            MarkStoreError::StoreUnreadable(format!("retired: {name} names no retirement"))
        })
}

/// Every retirement in `dir`. A write's temporary file isn't one; any other entry that isn't
/// an empty file naming an identity and a generation above 0, as [`MarkStore::retire`]
/// writes it, makes the store unreadable: a generation-0 retirement, which no writer makes,
/// counts for nothing (Dispatch wire 7.3, Table 3).
fn read_retired(dir: &Path) -> Result<HashMap<String, BTreeSet<u64>>, MarkStoreError> {
    let mut retired: HashMap<String, BTreeSet<u64>> = HashMap::new();
    for (name, path) in store_files(dir, "retired")? {
        let (identity, generation) = retirement_name(&name)?;
        let len = fs::metadata(&path)
            .map_err(|error| MarkStoreError::StoreUnreadable(format!("retired: {error}")))?
            .len();
        if len != 0 {
            return Err(MarkStoreError::StoreUnreadable(format!(
                "retired: {name} isn't empty"
            )));
        }
        retired.entry(identity).or_default().insert(generation);
    }
    Ok(retired)
}

/// Every erasure's record in `dir`. A write's temporary file isn't one; any other entry that
/// isn't a file naming an identity and holding a time as [`MarkStore::record_erasure`]
/// writes it makes the store unreadable.
fn read_erasures(dir: &Path) -> Result<HashMap<String, u64>, MarkStoreError> {
    let mut erasures = HashMap::new();
    for (name, path) in store_files(dir, "erasures")? {
        if !is_ledger_name(&name) {
            return Err(MarkStoreError::StoreUnreadable(format!(
                "erasures: {name} names no identity"
            )));
        }
        if let Some(at) = read_erasure_file(&path)? {
            erasures.insert(name, at);
        }
    }
    Ok(erasures)
}

/// The erasure's record at `path`: `None` where there is none. A record that isn't a time in
/// decimal, without sign, leading zero or space, as the store writes it, makes the store
/// unreadable.
fn read_erasure_file(path: &Path) -> Result<Option<u64>, MarkStoreError> {
    erasure_from_bytes(read_record_file(path, MAX_ERASURE_FILE)?.as_deref())
}

fn erasure_from_bytes(bytes: Option<&[u8]>) -> Result<Option<u64>, MarkStoreError> {
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let at = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse::<u64>().ok().filter(|at| at.to_string() == text));
    at.map(Some)
        .ok_or_else(|| MarkStoreError::StoreUnreadable("erasures: a record isn't a time".into()))
}

/// Every identity with a file in `dir`, ascending.
fn list_marks(dir: &Path) -> Result<Vec<String>, MarkStoreError> {
    let mut identities = Vec::new();
    for (name, _) in store_files(dir, "marks")? {
        if !is_ledger_name(&name) {
            return Err(MarkStoreError::StoreUnreadable(format!(
                "marks: {name} names no identity"
            )));
        }
        identities.push(name);
    }
    identities.sort();
    Ok(identities)
}

fn read_record_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, MarkStoreError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(MarkStoreError::StoreUnreadable(error.to_string())),
    };
    if !file.metadata()?.is_file() {
        return Err(MarkStoreError::StoreUnreadable(
            "a record isn't a file".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    const ALICE: &str = "alice";
    const BOB: &str = "bob";
    const KEY: [u8; 32] = [7; 32];
    const OTHER_KEY: [u8; 32] = [8; 32];

    fn head(generation: u64, seq: u64, hash: u8) -> ChainTip {
        ChainTip {
            generation,
            seq,
            chain_hash: [hash; 32],
        }
    }

    fn mark_at(generation: u64, seq: u64, hash: u8, created_at_ms: u64) -> AccountMark {
        AccountMark {
            state_tag: [0; 16],
            generation,
            seq,
            chain_hash: [hash; 32],
            creation_anchor: Default::default(),
            state_version: 0,
            time_floor_ms: 0,
            key: KEY,
            created_at_ms,
        }
    }

    /// A move to `head` with count 0, stamped at time 0.
    fn at(head: ChainTip) -> MarkTarget {
        MarkTarget {
            state_tag: [0; 16],
            head,
            state_version: 0,
            stamped_ms: 0,
        }
    }

    fn open() -> (tempfile::TempDir, MarkStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MarkStore::open(dir.path()).expect("open");
        (dir, store)
    }

    fn open_faulty() -> (tempfile::TempDir, MarkStore, Arc<Mutex<Faults>>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let faults = Arc::new(Mutex::new(Faults::default()));
        let store = MarkStore::open_with_faults(dir.path(), faults.clone()).expect("open");
        (dir, store, faults)
    }

    fn crash_and_reopen(dir: &tempfile::TempDir, faults: &Arc<Mutex<Faults>>) -> MarkStore {
        faults.lock().crash();
        MarkStore::open_with_faults(dir.path(), faults.clone()).expect("reopen")
    }

    fn marks_dir(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("accounts").join("marks")
    }

    async fn with_mark(store: &MarkStore, identity: &str, to: ChainTip) -> AccountMark {
        store.create_zero(identity, KEY, 100).await.expect("zero");
        match store
            .advance(identity, at(to), KEY, 100)
            .await
            .expect("advance")
        {
            Advance::Moved(mark) => mark,
            other => panic!("not moved: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_marks_new_store_reads_missing() {
        let (dir, store) = open();
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
        let id = fs::read_to_string(dir.path().join("accounts").join("store-id")).expect("id");
        assert_eq!(id.len(), 32);
        assert!(store.list().await.expect("list").is_empty());
        assert!(store.retired(ALICE).await.expect("retired").is_empty());
    }

    #[tokio::test]
    async fn test_marks_create_zero_writes_zero_and_keeps_a_mark() {
        let (dir, store) = open();
        let zero = AccountMark::zero(KEY, 100);
        assert_eq!(
            store.create_zero(ALICE, KEY, 100).await.expect("create"),
            MarkWrite::Written(zero)
        );
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(zero));
        assert_eq!(
            store
                .create_zero(ALICE, OTHER_KEY, 200)
                .await
                .expect("again"),
            MarkWrite::Unchanged(MarkRead::Mark(zero))
        );
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(zero));
    }

    #[tokio::test]
    async fn test_marks_create_zero_replaces_a_file_that_is_not_a_mark() {
        let (dir, store) = open();
        fs::write(marks_dir(&dir).join(ALICE), b"not json").expect("write");
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::NotAMark);
        assert_eq!(
            store.create_zero(ALICE, KEY, 100).await.expect("create"),
            MarkWrite::Written(AccountMark::zero(KEY, 100))
        );
    }

    #[tokio::test]
    async fn test_marks_take_keeps_head_and_retirements() {
        let (_dir, store) = open();
        let mark = with_mark(&store, ALICE, head(2, 9, 1)).await;
        store.retire(ALICE, 2).await.expect("retire");
        let taken = AccountMark {
            key: OTHER_KEY,
            created_at_ms: 500,
            ..mark
        };
        // Another mark than the one judged isn't taken.
        let other = AccountMark { seq: 8, ..mark };
        assert_eq!(
            store
                .take(ALICE, other, OTHER_KEY, 500)
                .await
                .expect("take"),
            MarkWrite::Unchanged(MarkRead::Mark(mark))
        );
        assert_eq!(
            store.take(ALICE, mark, OTHER_KEY, 500).await.expect("take"),
            MarkWrite::Written(taken)
        );
        assert_eq!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(taken)
        );
        assert_eq!(store.retired(ALICE).await.expect("retired"), vec![2]);
    }

    #[tokio::test]
    async fn test_marks_take_resets_the_count_across_a_restart() {
        // A lost account's mark, at a count of 50; the new account's count starts at 0.
        let (dir, store) = open();
        store.create_zero(ALICE, KEY, 100).await.expect("zero");
        let held = MarkTarget {
            state_tag: [3; 16],
            state_version: 50,
            ..at(head(2, 9, 1))
        };
        let Advance::Moved(mark) = store.advance(ALICE, held, KEY, 100).await.expect("held") else {
            panic!("not moved");
        };
        let taken = store.take(ALICE, mark, OTHER_KEY, 500).await.expect("take");
        assert!(
            matches!(
                taken,
                MarkWrite::Written(taken) if taken.state_version == 0 && taken.state_tag == [0; 16]
            ),
            "{taken:?}"
        );
        // A restart reads the taken mark, its count the new account's.
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        let MarkRead::Mark(read) = store.read(ALICE).await.expect("read") else {
            panic!("no mark");
        };
        assert_eq!(
            (read.head(), read.state_version, read.state_tag),
            (mark.head(), 0, [0; 16])
        );
        // The new account's first write at the mark's head moves the mark, and the state
        // there is judged healthy, not behind (Dispatch wire 7.3, Table 3).
        let first = MarkTarget {
            state_tag: [0; 16],
            state_version: 1,
            ..at(head(2, 9, 1))
        };
        let Advance::Moved(moved) = store
            .advance(ALICE, first, OTHER_KEY, 500)
            .await
            .expect("first write")
        else {
            panic!("not moved");
        };
        let account = crate::account::Account {
            activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
            state: crate::account::AccountState::Serving(head(2, 9, 1)),
            count: crate::account::Count {
                version: 1,
                tag: [0; 16],
            },
            created_at_ms: 500,
            document_generation: Some(2),
            enrolled_generation: 2,
        };
        let judged = crate::account::judge(&crate::account::Inputs {
            account: Some(&account),
            mark: &crate::account::MarkInput::Mark((&moved).into()),
            stub_at_mark: None,
            tag_at_mark: Some(first.state_tag),
            erasure_at_ms: None,
            retired: &[],
        });
        assert_eq!(judged.verdict, crate::account::Verdict::Healthy);
    }

    #[test]
    fn test_marks_order_by_generation_head_and_count() {
        // The mark held: head (2, 5) with hash 1, count 8, time floor 1_000 (Dispatch wire
        // 7.3, "The mark", "Trusted time").
        let held = AccountMark {
            state_version: 8,
            time_floor_ms: 1_000,
            ..mark_at(2, 5, 1, 100)
        };
        let stamped = |generation, seq, hash, state_version, stamped_ms| MarkTarget {
            state_tag: [0; 16],
            head: head(generation, seq, hash),
            state_version,
            stamped_ms,
        };
        let to = |generation, seq, hash, state_version| {
            stamped(generation, seq, hash, state_version, 500)
        };
        let floored = |generation, seq, hash, state_version, time_floor_ms| {
            Advance::Moved(AccountMark {
                state_version,
                time_floor_ms,
                key: OTHER_KEY,
                ..mark_at(generation, seq, hash, 100)
            })
        };
        let moved = |generation, seq, hash, state_version| {
            floored(generation, seq, hash, state_version, 1_000)
        };
        let cases = [
            (
                "the same head and count",
                to(2, 5, 1, 8),
                Advance::Unchanged(held),
            ),
            ("a write past the head", to(2, 5, 1, 9), moved(2, 5, 1, 9)),
            ("a later head", to(2, 7, 4, 9), moved(2, 7, 4, 9)),
            (
                "a later head, the same count",
                to(2, 6, 4, 8),
                moved(2, 6, 4, 8),
            ),
            ("a lower count", to(2, 5, 1, 7), Advance::Overtaken(held)),
            (
                "a lower head and count",
                to(2, 4, 9, 7),
                Advance::Overtaken(held),
            ),
            (
                "an earlier generation",
                to(1, 50, 1, 90),
                Advance::Overtaken(held),
            ),
            ("a later generation", to(3, 1, 5, 0), moved(3, 1, 5, 0)),
            (
                "a stamp past the floor",
                stamped(2, 7, 4, 9, 2_000),
                floored(2, 7, 4, 9, 2_000),
            ),
            (
                "another hash at the head",
                to(2, 5, 2, 8),
                Advance::Fork(held),
            ),
            (
                "another hash, a later count",
                to(2, 5, 2, 9),
                Advance::Fork(held),
            ),
            (
                "another hash, a lower count",
                to(2, 5, 2, 7),
                Advance::Fork(held),
            ),
            (
                "a lower head, a later count",
                to(2, 4, 1, 9),
                Advance::Fork(held),
            ),
            (
                "a later head, a lower count",
                to(2, 6, 4, 7),
                Advance::Fork(held),
            ),
        ];
        for (case, target, expected) in cases {
            assert_eq!(order(&held, &target, OTHER_KEY), expected, "{case}");
        }
        // The count's tag: at the mark's count another tag is another history, a fork; past
        // it, the target's own tag moves with it.
        let tagged = |seq, hash, state_version, tag| MarkTarget {
            state_tag: [tag; 16],
            ..to(2, seq, hash, state_version)
        };
        assert_eq!(
            order(&held, &tagged(5, 1, 8, 4), OTHER_KEY),
            Advance::Fork(held)
        );
        assert_eq!(
            order(&held, &tagged(6, 4, 8, 4), OTHER_KEY),
            Advance::Fork(held)
        );
        assert_eq!(
            order(&held, &tagged(5, 1, 9, 4), OTHER_KEY),
            Advance::Moved(AccountMark {
                state_version: 9,
                state_tag: [4; 16],
                key: OTHER_KEY,
                ..held
            })
        );
    }

    #[tokio::test]
    async fn test_marks_position_before_the_first_head_holds_a_count() {
        // A serving account before its first chain item: its generation, `seq` 0 and the
        // zero hash, with its count and tag (Dispatch wire 7.3, "The mark").
        let (dir, store) = open();
        store.create_zero(ALICE, KEY, 100).await.expect("zero");
        let before_head = |state_version, tag| MarkTarget {
            stamped_ms: 250,
            head: ChainTip {
                generation: 2,
                seq: 0,
                chain_hash: ZERO_HASH,
            },
            state_version,
            state_tag: [tag; 16],
        };
        let Advance::Moved(moved) = store
            .advance(ALICE, before_head(3, 1), KEY, 100)
            .await
            .expect("moved")
        else {
            panic!("not moved");
        };
        assert!(!AccountMark::zero(KEY, 100).records_acknowledged());
        assert!(!moved.records_head());
        assert!(moved.records_acknowledged());
        assert_eq!(moved.time_floor_ms, 250);
        assert_eq!((moved.generation, moved.seq), (2, 0));
        // It reads back as a mark after a restart, and moves on to the count and to the
        // first head.
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(moved)
        );
        assert!(matches!(
            store.advance(ALICE, before_head(4, 2), KEY, 100).await,
            Ok(Advance::Moved(_))
        ));
        assert!(matches!(
            store.advance(ALICE, before_head(4, 5), KEY, 100).await,
            Ok(Advance::Fork(_))
        ));
        let first = MarkTarget {
            stamped_ms: 0,
            head: head(2, 1, 7),
            state_version: 5,
            state_tag: [3; 16],
        };
        assert!(matches!(
            store.advance(ALICE, first, KEY, 100).await,
            Ok(Advance::Moved(mark)) if mark.records_head() && mark.records_acknowledged()
        ));
        // `seq` 0 with another hash than the zero hash, or generation 0, is no position.
        for bad in [
            ChainTip {
                generation: 2,
                seq: 0,
                chain_hash: [1; 32],
            },
            head(0, 1, 1),
        ] {
            let target = MarkTarget { head: bad, ..first };
            assert!(matches!(
                store.advance(ALICE, target, KEY, 100).await,
                Err(MarkStoreError::InvalidHead)
            ));
        }
        // A file of a mark before any head with another hash, or of generation 0 with a
        // count, doesn't read as a mark.
        for shape in [
            AccountMark {
                chain_hash: [1; 32],
                ..moved
            },
            AccountMark {
                generation: 0,
                ..moved
            },
        ] {
            assert!(!shape.is_valid(), "{shape:?}");
        }
        assert!(moved.is_valid());
        // A new account that takes a mark with no head over takes it as (0, 0): its count
        // was the lost account's. Its time floor still bounds the new lifetime.
        let (_dir, store) = open();
        store.create_zero(ALICE, KEY, 100).await.expect("zero");
        let Ok(Advance::Moved(held)) = store.advance(ALICE, before_head(3, 1), KEY, 100).await
        else {
            panic!("not moved");
        };
        assert_eq!(
            store.take(ALICE, held, OTHER_KEY, 500).await.expect("take"),
            MarkWrite::Written(AccountMark {
                time_floor_ms: 250,
                ..AccountMark::zero(OTHER_KEY, 500)
            })
        );
    }

    #[test]
    fn test_marks_target_before_the_first_head_only_at_a_serving_account_with_a_count() {
        let tip = ChainTip {
            generation: 2,
            seq: 0,
            chain_hash: ZERO_HASH,
        };
        assert!(MarkTarget::of(tip, 3, [1; 16], 0, true).is_some());
        assert_eq!(MarkTarget::of(tip, 3, [1; 16], 0, false), None);
        assert_eq!(MarkTarget::of(tip, 0, [0; 16], 0, true), None);
        // A head is a target wherever the account is.
        assert!(MarkTarget::of(head(2, 1, 1), 0, [0; 16], 0, false).is_some());
    }

    #[tokio::test]
    async fn test_marks_take_without_a_mark_changes_nothing() {
        let (dir, store) = open();
        assert_eq!(
            store
                .take(ALICE, AccountMark::zero(KEY, 1), KEY, 500)
                .await
                .expect("take"),
            MarkWrite::Unchanged(MarkRead::Missing)
        );
        fs::write(marks_dir(&dir).join(BOB), b"{}").expect("write");
        assert_eq!(
            store
                .take(BOB, AccountMark::zero(KEY, 1), KEY, 500)
                .await
                .expect("take"),
            MarkWrite::Unchanged(MarkRead::NotAMark)
        );
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_set_key_changes_only_the_key() {
        let (_dir, store) = open();
        let mark = with_mark(&store, ALICE, head(1, 3, 1)).await;
        let changed = AccountMark {
            key: OTHER_KEY,
            ..mark
        };
        assert_eq!(
            store.set_key(ALICE, mark, OTHER_KEY).await.expect("set"),
            MarkWrite::Written(changed)
        );
        assert_eq!(
            store
                .set_key(ALICE, changed, OTHER_KEY)
                .await
                .expect("again"),
            MarkWrite::Unchanged(MarkRead::Mark(changed))
        );
        assert_eq!(
            store.set_key(BOB, mark, OTHER_KEY).await.expect("none"),
            MarkWrite::Unchanged(MarkRead::Missing)
        );
    }

    #[tokio::test]
    async fn test_marks_set_key_keeps_the_recovery_evidence() {
        // A staged account's mark taking the current key keeps the recovery evidence its
        // creation wrote, which a later recovery reads (account binding 3; Dispatch wire 7.3,
        // Table 3).
        let (_dir, store) = open();
        let identity_key = [3u8; 32];
        let identity = pubky_dispatch_core::enc::pubky_id(&identity_key);
        let store_id = store.identity().await.expect("store identity");
        let source = RecoverySource {
            store_id,
            identity: identity_key,
            generation_floor: 1,
            prior: None,
            recovery_only: false,
            stamped_ms: 0,
            directory_version: 0,
            apps_version: 0,
            had_reachable_apps: false,
            limits: pubky_dispatch_core::records::Limits::default(),
            kept: Vec::new(),
            held: Vec::new(),
        };
        let MarkWrite::Written(created) = store
            .create_anchored(&identity, store_id, KEY, 100, [1; 32], Some(source.clone()))
            .await
            .expect("create")
        else {
            panic!("created");
        };
        let material = |mark: AccountMark| {
            let store = &store;
            let identity = &identity;
            async move {
                store
                    .recovery_position(identity, mark)
                    .await
                    .expect("position")
                    .and_then(|position| position.material())
            }
        };
        assert_eq!(material(created).await.as_deref(), Some(&source));
        let MarkWrite::Written(changed) = store
            .set_key(&identity, created, OTHER_KEY)
            .await
            .expect("set key")
        else {
            panic!("the key changed");
        };
        assert_eq!(changed.key, OTHER_KEY);
        assert_eq!(material(changed).await.as_deref(), Some(&source));
    }

    #[tokio::test]
    async fn test_marks_advance_moves_to_a_higher_pair() {
        let (dir, store) = open();
        store.create_zero(ALICE, KEY, 100).await.expect("zero");
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 5, 1)), KEY, 100)
                .await
                .expect("first"),
            Advance::Moved(mark_at(1, 5, 1, 100))
        );
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 6, 2)), KEY, 100)
                .await
                .expect("seq"),
            Advance::Moved(mark_at(1, 6, 2, 100))
        );
        // A later generation is higher whatever its `seq`, and takes the key it names.
        let moved = AccountMark {
            key: OTHER_KEY,
            ..mark_at(2, 1, 3, 100)
        };
        assert_eq!(
            store
                .advance(ALICE, at(head(2, 1, 3)), OTHER_KEY, 100)
                .await
                .expect("generation"),
            Advance::Moved(moved)
        );
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(moved)
        );
    }

    #[tokio::test]
    async fn test_marks_advance_lower_or_equal_changes_nothing() {
        let (_dir, store) = open();
        let mark = with_mark(&store, ALICE, head(2, 5, 1)).await;
        assert_eq!(
            store
                .advance(ALICE, at(head(2, 5, 1)), OTHER_KEY, 100)
                .await
                .expect("equal"),
            Advance::Unchanged(mark)
        );
        assert_eq!(
            store
                .advance(ALICE, at(head(2, 4, 9)), KEY, 100)
                .await
                .expect("lower seq"),
            Advance::Overtaken(mark)
        );
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 50, 9)), KEY, 100)
                .await
                .expect("lower generation"),
            Advance::Overtaken(mark)
        );
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
    }

    #[tokio::test]
    async fn test_marks_advance_fork_refused() {
        let (_dir, store) = open();
        let mark = with_mark(&store, ALICE, head(1, 5, 1)).await;
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 5, 2)), KEY, 100)
                .await
                .expect("fork"),
            Advance::Fork(mark)
        );
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
    }

    #[tokio::test]
    async fn test_marks_raise_floor_only_rises_and_only_for_its_account() {
        let (dir, store) = open();
        let mark = with_mark(&store, ALICE, head(1, 3, 1)).await;
        let bob = with_mark(&store, BOB, head(1, 9, 2)).await;
        let raised = AccountMark {
            time_floor_ms: 5_000,
            ..mark
        };
        assert_eq!(
            store.raise_floor(ALICE, 100, 5_000).await.expect("raise"),
            MarkWrite::Written(raised)
        );
        // A lower or equal floor leaves it: the floor never goes back.
        for lower in [3_000, 5_000] {
            assert_eq!(
                store.raise_floor(ALICE, 100, lower).await.expect("lower"),
                MarkWrite::Unchanged(MarkRead::Mark(raised))
            );
        }
        // Another account's mark, or none, stays.
        assert_eq!(
            store.raise_floor(ALICE, 99, 9_000).await.expect("other"),
            MarkWrite::Unchanged(MarkRead::Mark(raised))
        );
        assert_eq!(
            store.raise_floor("carol", 100, 9_000).await.expect("none"),
            MarkWrite::Unchanged(MarkRead::Missing)
        );
        assert!(matches!(
            store
                .raise_floor(ALICE, 100, pubky_dispatch_core::time::MAX_TIME_MS + 1)
                .await,
            Err(MarkStoreError::InvalidHead)
        ));
        assert_eq!(store.read(BOB).await.expect("bob"), MarkRead::Mark(bob));
        // Every later write keeps it: a move, a takeover.
        let moved = match store
            .advance(ALICE, at(head(1, 4, 1)), KEY, 100)
            .await
            .expect("advance")
        {
            Advance::Moved(moved) => moved,
            other => panic!("not moved: {other:?}"),
        };
        assert_eq!(moved.time_floor_ms, 5_000);
        let taken = store
            .take(ALICE, moved, OTHER_KEY, 200)
            .await
            .expect("take");
        assert!(matches!(taken, MarkWrite::Written(mark) if mark.time_floor_ms == 5_000));
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert!(matches!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(mark) if mark.time_floor_ms == 5_000 && mark.created_at_ms == 200
        ));
        // A mark written anew takes the time its commit stamped as its floor; no writer takes
        // a stamp past the latest time.
        let stamped = MarkTarget {
            stamped_ms: 7_000,
            ..at(head(2, 1, 4))
        };
        assert!(matches!(
            store.write_anew("carol", stamped, KEY, 300).await.expect("anew"),
            MarkWrite::Written(mark) if mark.time_floor_ms == 7_000
        ));
        let far = MarkTarget {
            stamped_ms: pubky_dispatch_core::time::MAX_TIME_MS + 1,
            ..stamped
        };
        assert!(matches!(
            store.advance(ALICE, far, KEY, 200).await,
            Err(MarkStoreError::InvalidHead)
        ));
        assert!(matches!(
            store.write_anew("dave", far, KEY, 300).await,
            Err(MarkStoreError::InvalidHead)
        ));
    }

    #[tokio::test]
    async fn test_marks_advance_refuses_another_creation_time() {
        let (_dir, store) = open();
        // Another account's (0, 0) mark, made after the account the move is for was erased.
        store.create_zero(ALICE, KEY, 200).await.expect("zero");
        let held = AccountMark::zero(KEY, 200);
        for created_at_ms in [100, 300] {
            assert_eq!(
                store
                    .advance(ALICE, at(head(1, 5, 1)), KEY, created_at_ms)
                    .await
                    .expect("other account"),
                Advance::OtherAccount(held)
            );
        }
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(held));
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 5, 1)), KEY, 200)
                .await
                .expect("its own"),
            Advance::Moved(mark_at(1, 5, 1, 200))
        );
    }

    #[tokio::test]
    async fn test_marks_set_key_refuses_a_mark_other_than_the_one_read() {
        // Only the mark the caller read changes: one of another creation, or one a delivery
        // moved since, keeps its key (Dispatch wire 7.3, Table 3).
        let (_dir, store) = open();
        store.create_zero(ALICE, KEY, 100).await.expect("zero");
        let MarkRead::Mark(read) = store.read(ALICE).await.expect("read") else {
            panic!("a mark");
        };
        let other_creation = AccountMark {
            created_at_ms: read.created_at_ms - 1,
            ..read
        };
        assert_eq!(
            store
                .set_key(ALICE, other_creation, OTHER_KEY)
                .await
                .expect("other"),
            MarkWrite::Unchanged(MarkRead::Mark(read))
        );
        let Advance::Moved(moved) = store
            .advance(ALICE, at(head(1, 1, 1)), KEY, read.created_at_ms)
            .await
            .expect("advance")
        else {
            panic!("the mark moved");
        };
        assert_eq!(
            store.set_key(ALICE, read, OTHER_KEY).await.expect("moved"),
            MarkWrite::Unchanged(MarkRead::Mark(moved))
        );
        assert_eq!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(moved)
        );
    }

    #[tokio::test]
    async fn test_marks_write_anew_refused_for_an_erased_account() {
        let (_dir, store) = open();
        store.record_erasure(ALICE, 700).await.expect("record");
        for created_at_ms in [600, 700] {
            assert_eq!(
                store
                    .write_anew(ALICE, at(head(3, 1, 4)), KEY, created_at_ms)
                    .await
                    .expect("erased"),
                MarkWrite::Unchanged(MarkRead::Missing)
            );
        }
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
        // An account created after the record is a later one: its mark is written.
        assert_eq!(
            store
                .write_anew(ALICE, at(head(3, 1, 4)), KEY, 701)
                .await
                .expect("later account"),
            MarkWrite::Written(mark_at(3, 1, 4, 701))
        );
    }

    #[tokio::test]
    async fn test_marks_forget_keeps_a_record_that_covers_a_mark() {
        let (_dir, store) = open();
        store.create_zero(ALICE, KEY, 1_000).await.expect("zero");
        store.record_erasure(ALICE, 2_000).await.expect("record");
        store.create_zero(BOB, KEY, 3_000).await.expect("zero");
        store.record_erasure(BOB, 2_500).await.expect("record");
        // Alice's mark is a leftover her record covers; Bob's is a later account's.
        assert_eq!(
            store.forget_erasures_before(5_000).await.expect("forget"),
            1
        );
        assert_eq!(
            store.erasures().await.expect("list"),
            vec![(ALICE.to_string(), 2_000)]
        );
        store.delete_created_by(ALICE, 2_000).await.expect("delete");
        assert_eq!(
            store.forget_erasures_before(5_000).await.expect("forget"),
            1
        );
        assert_eq!(store.erasures().await.expect("list"), vec![]);
    }

    #[tokio::test]
    async fn test_marks_advance_without_a_mark_changes_nothing() {
        let (dir, store) = open();
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 1, 1)), KEY, 100)
                .await
                .expect("missing"),
            Advance::NoMark(MarkRead::Missing)
        );
        fs::write(marks_dir(&dir).join(BOB), b"[]").expect("write");
        assert_eq!(
            store
                .advance(BOB, at(head(1, 1, 1)), KEY, 100)
                .await
                .expect("not a mark"),
            Advance::NoMark(MarkRead::NotAMark)
        );
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_advance_and_write_anew_refuse_a_zero_head() {
        let (_dir, store) = open();
        store.create_zero(ALICE, KEY, 100).await.expect("zero");
        for bad in [head(0, 0, 0), head(1, 0, 1), head(0, 3, 1)] {
            assert!(matches!(
                store.advance(ALICE, at(bad), KEY, 100).await,
                Err(MarkStoreError::InvalidHead)
            ));
            assert!(matches!(
                store.write_anew(BOB, at(bad), KEY, 100).await,
                Err(MarkStoreError::InvalidHead)
            ));
        }
    }

    #[tokio::test]
    async fn test_marks_write_anew_only_where_the_mark_is_lost() {
        let (dir, store) = open();
        let anew = mark_at(3, 1, 4, 700);
        assert_eq!(
            store
                .write_anew(ALICE, at(head(3, 1, 4)), KEY, 700)
                .await
                .expect("missing"),
            MarkWrite::Written(anew)
        );
        fs::write(marks_dir(&dir).join(BOB), b"garbage").expect("write");
        assert_eq!(
            store
                .write_anew(BOB, at(head(3, 1, 4)), KEY, 700)
                .await
                .expect("not a mark"),
            MarkWrite::Written(anew)
        );
        assert_eq!(
            store
                .write_anew(ALICE, at(head(4, 1, 5)), KEY, 800)
                .await
                .expect("held"),
            MarkWrite::Unchanged(MarkRead::Mark(anew))
        );
    }

    #[tokio::test]
    async fn test_marks_recovery_requires_exact_older_record() {
        let (_dir, store) = open();
        let original = with_mark(&store, ALICE, head(1, 2, 3)).await;
        let store_id = store.identity().await.expect("store identity");
        store
            .set_key(ALICE, original, [9; 32])
            .await
            .expect("changed key");
        let changed = store.read(ALICE).await.expect("read");
        assert_eq!(
            store
                .recover_older(ALICE, original, store_id, at(head(2, 1, 4)), KEY, 200)
                .await
                .expect("compare"),
            MarkWrite::Unchanged(changed)
        );
        assert_eq!(store.read(ALICE).await.expect("read"), changed);
        let MarkRead::Mark(current) = changed else {
            panic!("readable mark");
        };
        store.retire(ALICE, 1).await.expect("retire");
        assert!(
            matches!(store.recover_older(ALICE, current, store_id, at(head(2, 1, 4)), KEY, 200).await.expect("recover"), MarkWrite::Written(mark) if mark.created_at_ms == 200 && mark.generation == 2)
        );
        assert!(
            store
                .is_retired(ALICE, 1)
                .await
                .expect("retirement retained")
        );
    }

    #[tokio::test]
    async fn test_marks_recovery_requires_confirmed_store_identity() {
        let (_dir, store) = open();
        let original = with_mark(&store, ALICE, head(1, 2, 3)).await;
        let store_id = store.identity().await.expect("store identity");
        let mut other = store_id;
        other[0] ^= 1;
        assert!(
            store
                .recover_older(ALICE, original, other, at(head(2, 1, 4)), KEY, 200)
                .await
                .is_err()
        );
        assert_eq!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(original)
        );
        assert!(
            matches!(store.recover_older(ALICE, original, store_id, at(head(2, 1, 4)), KEY, 200).await.expect("recover"), MarkWrite::Written(mark) if mark.created_at_ms == 200)
        );
    }

    #[tokio::test]
    async fn test_marks_delete_and_delete_created_by() {
        let (dir, store) = open();
        with_mark(&store, ALICE, head(1, 2, 1)).await;
        store.delete(ALICE).await.expect("delete");
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
        assert!(!marks_dir(&dir).join(ALICE).exists());
        store.delete(ALICE).await.expect("again");

        // Created at 100: a record at 99 doesn't cover it, one at 100 does.
        store.create_zero(BOB, KEY, 100).await.expect("zero");
        assert!(!store.delete_created_by(BOB, 99).await.expect("later mark"));
        assert!(matches!(
            store.read(BOB).await.expect("read"),
            MarkRead::Mark(_)
        ));
        assert!(store.delete_created_by(BOB, 100).await.expect("covered"));
        assert_eq!(store.read(BOB).await.expect("read"), MarkRead::Missing);
        assert!(!store.delete_created_by(BOB, 100).await.expect("gone"));

        fs::write(marks_dir(&dir).join("carol"), b"x").expect("write");
        assert!(
            !store
                .delete_created_by("carol", u64::MAX)
                .await
                .expect("kept")
        );
        assert_eq!(store.read("carol").await.expect("read"), MarkRead::NotAMark);
        store.delete("carol").await.expect("delete");
        assert_eq!(store.read("carol").await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_retire_is_one_way_and_outlives_the_mark() {
        let (dir, store) = open();
        with_mark(&store, ALICE, head(2, 2, 1)).await;
        store.retire(ALICE, 2).await.expect("retire");
        store.retire(ALICE, 2).await.expect("again");
        assert!(matches!(
            store.retire(ALICE, 0).await,
            Err(MarkStoreError::InvalidGeneration)
        ));
        store.retire(BOB, 5).await.expect("without a mark");
        store.delete(ALICE).await.expect("delete");
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(store.retired(ALICE).await.expect("retired"), vec![2]);
        assert_eq!(store.retired(BOB).await.expect("retired"), vec![5]);
        assert!(store.retired("carol").await.expect("none").is_empty());
    }

    #[tokio::test]
    async fn test_marks_list_names_every_mark_file() {
        let (dir, store) = open();
        store.create_zero(BOB, KEY, 1).await.expect("bob");
        store.create_zero(ALICE, KEY, 1).await.expect("alice");
        fs::write(marks_dir(&dir).join("carol"), b"x").expect("write");
        fs::write(marks_dir(&dir).join(".dave.00.tmp"), b"x").expect("temp");
        assert_eq!(
            store.list().await.expect("list"),
            vec!["alice".to_string(), "bob".into(), "carol".into()]
        );
        fs::write(marks_dir(&dir).join("Eve"), b"x").expect("write");
        assert!(matches!(
            store.list().await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
    }

    #[tokio::test]
    async fn test_marks_corrupt_file_reads_not_a_mark() {
        let (dir, store) = open();
        let good = serde_json::to_value(mark_at(1, 1, 1, 1)).expect("json");
        let zero_hash = hex::encode([0u8; 32]);
        let mut cases: Vec<Vec<u8>> = vec![b"not json".to_vec(), b"{}".to_vec()];
        let mut extra = good.clone();
        extra["more"] = 1.into();
        let mut zero_seq = good.clone();
        zero_seq["seq"] = 0.into();
        let mut zero_generation = good.clone();
        zero_generation["generation"] = 0.into();
        let mut zero_with_hash = good.clone();
        zero_with_hash["generation"] = 0.into();
        zero_with_hash["seq"] = 0.into();
        let mut upper = good.clone();
        upper["key"] = hex::encode_upper([0xab_u8; 32]).into();
        let mut short = good.clone();
        short["chain_hash"] = "0101".into();
        // A time floor past the latest time the service shows, and a mark without one.
        let mut far_floor = good.clone();
        far_floor["time_floor_ms"] = (pubky_dispatch_core::time::MAX_TIME_MS + 1).into();
        let mut no_floor = good.clone();
        no_floor
            .as_object_mut()
            .expect("object")
            .remove("time_floor_ms");
        let mut headless = good.clone();
        headless["seq"] = 0.into();
        headless["chain_hash"] = zero_hash.clone().into();
        headless["state_tag"] = hex::encode([1u8; 16]).into();
        for value in [
            extra,
            zero_seq,
            zero_generation,
            zero_with_hash,
            upper,
            short,
            far_floor,
            no_floor,
            headless,
        ] {
            cases.push(serde_json::to_vec(&value).expect("bytes"));
        }
        cases.push(vec![b' '; (MAX_MARK_FILE + 1) as usize]);
        for (n, bytes) in cases.iter().enumerate() {
            let identity = format!("id{n}");
            fs::write(marks_dir(&dir).join(&identity), bytes).expect("write");
            assert_eq!(
                store.read(&identity).await.expect("read"),
                MarkRead::NotAMark,
                "case {n}"
            );
        }
        // The same shape, valid, reads as a mark, a time floor on (0, 0) included.
        let mut zero = good;
        zero["generation"] = 0.into();
        zero["seq"] = 0.into();
        zero["chain_hash"] = zero_hash.into();
        zero["time_floor_ms"] = 9.into();
        fs::write(
            marks_dir(&dir).join("zero"),
            serde_json::to_vec(&zero).expect("bytes"),
        )
        .expect("write");
        assert!(matches!(
            store.read("zero").await.expect("read"),
            MarkRead::Mark(mark) if !mark.records_head()
        ));
    }

    #[tokio::test]
    async fn test_marks_missing_store_id_is_unreadable() {
        let (dir, store) = open();
        store.create_zero(ALICE, KEY, 1).await.expect("alice");
        drop(store);
        let id_path = dir.path().join("accounts").join("store-id");
        let id = fs::read(&id_path).expect("id");
        fs::remove_file(&id_path).expect("remove");
        let store = MarkStore::open(dir.path()).expect("opens all the same");
        assert!(
            !id_path.exists(),
            "no identity is made for an existing store"
        );
        for identity in [ALICE, BOB] {
            assert!(matches!(
                store.read(identity).await,
                Err(MarkStoreError::StoreUnreadable(_))
            ));
        }
        assert!(matches!(
            store.create_zero(BOB, KEY, 1).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        assert!(matches!(
            store.retire(BOB, 1).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        assert!(matches!(
            store.list().await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        // A wrong record is no record.
        fs::write(&id_path, b"short").expect("write");
        assert!(matches!(
            store.read(ALICE).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        // The record back, the store reads again.
        fs::write(&id_path, id).expect("restore");
        assert!(matches!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(_)
        ));
        assert_eq!(store.read(BOB).await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_rebuilt_store_reads_every_mark_missing() {
        let (dir, store) = open();
        with_mark(&store, ALICE, head(1, 4, 1)).await;
        store.retire(ALICE, 1).await.expect("retire");
        let accounts = dir.path().join("accounts");
        let old_id = fs::read(accounts.join("store-id")).expect("id");
        drop(store);
        fs::remove_dir_all(&accounts).expect("lose the store");
        let store = MarkStore::open(dir.path()).expect("rebuild");
        assert_ne!(fs::read(accounts.join("store-id")).expect("id"), old_id);
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
        assert!(store.retired(ALICE).await.expect("retired").is_empty());
        assert!(store.list().await.expect("list").is_empty());
    }

    #[tokio::test]
    async fn test_marks_store_id_changed_while_open_is_unreadable() {
        let (dir, store) = open();
        let id_path = dir.path().join("accounts").join("store-id");
        fs::write(&id_path, hex::encode([9u8; 16])).expect("replace");
        // The first look for a mark in the store finds another store.
        assert!(matches!(
            store.read(ALICE).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        // The next call reads the store whole again, as the one now there.
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_bad_retirement_file_is_unreadable() {
        let (dir, store) = open();
        drop(store);
        let retired = dir.path().join("accounts").join("retired");
        fs::write(retired.join(".alice.1.00.tmp"), b"").expect("temp");
        let store = MarkStore::open(dir.path()).expect("open");
        assert!(store.retired(ALICE).await.expect("temp skipped").is_empty());
        drop(store);
        for name in ["alice", "alice.01", "alice.x", "Alice.1"] {
            fs::write(retired.join(name), b"").expect("write");
            let store = MarkStore::open(dir.path()).expect("open");
            assert!(
                matches!(
                    store.read(ALICE).await,
                    Err(MarkStoreError::StoreUnreadable(_))
                ),
                "{name}"
            );
            fs::remove_file(retired.join(name)).expect("remove");
        }
    }

    #[tokio::test]
    async fn test_marks_invalid_identity_refused() {
        let (_dir, store) = open();
        for identity in ["", "Alice", "a/b", "..", "a.b", &"a".repeat(65)] {
            assert!(matches!(
                store.read(identity).await,
                Err(MarkStoreError::InvalidIdentity)
            ));
            assert!(matches!(
                store.retire(identity, 1).await,
                Err(MarkStoreError::InvalidIdentity)
            ));
        }
    }

    #[tokio::test]
    async fn test_marks_crash_undoes_an_advance_whose_sync_failed() {
        let (dir, store, faults) = open_faulty();
        let mark = with_mark(&store, ALICE, head(1, 1, 1)).await;
        faults.lock().fail_sync(&marks_dir(&dir), 1);
        assert!(matches!(
            store.advance(ALICE, at(head(1, 2, 2)), KEY, 100).await,
            Err(MarkStoreError::Io(_))
        ));
        // The process still holds the mark it last wrote durably.
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
    }

    #[tokio::test]
    async fn test_marks_sync_failure_then_retry_is_durable() {
        let (dir, store, faults) = open_faulty();
        with_mark(&store, ALICE, head(1, 1, 1)).await;
        faults.lock().fail_sync(&marks_dir(&dir), 1);
        assert!(
            store
                .advance(ALICE, at(head(1, 2, 2)), KEY, 100)
                .await
                .is_err()
        );
        assert!(
            marks_dir(&dir).join(ALICE).exists(),
            "the rename landed without its sync"
        );
        // The retry writes and syncs again before it reports the move.
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 2, 2)), KEY, 100)
                .await
                .expect("retry"),
            Advance::Moved(mark_at(1, 2, 2, 100))
        );
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(
            store.read(ALICE).await.expect("read"),
            MarkRead::Mark(mark_at(1, 2, 2, 100))
        );
    }

    #[tokio::test]
    async fn test_marks_retry_refused_while_the_sync_fails() {
        let (dir, store, faults) = open_faulty();
        faults.lock().fail_sync(&marks_dir(&dir), 2);
        for _ in 0..2 {
            assert!(store.create_zero(ALICE, KEY, 1).await.is_err());
            assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
        }
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_restart_after_a_failed_sync_makes_the_landed_write_durable() {
        let (dir, store, faults) = open_faulty();
        with_mark(&store, ALICE, head(1, 1, 1)).await;
        faults.lock().fail_sync(&marks_dir(&dir), 1);
        assert!(
            store
                .advance(ALICE, at(head(1, 2, 2)), KEY, 100)
                .await
                .is_err()
        );
        drop(store);
        // The next process syncs before it reads: it reads the landed mark, and a crash
        // after can't take it back.
        let store = MarkStore::open_with_faults(dir.path(), faults.clone()).expect("restart");
        let moved = MarkRead::Mark(mark_at(1, 2, 2, 100));
        assert_eq!(store.read(ALICE).await.expect("read"), moved);
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.read(ALICE).await.expect("read"), moved);
    }

    #[tokio::test]
    async fn test_marks_delete_sync_failure_then_retry() {
        let (dir, store, faults) = open_faulty();
        let mark = with_mark(&store, ALICE, head(1, 1, 1)).await;
        faults.lock().fail_sync(&marks_dir(&dir), 1);
        assert!(store.delete_created_by(ALICE, 100).await.is_err());
        assert!(!marks_dir(&dir).join(ALICE).exists(), "the removal landed");
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
        assert!(store.delete_created_by(ALICE, 100).await.expect("retry"));
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
    }

    #[tokio::test]
    async fn test_marks_retire_sync_failure_then_retry() {
        let (dir, store, faults) = open_faulty();
        let retired = dir.path().join("accounts").join("retired");
        faults.lock().fail_sync(&retired, 1);
        assert!(store.retire(ALICE, 3).await.is_err());
        assert!(retired.join("alice.3").exists(), "the rename landed");
        // Not reported until a sync covers it.
        assert!(store.retired(ALICE).await.expect("retired").is_empty());
        store.retire(ALICE, 3).await.expect("retry");
        assert_eq!(store.retired(ALICE).await.expect("retired"), vec![3]);
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.retired(ALICE).await.expect("retired"), vec![3]);
    }

    #[tokio::test]
    async fn test_marks_write_runs_to_its_end_when_the_caller_stops_waiting() {
        let (dir, store) = open();
        let wait_bound = std::time::Duration::from_secs(5);
        let occupant_bound = std::time::Duration::from_secs(30);
        // Hold the write lock, so the write can't finish before its caller stops waiting.
        let (held, holding) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let inner = store.inner.clone();
        let occupant = tokio::task::spawn_blocking(move || {
            let _guard = inner.state.lock();
            let _ = held.send(());
            wait.recv_timeout(occupant_bound).is_ok()
        });
        tokio::time::timeout(wait_bound, holding)
            .await
            .expect("timed out waiting for occupant to acquire state lock")
            .expect("lock held");
        let (waiting, at_lock) = tokio::sync::oneshot::channel();
        *store.inner.write_waiting.lock() = Some(waiting);
        let mut write = Box::pin(store.create_zero(ALICE, KEY, 1));
        // Polled once, so its blocking task starts; the held lock keeps it from finishing.
        let first =
            std::future::poll_fn(|cx| std::task::Poll::Ready(write.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the write finished under the held lock");
        tokio::time::timeout(wait_bound, at_lock)
            .await
            .expect("timed out waiting for write to reach held state lock")
            .expect("the write reached the lock");
        // The caller stops waiting while the write is blocked, then the lock frees.
        drop(write);
        release.send(()).expect("release");
        let released_in_time = tokio::time::timeout(wait_bound, occupant)
            .await
            .expect("timed out waiting for occupant task to release state lock")
            .expect("occupant");
        assert!(
            released_in_time,
            "occupant timed out waiting for test to release state lock"
        );
        // Nothing returns the dropped write's end: wait for its mark, up to 5 seconds.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut held = store.read(ALICE).await.expect("read");
        while held == MarkRead::Missing && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            held = store.read(ALICE).await.expect("read");
        }
        assert_eq!(held, MarkRead::Mark(AccountMark::zero(KEY, 1)));
        assert!(marks_dir(&dir).join(ALICE).exists());
    }

    #[tokio::test]
    async fn test_marks_erasure_keeps_the_latest_time() {
        let (dir, store) = open();
        assert_eq!(store.erasure(ALICE).await.expect("read"), None);
        assert_eq!(
            store.record_erasure(ALICE, 2_000).await.expect("record"),
            None
        );
        // An older time never replaces a newer one.
        assert_eq!(
            store.record_erasure(ALICE, 1_000).await.expect("record"),
            Some(2_000)
        );
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(2_000));
        assert_eq!(
            store.record_erasure(ALICE, 3_000).await.expect("record"),
            Some(2_000)
        );
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(3_000));
        assert_eq!(
            fs::read(dir.path().join("accounts/erasures").join(ALICE)).expect("file"),
            b"3000"
        );
        // A name no file can name was never recorded.
        assert_eq!(store.erasure("../x").await.expect("read"), None);
        assert!(matches!(
            store.record_erasure("../x", 1).await,
            Err(MarkStoreError::InvalidIdentity)
        ));
    }

    #[tokio::test]
    async fn test_marks_withdrawn_erasure_puts_the_earlier_record_back() {
        let (dir, store) = open();
        let previous = store.record_erasure(ALICE, 1_000).await.expect("record");
        assert_eq!(previous, None);
        store
            .withdraw_erasure(ALICE, 1_000, previous)
            .await
            .expect("withdraw");
        assert_eq!(store.erasure(ALICE).await.expect("read"), None);
        assert!(!dir.path().join("accounts/erasures").join(ALICE).exists());
        store.record_erasure(ALICE, 1_000).await.expect("record");
        let previous = store.record_erasure(ALICE, 2_000).await.expect("record");
        store
            .withdraw_erasure(ALICE, 2_000, previous)
            .await
            .expect("withdraw");
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(1_000));
        // A later record in its place stays.
        store.record_erasure(ALICE, 3_000).await.expect("record");
        store
            .withdraw_erasure(ALICE, 2_000, Some(1_000))
            .await
            .expect("withdraw");
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(3_000));
    }

    #[tokio::test]
    async fn test_marks_erasures_list_and_forget_before_a_time() {
        let (dir, store) = open();
        store.record_erasure(BOB, 1_000).await.expect("record");
        store.record_erasure(ALICE, 5_000).await.expect("record");
        assert_eq!(
            store.erasures().await.expect("list"),
            vec![(ALICE.to_string(), 5_000), (BOB.to_string(), 1_000)]
        );
        assert_eq!(
            store.forget_erasures_before(5_000).await.expect("forget"),
            1
        );
        assert_eq!(
            store.erasures().await.expect("list"),
            vec![(ALICE.to_string(), 5_000)]
        );
        drop(store);
        let store = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(store.erasure(BOB).await.expect("read"), None);
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(5_000));
    }

    #[tokio::test]
    async fn test_marks_erasure_retry_syncs_the_directory_before_it_is_recorded() {
        let (dir, store, faults) = open_faulty();
        let erasures = dir.path().join("accounts").join("erasures");
        faults.lock().fail_sync(&erasures, 1);
        assert!(store.record_erasure(ALICE, 1_000).await.is_err());
        assert!(erasures.join(ALICE).exists(), "the rename landed");
        // A read reconciles the uncertain write from disk, syncing before taking it up.
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(1_000));
        // The retry finds the file and syncs before it reports the record.
        store.record_erasure(ALICE, 1_000).await.expect("retry");
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.erasure(ALICE).await.expect("read"), Some(1_000));
    }

    #[tokio::test]
    async fn test_marks_erasure_sync_failure_then_crash_loses_only_the_unanswered_record() {
        let (dir, store, faults) = open_faulty();
        let erasures = dir.path().join("accounts").join("erasures");
        faults.lock().fail_sync(&erasures, 1);
        assert!(store.record_erasure(ALICE, 1_000).await.is_err());
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.erasure(ALICE).await.expect("read"), None);
    }

    #[tokio::test]
    async fn test_marks_bad_erasure_file_is_unreadable() {
        let (dir, store) = open();
        drop(store);
        let erasures = dir.path().join("accounts").join("erasures");
        fs::write(erasures.join(".alice.00.tmp"), b"x").expect("temp");
        let store = MarkStore::open(dir.path()).expect("open");
        assert_eq!(store.erasure(ALICE).await.expect("temp skipped"), None);
        drop(store);
        for (name, content) in [
            ("alice", &b"01000"[..]),
            ("alice", b" 1000"),
            ("alice", b"1000\n"),
            ("alice", b"+1000"),
            ("alice", b""),
            ("alice", b"99999999999999999999999"),
            ("Alice", b"1000"),
            ("alice.1", b"1000"),
        ] {
            fs::write(erasures.join(name), content).expect("write");
            let store = MarkStore::open(dir.path()).expect("open");
            assert!(
                matches!(
                    store.erasure(BOB).await,
                    Err(MarkStoreError::StoreUnreadable(_))
                ),
                "{name} {content:?}"
            );
            assert!(MarkView::open(dir.path()).is_err(), "{name}");
            fs::remove_file(erasures.join(name)).expect("remove");
        }
        fs::create_dir(erasures.join(ALICE)).expect("dir");
        let store = MarkStore::open(dir.path()).expect("open");
        assert!(matches!(
            store.erasure(BOB).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
    }

    #[tokio::test]
    async fn test_marks_generation_zero_or_nonempty_retirement_is_unreadable() {
        let (dir, store) = open();
        store.retire(ALICE, 1).await.expect("retire");
        drop(store);
        let retired = dir.path().join("accounts").join("retired");
        // Only a corrupt or hostile file makes a generation-0 retirement: it fails the
        // store closed, as does a retirement with content, or one that isn't a file.
        for (name, content, dir_entry) in [
            ("alice.0", &b""[..], false),
            ("alice.2", b"x", false),
            ("alice.3", b"", true),
        ] {
            if dir_entry {
                fs::create_dir(retired.join(name)).expect("dir");
            } else {
                fs::write(retired.join(name), content).expect("write");
            }
            let store = MarkStore::open(dir.path()).expect("open");
            assert!(
                matches!(
                    store.retired(ALICE).await,
                    Err(MarkStoreError::StoreUnreadable(_))
                ),
                "{name}"
            );
            assert!(MarkView::open(dir.path()).is_err(), "{name}");
            if dir_entry {
                fs::remove_dir(retired.join(name)).expect("remove");
            } else {
                fs::remove_file(retired.join(name)).expect("remove");
            }
        }
        let store = MarkStore::open(dir.path()).expect("open");
        assert_eq!(store.retired(ALICE).await.expect("retired"), vec![1]);
    }

    #[tokio::test]
    async fn test_marks_entry_that_is_not_a_file_is_unreadable() {
        let (dir, store) = open();
        drop(store);
        fs::create_dir(marks_dir(&dir).join(ALICE)).expect("dir");
        let store = MarkStore::open(dir.path()).expect("open");
        assert!(matches!(
            store.read(ALICE).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        assert!(matches!(
            store.list().await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
    }

    #[tokio::test]
    async fn test_marks_rebuilt_store_drops_marks_retirements_and_erasures_together() {
        let (dir, store) = open();
        with_mark(&store, ALICE, head(1, 4, 1)).await;
        store.retire(ALICE, 1).await.expect("retire");
        store.record_erasure(BOB, 1_000).await.expect("record");
        drop(store);
        fs::remove_dir_all(dir.path().join("accounts")).expect("lose the store");
        let store = MarkStore::open(dir.path()).expect("rebuild");
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Missing);
        assert!(store.retired(ALICE).await.expect("retired").is_empty());
        assert_eq!(store.erasure(BOB).await.expect("erasure"), None);
        assert!(store.erasures().await.expect("erasures").is_empty());
    }

    #[tokio::test]
    async fn test_marks_view_reads_the_erasures() {
        let (dir, store) = open();
        store.record_erasure(ALICE, 1_000).await.expect("record");
        let view = MarkView::open(dir.path()).expect("view");
        assert_eq!(view.erasure(ALICE).expect("erasure"), Some(1_000));
        assert_eq!(view.erasure(BOB).expect("erasure"), None);
    }

    #[tokio::test]
    async fn test_marks_cached_authority_requires_the_live_store() {
        let mut failures = Vec::new();
        for fault in [
            "missing_id",
            "corrupt_id",
            "unmounted",
            "missing_marks",
            "missing_retired",
            "bad_erasures",
        ] {
            for action in [
                "read",
                "retired",
                "erasure",
                "erasures",
                "list",
                "create",
                "take",
                "set_key",
                "advance",
                "write_anew",
                "delete",
                "delete_created_by",
                "retire",
                "record_erasure",
                "withdraw_erasure",
                "forget_erasures",
            ] {
                let (dir, store) = open();
                let mark = with_mark(&store, ALICE, head(1, 4, 1)).await;
                store.retire(ALICE, 1).await.expect("retire");
                store.record_erasure(BOB, 1_000).await.expect("record");
                let accounts = dir.path().join("accounts");
                match fault {
                    "missing_id" => fs::remove_file(accounts.join("store-id")).expect("remove"),
                    "corrupt_id" => {
                        fs::write(accounts.join("store-id"), b"invalid").expect("corrupt")
                    }
                    "unmounted" => {
                        fs::rename(&accounts, dir.path().join("detached")).expect("detach")
                    }
                    "missing_marks" => fs::remove_dir_all(accounts.join("marks")).expect("remove"),
                    "missing_retired" => {
                        fs::remove_dir_all(accounts.join("retired")).expect("remove")
                    }
                    "bad_erasures" => {
                        fs::remove_dir_all(accounts.join("erasures")).expect("remove");
                        fs::write(accounts.join("erasures"), b"not a directory").expect("replace");
                    }
                    _ => unreachable!(),
                }
                let result = match action {
                    "read" => store.read(ALICE).await.map(|_| ()),
                    "retired" => store.retired(ALICE).await.map(|_| ()),
                    "erasure" => store.erasure(BOB).await.map(|_| ()),
                    "erasures" => store.erasures().await.map(|_| ()),
                    "list" => store.list().await.map(|_| ()),
                    "create" => store.create_zero("carol", KEY, 1).await.map(|_| ()),
                    "take" => store.take(ALICE, mark, KEY, 200).await.map(|_| ()),
                    "set_key" => store.set_key(ALICE, mark, [8; 32]).await.map(|_| ()),
                    "advance" => store
                        .advance(ALICE, at(mark.head()), KEY, 100)
                        .await
                        .map(|_| ()),
                    "write_anew" => store
                        .write_anew(ALICE, at(head(2, 1, 9)), KEY, 100)
                        .await
                        .map(|_| ()),
                    "delete" => store.delete(ALICE).await,
                    "delete_created_by" => store.delete_created_by(ALICE, 100).await.map(|_| ()),
                    "retire" => store.retire(ALICE, 2).await,
                    "record_erasure" => store.record_erasure(ALICE, 1_000).await.map(|_| ()),
                    "withdraw_erasure" => store.withdraw_erasure(BOB, 1_000, None).await,
                    "forget_erasures" => store.forget_erasures_before(2_000).await.map(|_| ()),
                    _ => unreachable!(),
                };
                if !matches!(result, Err(MarkStoreError::StoreUnreadable(_))) {
                    failures.push(format!("{fault}/{action}: {result:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[tokio::test]
    async fn test_marks_live_store_replacement_discards_every_cached_authority() {
        let (dir, store) = open();
        with_mark(&store, ALICE, head(1, 4, 1)).await;
        store.retire(ALICE, 1).await.expect("retire");
        store.record_erasure(BOB, 1_000).await.expect("record");
        let (replacement, _) = open();
        fs::rename(dir.path().join("accounts"), dir.path().join("detached")).expect("detach");
        fs::rename(
            replacement.path().join("accounts"),
            dir.path().join("accounts"),
        )
        .expect("replace");
        assert!(matches!(
            store.read(ALICE).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        assert_eq!(
            store.read(ALICE).await.expect("new store"),
            MarkRead::Missing
        );
        assert!(store.retired(ALICE).await.expect("retired").is_empty());
        assert!(store.erasure(BOB).await.expect("erasure").is_none());
        store
            .create_zero(ALICE, KEY, 200)
            .await
            .expect("new account");
    }

    #[tokio::test]
    async fn test_marks_live_store_return_preserves_durable_records() {
        let (dir, store) = open();
        let mark = with_mark(&store, ALICE, head(1, 4, 1)).await;
        store.retire(ALICE, 1).await.expect("retire");
        store.record_erasure(BOB, 1_000).await.expect("record");
        let accounts = dir.path().join("accounts");
        let detached = dir.path().join("detached");
        fs::rename(&accounts, &detached).expect("detach");
        assert!(matches!(
            store.read(ALICE).await,
            Err(MarkStoreError::StoreUnreadable(_))
        ));
        fs::rename(&detached, &accounts).expect("restore");
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
        assert_eq!(store.retired(ALICE).await.expect("retired"), vec![1]);
        assert_eq!(store.erasure(BOB).await.expect("erasure"), Some(1_000));
        store
            .advance(ALICE, at(head(1, 5, 2)), KEY, 100)
            .await
            .expect("advance");
    }

    async fn queued_writes(wait_on_mutex: bool) {
        use crate::store::LockTiming;
        use std::future::Future as _;
        use std::task::Poll;

        let mut failures = Vec::new();
        for action in [
            "create",
            "take",
            "set_key",
            "advance",
            "write_anew",
            "delete",
            "delete_created_by",
            "retire",
            "record_erasure",
            "withdraw_erasure",
            "forget_erasures",
            "begin_erasure",
            "clear_erasure_attempt",
        ] {
            let (_dir, open_store) = open();
            let mark = with_mark(&open_store, ALICE, head(1, 4, 1)).await;
            open_store.record_erasure(BOB, 1_000).await.expect("record");
            let attempt = ErasureAttempt::new(100, 200, None).expect("attempt");
            open_store
                .begin_erasure(ALICE, attempt.clone())
                .await
                .expect("pending");
            let wait_bound = std::time::Duration::from_secs(5);
            let occupant_bound = std::time::Duration::from_secs(30);
            let (started, reached) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let inner = open_store.inner.clone();
            let occupied = tokio::task::spawn_blocking(move || {
                let _guard = wait_on_mutex.then(|| inner.state.lock());
                let _ = started.send(());
                wait.recv_timeout(occupant_bound).is_ok()
            });
            tokio::time::timeout(wait_bound, reached)
                .await
                .expect("timed out waiting for occupant to block queued write")
                .expect("write blocked");
            let freshness = LockFreshness::confirmed_ago(
                std::time::Duration::ZERO,
                LockTiming::checking_every(std::time::Duration::from_millis(250)),
            );
            let store = open_store.gated(freshness.clone());
            let (waiting, at_mutex) = tokio::sync::oneshot::channel();
            if wait_on_mutex {
                *store.inner.write_waiting.lock() = Some(waiting);
            }
            let write = async {
                match action {
                    "create" => store.create_zero(BOB, KEY, 2_000).await.map(|_| ()),
                    "take" => store.take(ALICE, mark, OTHER_KEY, 2_000).await.map(|_| ()),
                    "set_key" => store.set_key(ALICE, mark, OTHER_KEY).await.map(|_| ()),
                    "advance" => store
                        .advance(ALICE, at(head(1, 5, 2)), KEY, 100)
                        .await
                        .map(|_| ()),
                    "write_anew" => store
                        .write_anew(BOB, at(head(1, 5, 2)), KEY, 2_000)
                        .await
                        .map(|_| ()),
                    "delete" => store.delete(ALICE).await,
                    "delete_created_by" => {
                        store.delete_created_by(ALICE, u64::MAX).await.map(|_| ())
                    }
                    "retire" => store.retire(ALICE, 1).await,
                    "record_erasure" => store.record_erasure(ALICE, 2_000).await.map(|_| ()),
                    "withdraw_erasure" => store.withdraw_erasure(BOB, 1_000, None).await,
                    "forget_erasures" => store.forget_erasures_before(u64::MAX).await.map(|_| ()),
                    "begin_erasure" => store.begin_erasure(BOB, attempt.clone()).await,
                    "clear_erasure_attempt" => {
                        store.clear_erasure_attempt(ALICE, attempt.clone()).await
                    }
                    _ => unreachable!(),
                }
            };
            tokio::pin!(write);
            assert!(freshness.is_fresh());
            std::future::poll_fn(|cx| {
                assert!(write.as_mut().poll(cx).is_pending(), "write queued");
                Poll::Ready(())
            })
            .await;
            if wait_on_mutex {
                tokio::time::timeout(wait_bound, at_mutex)
                    .await
                    .expect("timed out waiting for queued write to reach held state mutex")
                    .expect("write reached the held mutex");
            }
            tokio::time::timeout(wait_bound, async {
                while freshness.is_fresh() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("freshness expired");
            release.send(()).expect("release write");
            let released_in_time = tokio::time::timeout(wait_bound, occupied)
                .await
                .expect("timed out waiting for blocking occupant task to finish")
                .expect("blocking task");
            assert!(
                released_in_time,
                "occupant timed out waiting for test to release blocking state lock"
            );
            let result = tokio::time::timeout(wait_bound, write)
                .await
                .expect("timed out waiting for queued write refusal");
            if !matches!(result, Err(MarkStoreError::LockStale)) {
                failures.push(format!("{action}: {result:?}"));
                continue;
            }
            assert_eq!(
                open_store.read(ALICE).await.expect("mark"),
                MarkRead::Mark(mark)
            );
            assert_eq!(open_store.read(BOB).await.expect("mark"), MarkRead::Missing);
            assert!(
                open_store
                    .retired(ALICE)
                    .await
                    .expect("retirements")
                    .is_empty()
            );
            assert_eq!(open_store.erasure(ALICE).await.expect("erasure"), None);
            assert_eq!(open_store.erasure(BOB).await.expect("erasure"), Some(1_000));
        }
        assert!(
            failures.is_empty(),
            "writes after freshness expired: {failures:?}"
        );
    }

    #[test]
    fn test_marks_queued_pool_writes_refuse_an_expired_instance_lock() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("runtime")
            .block_on(queued_writes(false));
    }

    #[test]
    fn test_marks_queued_mutex_writes_refuse_an_expired_instance_lock() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()
            .expect("runtime")
            .block_on(queued_writes(true));
    }

    #[tokio::test]
    async fn test_marks_stale_gate_refuses_every_write() {
        use crate::store::LockTiming;
        let (dir, open_store) = open();
        let mark = with_mark(&open_store, ALICE, head(1, 4, 1)).await;
        open_store.record_erasure(BOB, 1_000).await.expect("record");
        let attempt = ErasureAttempt::new(100, 200, None).expect("attempt");
        open_store
            .begin_erasure(ALICE, attempt.clone())
            .await
            .expect("pending");
        let timing = LockTiming::checking_every(std::time::Duration::from_secs(5));
        let store = open_store.gated(LockFreshness::confirmed_ago(
            std::time::Duration::from_secs(15),
            timing,
        ));
        let stale = |result: Result<(), MarkStoreError>| {
            assert!(
                matches!(result, Err(MarkStoreError::LockStale)),
                "{result:?}"
            );
        };
        stale(store.create_zero(BOB, KEY, 1).await.map(|_| ()));
        stale(store.take(ALICE, mark, OTHER_KEY, 9).await.map(|_| ()));
        stale(store.set_key(ALICE, mark, OTHER_KEY).await.map(|_| ()));
        stale(store.raise_floor(ALICE, 100, 5_000).await.map(|_| ()));
        stale(
            store
                .advance(ALICE, at(head(1, 5, 2)), KEY, 100)
                .await
                .map(|_| ()),
        );
        stale(
            store
                .write_anew(BOB, at(head(1, 5, 2)), KEY, 9)
                .await
                .map(|_| ()),
        );
        stale(store.delete(ALICE).await);
        stale(store.delete_created_by(ALICE, u64::MAX).await.map(|_| ()));
        stale(store.retire(ALICE, 1).await);
        stale(store.record_erasure(ALICE, 2_000).await.map(|_| ()));
        stale(store.withdraw_erasure(BOB, 1_000, None).await);
        stale(store.forget_erasures_before(u64::MAX).await.map(|_| ()));
        stale(store.begin_erasure(BOB, attempt.clone()).await);
        stale(store.clear_erasure_attempt(ALICE, attempt.clone()).await);
        assert_eq!(
            store.erasure_attempt(ALICE).await.expect("pending"),
            Some(attempt)
        );
        // Reads go on, and nothing changed.
        assert_eq!(store.read(ALICE).await.expect("read"), MarkRead::Mark(mark));
        assert_eq!(store.read(BOB).await.expect("read"), MarkRead::Missing);
        assert!(store.retired(ALICE).await.expect("retired").is_empty());
        assert_eq!(store.erasure(BOB).await.expect("erasure"), Some(1_000));
        assert_eq!(store.erasure(ALICE).await.expect("erasure"), None);
        drop((store, open_store));
        let reopened = MarkStore::open(dir.path()).expect("reopen");
        assert_eq!(
            reopened.read(ALICE).await.expect("read"),
            MarkRead::Mark(mark)
        );
        // Confirmed just now: the writes go through.
        let fresh = reopened.gated(LockFreshness::confirmed_ago(
            std::time::Duration::ZERO,
            timing,
        ));
        fresh.retire(ALICE, 1).await.expect("retire");
    }
    #[tokio::test]
    async fn test_marks_live_record_loss_cannot_be_read_taken_or_advanced() {
        for fault in ["missing", "corrupt", "rollback", "fork", "key", "creation"] {
            let (dir, store) = open();
            let mark = with_mark(&store, ALICE, head(1, 4, 4)).await;
            assert_eq!(
                store
                    .advance(ALICE, at(mark.head()), KEY, 100)
                    .await
                    .expect("same head"),
                Advance::Unchanged(mark)
            );
            let path = marks_dir(&dir).join(ALICE);
            let lost = match fault {
                "missing" => {
                    fs::remove_file(&path).expect("remove");
                    MarkRead::Missing
                }
                "corrupt" => {
                    fs::write(&path, b"invalid").expect("corrupt");
                    MarkRead::NotAMark
                }
                _ => {
                    let mut changed = mark;
                    match fault {
                        "rollback" => {
                            changed.seq = 3;
                            changed.chain_hash = [3; 32];
                        }
                        "fork" => changed.chain_hash = [9; 32],
                        "key" => changed.key = OTHER_KEY,
                        "creation" => changed.created_at_ms += 1,
                        _ => unreachable!(),
                    }
                    fs::write(&path, serde_json::to_vec(&changed).expect("encode"))
                        .expect("replace");
                    MarkRead::NotAMark
                }
            };
            for _ in 0..2 {
                assert_eq!(store.read(ALICE).await.expect("read"), lost, "{fault}");
                for tip in [mark.head(), head(1, 5, 5)] {
                    assert_eq!(
                        store
                            .advance(ALICE, at(tip), KEY, 100)
                            .await
                            .expect("advance"),
                        Advance::NoMark(lost),
                        "{fault}"
                    );
                }
                assert_eq!(
                    store.take(ALICE, mark, OTHER_KEY, 200).await.expect("take"),
                    MarkWrite::Unchanged(lost),
                    "{fault}"
                );
                assert_eq!(
                    store
                        .set_key(ALICE, mark, OTHER_KEY)
                        .await
                        .expect("set key"),
                    MarkWrite::Unchanged(lost),
                    "{fault}"
                );
            }
            let recovered = mark_at(2, 1, 8, 100);
            assert_eq!(
                store
                    .write_anew(ALICE, at(recovered.head()), KEY, 100)
                    .await
                    .expect("generation start"),
                MarkWrite::Written(recovered)
            );
            assert_eq!(
                store.read(ALICE).await.expect("read recovered"),
                MarkRead::Mark(recovered)
            );
        }
    }

    #[tokio::test]
    async fn test_marks_selected_retirement_checks_live_authority() {
        for fault in ["missing", "corrupt", "unexpected", "unexpected_zero"] {
            let (dir, store) = open();
            let generation = if fault == "unexpected_zero" { 0 } else { 1 };
            let path = dir
                .path()
                .join("accounts/retired")
                .join(format!("alice.{generation}"));
            if matches!(fault, "missing" | "corrupt") {
                store.retire(ALICE, generation).await.expect("record");
                assert!(store.is_retired(ALICE, generation).await.expect("durable"));
                if fault == "missing" {
                    fs::remove_file(&path).expect("remove");
                } else {
                    fs::write(&path, b"invalid").expect("corrupt");
                }
            } else {
                assert!(!store.is_retired(ALICE, generation).await.expect("absent"));
                fs::write(&path, b"").expect("unexpected record");
            }
            for _ in 0..2 {
                assert!(
                    store.is_retired(ALICE, generation).await.is_err(),
                    "{fault}"
                );
                if generation != 0 {
                    assert!(store.retire(ALICE, generation).await.is_err(), "{fault}");
                }
            }
            assert!(
                !store
                    .is_retired(BOB, generation)
                    .await
                    .expect("other identity")
            );
            assert!(!store.is_retired(ALICE, 2).await.expect("other generation"));
        }
    }

    #[tokio::test]
    async fn test_marks_selected_erasure_refuses_unexpected_record() {
        let (dir, store) = open();
        assert_eq!(store.erasure(ALICE).await.expect("none"), None);
        fs::write(dir.path().join("accounts/erasures/alice"), b"100").expect("unexpected record");
        for _ in 0..2 {
            assert!(store.erasure(ALICE).await.is_err());
            assert!(store.record_erasure(ALICE, 200).await.is_err());
            assert!(store.withdraw_erasure(ALICE, 100, None).await.is_err());
        }
        assert_eq!(store.erasure(BOB).await.expect("other identity"), None);
        assert!(store.erasures().await.is_err());
    }

    #[tokio::test]
    async fn test_marks_selected_retirement_waits_for_sync() {
        let (dir, store, faults) = open_faulty();
        let directory = dir.path().join("accounts/retired");
        faults.lock().fail_sync(&directory, 1);
        assert!(store.retire(ALICE, 1).await.is_err());
        assert!(!store.is_retired(ALICE, 1).await.expect("not durable"));
        store.retire(BOB, 1).await.expect("same directory sync");
        assert!(store.is_retired(ALICE, 1).await.expect("covered"));
        let store = crash_and_reopen(&dir, &faults);
        assert!(
            store
                .is_retired(ALICE, 1)
                .await
                .expect("durable after crash")
        );
    }

    #[tokio::test]
    async fn test_marks_unrelated_ledger_loss_does_not_stop_an_account() {
        for ledger in ["retired", "erasures"] {
            for corrupt in [false, true] {
                let (dir, store) = open();
                let mark = with_mark(&store, ALICE, head(1, 4, 4)).await;
                store.retire(BOB, 1).await.expect("retire other account");
                store
                    .record_erasure(BOB, 1_000)
                    .await
                    .expect("record other account");
                let name = if ledger == "retired" { "bob.1" } else { BOB };
                let path = dir.path().join("accounts").join(ledger).join(name);
                if corrupt {
                    fs::write(path, b"invalid").expect("corrupt other record");
                } else {
                    fs::remove_file(path).expect("remove other record");
                }
                assert_eq!(
                    store.read(ALICE).await.expect("unaffected mark"),
                    MarkRead::Mark(mark)
                );
                assert_eq!(
                    store.erasure(ALICE).await.expect("unaffected erasure"),
                    None
                );
                assert_eq!(
                    store.read("carol").await.expect("missing mark"),
                    MarkRead::Missing
                );
                assert_eq!(store.erasure("carol").await.expect("missing erasure"), None);
                assert!(matches!(
                    store
                        .advance(ALICE, at(head(1, 5, 5)), KEY, 100)
                        .await
                        .expect("unaffected write"),
                    Advance::Moved(_)
                ));
                assert!(
                    store.list().await.is_err(),
                    "aggregate validates all records"
                );
                assert!(
                    store.erasures().await.is_err(),
                    "aggregate validates all records"
                );
                assert!(
                    store.retired(BOB).await.is_err(),
                    "retirement listing validates all records"
                );
                assert!(store.forget_erasures_before(2_000).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn test_marks_unselected_retirement_does_not_stop_an_account() {
        let (dir, store) = open();
        let mark = with_mark(&store, ALICE, head(1, 4, 4)).await;
        store.retire(ALICE, 2).await.expect("other generation");
        fs::write(dir.path().join("accounts/retired/alice.2"), b"invalid")
            .expect("corrupt other generation");
        assert_eq!(
            store.read(ALICE).await.expect("mark generation"),
            MarkRead::Mark(mark)
        );
        assert_eq!(store.erasure(ALICE).await.expect("erasure"), None);
        assert!(
            store.retired(ALICE).await.is_err(),
            "complete retirement listing"
        );
    }

    #[tokio::test]
    async fn test_marks_live_ledger_changes_refuse_reads_and_writes() {
        for ledger in ["retired", "erasures"] {
            for fault in ["missing", "corrupt", "replacement"] {
                let (dir, store) = open();
                let mark = with_mark(&store, ALICE, head(1, 4, 4)).await;
                store.retire(ALICE, 1).await.expect("retire");
                store.record_erasure(ALICE, 1_000).await.expect("record");
                let name = if ledger == "retired" {
                    "alice.1"
                } else {
                    ALICE
                };
                let path = dir.path().join("accounts").join(ledger).join(name);
                let original = fs::read(&path).expect("original");
                let replacement = path.with_file_name("alice.2");
                match fault {
                    "missing" => fs::remove_file(&path).expect("remove"),
                    "corrupt" => fs::write(&path, b"invalid").expect("corrupt"),
                    "replacement" if ledger == "retired" => {
                        fs::rename(&path, &replacement).expect("replace")
                    }
                    "replacement" => fs::write(&path, b"999").expect("rollback"),
                    _ => unreachable!(),
                }
                for _ in 0..2 {
                    let mut outcomes = vec![
                        store.read(ALICE).await.map(|_| ()),
                        store.retired(ALICE).await.map(|_| ()),
                        store.erasures().await.map(|_| ()),
                        store.list().await.map(|_| ()),
                        store.create_zero(ALICE, KEY, 100).await.map(|_| ()),
                        store.take(ALICE, mark, KEY, 200).await.map(|_| ()),
                        store.set_key(ALICE, mark, OTHER_KEY).await.map(|_| ()),
                        store
                            .advance(ALICE, at(head(1, 5, 5)), KEY, 100)
                            .await
                            .map(|_| ()),
                        store
                            .write_anew(ALICE, at(head(2, 1, 8)), KEY, 100)
                            .await
                            .map(|_| ()),
                        store.delete(ALICE).await,
                        store.delete_created_by(ALICE, 100).await.map(|_| ()),
                        store.retire(ALICE, 1).await,
                        store.forget_erasures_before(2_000).await.map(|_| ()),
                    ];
                    if ledger == "erasures" {
                        outcomes.extend([
                            store.erasure(ALICE).await.map(|_| ()),
                            store.record_erasure(ALICE, 2_000).await.map(|_| ()),
                            store.withdraw_erasure(ALICE, 1_000, None).await,
                        ]);
                    }
                    outcomes.push(store.is_retired(ALICE, 1).await.map(|_| ()));
                    assert!(
                        outcomes.iter().all(|outcome| matches!(
                            outcome,
                            Err(MarkStoreError::StoreUnreadable(_))
                        )),
                        "{ledger}/{fault}: {outcomes:?}"
                    );
                }
                if ledger == "retired" && fault == "replacement" {
                    fs::remove_file(replacement).expect("remove replacement");
                }
                fs::write(path, original).expect("restore");
                assert_eq!(store.read(ALICE).await.expect("mark"), MarkRead::Mark(mark));
                assert_eq!(store.retired(ALICE).await.expect("retired"), vec![1]);
                assert_eq!(store.erasure(ALICE).await.expect("erasure"), Some(1_000));
            }
        }
    }

    #[tokio::test]
    async fn test_marks_unsynced_record_does_not_hide_subsequent_corruption() {
        let (dir, store, faults) = open_faulty();
        let mark = with_mark(&store, ALICE, head(1, 1, 1)).await;
        faults.lock().fail_sync(&marks_dir(&dir), 1);
        assert!(
            store
                .advance(ALICE, at(head(1, 2, 2)), KEY, 100)
                .await
                .is_err()
        );
        assert_eq!(
            store.read(ALICE).await.expect("pending"),
            MarkRead::Mark(mark)
        );
        fs::write(marks_dir(&dir).join(ALICE), b"invalid").expect("corrupt pending file");
        assert_eq!(store.read(ALICE).await.expect("lost"), MarkRead::NotAMark);
        assert_eq!(
            store
                .advance(ALICE, at(head(1, 3, 3)), KEY, 100)
                .await
                .expect("refused"),
            Advance::NoMark(MarkRead::NotAMark)
        );
    }

    #[tokio::test]
    async fn test_marks_directory_sync_covers_other_pending_records() {
        let (dir, store, faults) = open_faulty();
        let mark = with_mark(&store, ALICE, head(1, 1, 1)).await;
        faults.lock().fail_sync(&marks_dir(&dir), 1);
        assert!(
            store
                .advance(ALICE, at(head(1, 2, 2)), KEY, 100)
                .await
                .is_err()
        );
        assert_eq!(
            store.read(ALICE).await.expect("pending"),
            MarkRead::Mark(mark)
        );
        store
            .create_zero(BOB, KEY, 100)
            .await
            .expect("same directory sync");
        assert_eq!(
            store.read(ALICE).await.expect("covered"),
            MarkRead::Mark(mark_at(1, 2, 2, 100))
        );
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(
            store.read(ALICE).await.expect("after crash"),
            MarkRead::Mark(mark_at(1, 2, 2, 100))
        );
    }

    #[tokio::test]
    async fn test_marks_view_reads_current_ledgers() {
        let (dir, store) = open();
        let view = MarkView::open(dir.path()).expect("view");
        assert_eq!(view.erasure(ALICE).expect("none"), None);
        assert!(view.retired(ALICE).expect("none").is_empty());
        store.record_erasure(ALICE, 100).await.expect("record");
        store.retire(ALICE, 1).await.expect("retire");
        assert_eq!(view.erasure(ALICE).expect("current"), Some(100));
        assert_eq!(view.retired(ALICE).expect("current"), vec![1]);
    }

    #[tokio::test]
    async fn test_marks_view_refuses_live_record_corruption() {
        let (dir, store) = open();
        store.record_erasure(ALICE, 100).await.expect("record");
        store.retire(ALICE, 1).await.expect("retire");
        let view = MarkView::open(dir.path()).expect("view");
        fs::write(dir.path().join("accounts/erasures/alice"), b"invalid").expect("corrupt");
        fs::write(dir.path().join("accounts/retired/alice.1"), b"invalid").expect("corrupt");
        assert!(view.erasure(ALICE).is_err());
        assert!(
            view.erasure(BOB).is_err(),
            "an unreadable ledger is not an absent record"
        );
        assert!(view.retired(ALICE).is_err());
    }
    #[tokio::test]
    async fn test_marks_unsynced_ledger_changes_require_the_written_bytes() {
        for ledger in ["retired", "erasures"] {
            let (dir, store, faults) = open_faulty();
            let directory = dir.path().join("accounts").join(ledger);
            let name = if ledger == "retired" {
                "alice.1"
            } else {
                ALICE
            };
            let path = directory.join(name);
            faults.lock().fail_sync(&directory, 1);
            if ledger == "retired" {
                assert!(store.retire(ALICE, 1).await.is_err());
            } else {
                assert!(store.record_erasure(ALICE, 100).await.is_err());
            }
            let pending = fs::read(&path).expect("landed bytes");
            fs::write(&path, b"101").expect("changed bytes");
            for _ in 0..2 {
                assert!(matches!(
                    store.retired(ALICE).await,
                    Err(MarkStoreError::StoreUnreadable(_))
                ));
                assert!(matches!(
                    store.is_retired(ALICE, 1).await,
                    Err(MarkStoreError::StoreUnreadable(_))
                ));
            }
            fs::write(&path, pending).expect("restore pending bytes");
            if ledger == "retired" {
                assert!(
                    store
                        .retired(ALICE)
                        .await
                        .expect("not yet durable")
                        .is_empty()
                );
                store.retire(ALICE, 1).await.expect("retry");
                assert_eq!(store.retired(ALICE).await.expect("durable"), vec![1]);
            } else {
                assert_eq!(
                    store.erasure(ALICE).await.expect("synced before read"),
                    Some(100)
                );
            }
        }
    }
    async fn view_loses_retirement(recorded_before_open: bool) {
        let (dir, store) = open();
        if recorded_before_open {
            store.retire(ALICE, 1).await.expect("retire");
        }
        let view = MarkView::open(dir.path()).expect("view");
        if !recorded_before_open {
            store.retire(ALICE, 1).await.expect("retire");
        }
        assert_eq!(view.retired(ALICE).expect("observed"), vec![1]);
        fs::remove_file(dir.path().join("accounts/retired/alice.1")).expect("lost retirement");
        assert!(
            view.retired(ALICE).is_err(),
            "an observed retirement cannot disappear within this store"
        );
    }

    #[tokio::test]
    async fn test_marks_view_remembers_initial_retirements() {
        view_loses_retirement(true).await;
    }

    #[tokio::test]
    async fn test_marks_view_remembers_newly_read_retirements() {
        view_loses_retirement(false).await;
    }

    #[tokio::test]
    async fn test_marks_public_absent_identity_reads_keep_no_unbounded_cache() {
        use crate::{
            http::{DispatchRequest, Handler},
            keys::FileKeyStore,
            limits::Limits,
            service::Service,
            store::testing::test_database,
            time::{ManualClock, TrustedTime, TrustedTimeConfig},
        };
        let Some(db) = test_database().await else {
            return;
        };
        let (dir, marks) = open();
        let keys = Arc::new(FileKeyStore::open(dir.path()).expect("keys"));
        let time = Arc::new(TrustedTime::new(
            TrustedTimeConfig {
                required: false,
                ..TrustedTimeConfig::default()
            },
            Arc::new(ManualClock::new(1000)),
        ));
        let service = Service::new(
            "https://inbox.example".into(),
            db.service_store(),
            keys,
            marks.clone(),
            time,
            Limits::default(),
        );
        let known = with_mark(&marks, ALICE, head(1, 1, 1)).await;
        let before = marks.inner.state.lock().marks.len();
        for number in 0_u64..2048 {
            let mut identity_key = [0_u8; 32];
            identity_key[..8].copy_from_slice(&number.to_be_bytes());
            let identity = pubky_dispatch_core::enc::pubky_id(&identity_key);
            let path = format!("/v1/{identity}/identity");
            let request = DispatchRequest {
                route: crate::http::route::route("GET", &path).expect("route"),
                method: "GET".into(),
                path_and_query: path,
                headers: Default::default(),
                body: Default::default(),
                source: Some(crate::http::source::NetworkSource::of(
                    "192.0.2.1".parse().expect("ip"),
                )),
            };
            let answer = service.handle(request).await;
            assert_eq!(answer.status, 404);
            let body: serde_json::Value = serde_json::from_slice(&answer.body).expect("body");
            assert_eq!(body["current"]["hosted"], false);
        }
        assert_eq!(
            marks.read(ALICE).await.expect("positive control"),
            MarkRead::Mark(known)
        );
        let after = marks.inner.state.lock().marks.len();
        assert!(
            after <= before + 16,
            "2048 unsigned never-hosted identity reads grew retained mark observations from {before} to {after}"
        );
        db.drop_database().await.expect("drop");
    }
    #[tokio::test]
    async fn test_marks_negative_reads_keep_known_durable_authority() {
        let (dir, store) = open();
        let held = with_mark(&store, ALICE, head(1, 8, 8)).await;
        for number in 0..2048 {
            assert_eq!(
                store.read(&format!("absent{number}")).await.expect("read"),
                MarkRead::Missing
            );
        }
        assert_eq!(store.inner.state.lock().marks.len(), 1);
        fs::remove_file(marks_dir(&dir).join(ALICE)).expect("lose known mark");
        assert_eq!(store.read(ALICE).await.expect("lost"), MarkRead::Missing);
        assert_eq!(
            store
                .inner
                .state
                .lock()
                .marks
                .get(ALICE)
                .map(|held| held.position),
            Some(MarkRead::Mark(held))
        );
        fs::write(
            marks_dir(&dir).join(ALICE),
            serde_json::to_vec(&mark_at(1, 2, 2, 100)).expect("json"),
        )
        .expect("rollback");
        assert_eq!(
            store.read(ALICE).await.expect("changed"),
            MarkRead::NotAMark
        );
    }

    #[tokio::test]
    async fn test_marks_erasure_attempt_sync_failure_cannot_become_completion() {
        let (dir, store, faults) = open_faulty();
        let attempt = ErasureAttempt::new(100, 200, Some([9; 32])).expect("attempt");
        let ledger = dir.path().join("accounts/erasure-attempts");
        faults.lock().fail_sync(&ledger, 2);
        assert!(store.begin_erasure(ALICE, attempt.clone()).await.is_err());
        assert!(store.erasure_attempt(ALICE).await.is_err());
        let reopened = crash_and_reopen(&dir, &faults);
        assert_eq!(
            reopened
                .erasure_attempt(ALICE)
                .await
                .expect("no durable attempt"),
            None
        );
        assert_eq!(reopened.erasure(ALICE).await.expect("no completion"), None);
        reopened
            .begin_erasure(ALICE, attempt.clone())
            .await
            .expect("durable attempt");
        let reopened = crash_and_reopen(&dir, &faults);
        assert_eq!(
            reopened
                .erasure_attempt(ALICE)
                .await
                .expect("retained attempt"),
            Some(attempt.clone())
        );
        assert_eq!(
            reopened.erasure(ALICE).await.expect("still not complete"),
            None
        );
        faults.lock().fail_sync(&ledger, 1);
        assert!(
            reopened
                .clear_erasure_attempt(ALICE, attempt.clone())
                .await
                .is_err()
        );
        let reopened = crash_and_reopen(&dir, &faults);
        assert_eq!(
            reopened
                .erasure_attempt(ALICE)
                .await
                .expect("unacknowledged removal"),
            Some(attempt)
        );
    }

    #[tokio::test]
    async fn test_marks_erasure_attempt_live_authority_and_offline_unknown() {
        for change in ["missing", "corrupt", "replaced"] {
            let (dir, store) = open();
            let attempt = ErasureAttempt::new(100, 200, None).expect("attempt");
            store
                .begin_erasure(ALICE, attempt.clone())
                .await
                .expect("attempt");
            let view = MarkView::open(dir.path()).expect("view");
            assert_eq!(view.list().expect("identities"), vec![ALICE.to_string()]);
            assert!(
                view.read(ALICE).is_err(),
                "an unresolved attempt is not a healthy absent account"
            );
            let path = dir.path().join("accounts/erasure-attempts").join(ALICE);
            match change {
                "missing" => fs::remove_file(path).expect("remove"),
                "corrupt" => fs::write(path, b"broken").expect("corrupt"),
                _ => fs::write(
                    path,
                    ErasureAttempt::new(100, 201, None)
                        .expect("another attempt")
                        .bytes()
                        .expect("bytes"),
                )
                .expect("replace"),
            }
            assert!(store.read(ALICE).await.is_err(), "{change}");
            assert!(store.erasure_attempt(ALICE).await.is_err(), "{change}");
            assert!(store.list().await.is_err(), "aggregate: {change}");
            assert_eq!(
                store.read(BOB).await.expect("unrelated identity"),
                MarkRead::Missing
            );
        }
    }

    #[tokio::test]
    async fn test_marks_batched_reads_match_single_field_semantics() {
        let (dir, store) = open();
        let store_id = store.identity().await.expect("store id");
        let held = with_mark(&store, ALICE, head(2, 5, 1)).await;
        store.record_erasure(ALICE, 150).await.expect("erasure");
        store.retire(ALICE, 2).await.expect("retire");

        let inputs = store
            .read_identity_inputs(ALICE)
            .await
            .expect("batched inputs");
        assert_eq!(inputs.store_id, store_id);
        let confirmed = inputs.records.expect("confirmed inputs");
        let single_mark = store.read(ALICE).await.expect("single read");
        let single_erasure = store.erasure(ALICE).await.expect("single erasure");
        let single_attempt = store.erasure_attempt(ALICE).await.expect("single attempt");
        assert_eq!(confirmed.mark.expect("mark"), single_mark);
        assert_eq!(single_mark, MarkRead::Mark(held));
        assert_eq!(confirmed.erasure_at_ms, single_erasure);
        assert_eq!(single_erasure, Some(150));
        assert_eq!(confirmed.attempt, single_attempt);
        assert_eq!(single_attempt, None);

        let check = store
            .confirm_verdict(ALICE, Some(None), Some(2))
            .await
            .expect("confirm verdict");
        assert_eq!(check.store_id, store_id);
        let confirmed = check.records.expect("confirmed verdict");
        assert_eq!(confirmed.attempt, single_attempt);
        let single_retired_2 = store.is_retired(ALICE, 2).await.expect("single retired 2");
        assert_eq!(
            confirmed.retired.expect("checked").expect("retired"),
            single_retired_2
        );
        assert!(single_retired_2);

        let unretired = store
            .confirm_verdict(ALICE, Some(None), Some(3))
            .await
            .expect("confirm unretired");
        let single_retired_3 = store.is_retired(ALICE, 3).await.expect("single retired 3");
        assert_eq!(
            unretired
                .records
                .expect("confirmed")
                .retired
                .expect("checked")
                .expect("ok"),
            single_retired_3
        );
        assert!(!single_retired_3);

        // An invalid identity fails immediately before touching disk, matching single-field calls.
        assert!(matches!(
            store.read("../bad").await,
            Err(MarkStoreError::InvalidIdentity)
        ));
        assert!(matches!(
            store.read_identity_inputs("../bad").await,
            Err(MarkStoreError::InvalidIdentity)
        ));
        assert!(matches!(
            store.confirm_verdict("../bad", Some(None), Some(1)).await,
            Err(MarkStoreError::InvalidIdentity)
        ));

        // Attempt mismatch or pending (`expected_attempt = None`) skips retirement check
        // even if a retirement file is corrupt.
        let attempt = ErasureAttempt::new(100, 200, None).expect("attempt");
        store
            .begin_erasure(ALICE, attempt.clone())
            .await
            .expect("begin erasure");
        fs::write(
            dir.path()
                .join("accounts/retired")
                .join(format!("{ALICE}.3")),
            b"corrupt",
        )
        .expect("corrupt retirement");
        let single_attempt = store.erasure_attempt(ALICE).await.expect("single attempt");
        let mismatch = store
            .confirm_verdict(ALICE, Some(None), Some(3))
            .await
            .expect("mismatch")
            .records
            .expect("confirmed");
        assert_eq!(mismatch.attempt, single_attempt);
        assert_eq!(mismatch.attempt, Some(attempt.clone()));
        assert!(mismatch.retired.is_none());

        let pending = store
            .confirm_verdict(ALICE, None, Some(3))
            .await
            .expect("pending")
            .records
            .expect("confirmed");
        assert_eq!(pending.attempt, Some(attempt.clone()));
        assert!(pending.retired.is_none());

        // Matching retry attempt runs the retirement check and surfaces the corrupt file,
        // matching single-field `is_retired`.
        assert!(store.is_retired(ALICE, 3).await.is_err());
        let matched = store
            .confirm_verdict(ALICE, Some(Some(attempt.clone())), Some(3))
            .await
            .expect("matched retry")
            .records
            .expect("confirmed");
        assert!(matched.retired.expect("checked").is_err());

        // Unreadable mark retirement still confirms erasure record and attempt state,
        // matching single-field `read` / `erasure` / `erasure_attempt`.
        fs::write(
            dir.path()
                .join("accounts/retired")
                .join(format!("{ALICE}.2")),
            b"corrupt",
        )
        .expect("corrupt held retirement");
        assert!(store.read(ALICE).await.is_err());
        let partial = store
            .read_identity_inputs(ALICE)
            .await
            .expect("partial inputs");
        assert_eq!(partial.store_id, store_id);
        let partial_records = partial.records.expect("confirmed records");
        assert!(partial_records.mark.is_err());
        assert_eq!(
            partial_records.erasure_at_ms,
            store.erasure(ALICE).await.expect("single erasure")
        );
        assert_eq!(partial_records.erasure_at_ms, Some(150));
        assert_eq!(
            partial_records.attempt,
            store.erasure_attempt(ALICE).await.expect("single attempt")
        );
        assert_eq!(partial_records.attempt, Some(attempt));

        // Corrupt per-identity attempt record still returns store_id (matching identity()).
        fs::write(
            dir.path().join("accounts/erasure-attempts").join(ALICE),
            b"corrupt",
        )
        .expect("corrupt attempt");
        assert_eq!(store.identity().await.expect("store id"), store_id);
        assert!(store.erasure_attempt(ALICE).await.is_err());
        let corrupt_inputs = store
            .read_identity_inputs(ALICE)
            .await
            .expect("store readable");
        assert_eq!(corrupt_inputs.store_id, store_id);
        assert!(corrupt_inputs.records.is_err());
        let corrupt_check = store
            .confirm_verdict(ALICE, Some(None), Some(2))
            .await
            .expect("store readable");
        assert_eq!(corrupt_check.store_id, store_id);
        assert!(corrupt_check.records.is_err());
    }
}
