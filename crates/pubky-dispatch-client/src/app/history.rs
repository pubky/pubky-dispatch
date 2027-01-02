//! Histories: shared records that leave the Dispatch for files at the identity's Homeserver
//! (Dispatch spec 10.4, Dispatch wire 3.14).
//!
//! A protocol names the history of a collection ([`super::Protocol::history_of`]). The client
//! knows its files, its index and the order of the writes; what a record means stays with the
//! protocol. The app keeps the whole index on the device, so asking whether a record was moved
//! needs no request ([`App::moved`]), and a record is opened with one read ([`App::look_up`]).
//! What has to be read or written at the Homeserver meanwhile is background work, which the
//! host runs when idle ([`App::next_history_task`]).
//!
//! No call here waits for the Homeserver while it holds the app: each task and each look-up runs
//! on the host's own handles, and its answer comes back in a call of its own.

mod absences;
mod copies;
mod filed;
mod files;
mod index;
mod index_sync;
mod join;
mod look_up;
mod lost;
mod moving;
mod repair;
mod run;
mod stubs;

pub(super) use absences::Absences;
use copies::ComparedCopies;
pub(super) use filed::FileRow;
pub use filed::FiledCopy;
pub(super) use index::{HistoryIndexReader, KEPT_IN_PLACE, clear_on_leave, judge};
use index::{OpenIndexes, WithheldIndexes};
pub use look_up::{Found, LookUp, LookUpRead, Wanted};
pub use moving::{FileFill, Finished, Movable, ToJudge};
pub(super) use repair::unreadable_rows;
pub use run::{HistoryAnswer, HistoryRun, HistoryTask};
pub(super) use stubs::Stubs;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Weak;

use pubky_dispatch_core::history::Binding;
use pubky_dispatch_core::ident::{NamingKey, Policy};

use super::protocols::is_permanent_in_every_generation;
use super::{
    AppError, Collection, FeedPosition, HomeserverReader, HomeserverWriter, ProtocolSet,
    RecordTarget, Refusal,
};
use crate::error::TransportError;
use crate::transport::BoxFuture;

/// In-memory history caches bound to the loaded `AppState`, reset on reload or key
/// destruction. Its fields stay private to the `history` module.
#[derive(Clone, Debug, Default)]
pub(super) struct HistoryCache {
    /// The indexes of histories opened from the store.
    open_indexes: OpenIndexes,
    /// The indexes the Homeserver answered for and didn't give.
    withheld_indexes: WithheldIndexes,
    /// The copies that a history file doesn't account for.
    compared_copies: ComparedCopies,
    /// Where the app may lack a write that the feed showed only as a stub.
    stubs: Stubs,
}

impl HistoryCache {
    /// Start caches for a loaded store, seeding the stub window from `chain`.
    pub(super) fn at_start(chain: Option<&super::chain::ChainView>) -> Self {
        Self {
            stubs: Stubs::at_start(chain),
            ..Self::default()
        }
    }

    /// Start caches for a restored store with its computed `stubs` window.
    pub(super) fn with_stubs(stubs: Stubs) -> Self {
        Self {
            stubs,
            ..Self::default()
        }
    }

    /// Drop every cached index, refusal, comparison, and stub span when keys are destroyed.
    pub(super) fn clear_on_destroy(&mut self) {
        self.open_indexes.clear();
        self.withheld_indexes = WithheldIndexes::default();
        self.compared_copies = ComparedCopies::default();
        self.stubs = Stubs::default();
    }

    /// Note that the feed showed the operation at `at` as a stub, on a page with head `head`.
    pub(super) fn note_stub(
        &mut self,
        at: FeedPosition,
        head: FeedPosition,
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        self.stubs = self.stubs.with_stub(at, head, order);
    }

    /// Forget the stub span once every protocol's `told` position has passed its end.
    pub(super) fn end_stubs(
        &mut self,
        told: impl Iterator<Item = FeedPosition>,
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        self.stubs = self.stubs.cleared_if_past(told, order);
    }
}

/// History index metadata shared with commits, records, and key destruction
/// (Dispatch spec 10.4). Survives reloads after interrupted calls; cleared on key destruction.
#[derive(Default)]
pub(super) struct HistoryIndex {
    /// What reads ahead of the feed didn't find.
    absences: Absences,
    /// Read scopes of the collections already scanned for histories.
    sub_scopes: BTreeMap<String, BTreeSet<String>>,
}

impl HistoryIndex {
    /// Destroying the app's keys forgets every recorded absence and scanned sub-scope.
    pub(super) fn forget(&mut self) {
        *self = Self::default();
    }

    /// Add writes only to collections already scanned. An extra scope from a
    /// failed commit is harmless, but a partial set must never replace a scan.
    pub(super) fn note_scopes(&mut self, written: Vec<(String, String)>) {
        for (collection, scope) in written {
            if let Some(scopes) = self.sub_scopes.get_mut(&collection) {
                scopes.insert(scope);
            }
        }
    }

    /// Note that the Dispatch had no record at `key` at `at`.
    pub(super) fn note_absence(
        &mut self,
        key: [u8; 32],
        at: FeedPosition,
        order: impl FnOnce(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        self.absences.note_record(key, at, order);
    }

    /// Note that a page of a listing of `collection` is current at `at`.
    pub(super) fn note_listing(
        &mut self,
        collection: &str,
        at: FeedPosition,
        order: impl FnOnce(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        self.absences.note_listing(collection, at, order);
    }

    /// Forget every recorded absence and listing that all `told` positions have reached.
    pub(super) fn forget_told_absences(
        &mut self,
        told: &[FeedPosition],
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        self.absences.forget_told(told, order);
    }
}

/// Private background history runner state (Dispatch spec 10.4). Survives reloads after
/// interrupted calls; reset on completed leave without releasing an active run lease.
///
/// Its fields are private to `app::history`, so commits, records, feed, outbox, and provider
/// recovery cannot read or mutate run leases, wanted histories, or joined roots.
#[derive(Default)]
pub(super) struct HistoryRunnerState {
    /// The background run, while the host still has it. Index reads may run beside it.
    background: Weak<()>,
    /// Histories somebody waits for whose indexes have to be joined first.
    wanted: run::WantedHistories,
    /// Joined roots written by this app instance, keyed by history and base revision.
    joined_roots: join::JoinedRoots,
}

impl HistoryRunnerState {
    /// Reset runner observations when leave finishes destroying the app's keys. It does not
    /// release the host's run lease: outstanding answers still belong to that run alone.
    pub(super) fn forget_on_leave(&mut self) {
        self.wanted = run::WantedHistories::default();
        self.joined_roots = join::JoinedRoots::default();
    }
}

/// One history of a protocol ([`super::Protocol::history_of`]).
#[derive(Clone, Debug)]
pub struct History {
    /// The history record: its collection, one the protocol registers beside that of the records
    /// that move, whose policy is permanent and has their read and write scopes, and its natural
    /// key.
    pub record: RecordTarget,
    /// The folder of its files at the identity's Homeserver, with its closing slash. No other
    /// history has the same one.
    pub folder: String,
}

/// The app's own identity's Homeserver, for its history files. The host implements it on the
/// session of the app's grant, which covers each history's folder. Its reads take a file of up to
/// [`MAX_STORED_LEN`](pubky_dispatch_core::history::MAX_STORED_LEN) bytes.
///
/// Its reads, writes and listings give [`TransportError::Refused`] only where the Homeserver says
/// that the session's grant doesn't cover the folder (`403`): the app takes it that asking again
/// doesn't help ([`Moved::CantTell`]). What passes is another error: a session to open again
/// (`401`), too many requests (`429`), a full Homeserver (`507`). A write gives
/// [`TransportError::TooLarge`] where the Homeserver takes no file of that size (`413`).
///
/// A refusal lasts until the app takes a renewed certificate or is loaded again. Where the host
/// only opens another session, records move once the app is loaded again; until then they stay at
/// the Dispatch.
pub trait HistoryHomeserver: HomeserverReader + HomeserverWriter {
    /// The names of all files directly in `folder` of `identity`, each the last part of its path,
    /// from every page of the listing. A folder that isn't there is an empty list.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when the Homeserver can't list it now, a refusal included: only an
    /// answer that it is empty or absent gives an empty list.
    fn list(
        &self,
        identity: [u8; 32],
        folder: String,
    ) -> BoxFuture<'_, Result<Vec<String>, TransportError>>;

    /// Whether these handles are at the Homeserver `identity` names now, looked up past every
    /// cache: a session goes on answering at a Homeserver the user has left.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when it can't be told now.
    fn is_current(&self, identity: [u8; 32]) -> BoxFuture<'_, Result<bool, TransportError>>;
}

/// Where a record of a collection with a history is, as the device knows it
/// ([`App::moved`](super::App::moved)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Moved {
    /// There is no history record: no record of this history ever moved.
    NoHistory,
    /// The index lists it in the history files of these names, in the index's order. In more
    /// than one after it came back to the Dispatch and moved again.
    Listed(Vec<[u8; 32]>),
    /// The device has the whole current index, which doesn't list it.
    NotListed,
    /// It can't be said now. Never taken for a record that was never written.
    CantTell {
        /// Whether asking again can help. `true` while the app hasn't read what says it, or the
        /// Homeserver didn't answer: the next [`HistoryRun`] or [`App::receive`] may. `false`
        /// where this app has nothing to wait for: the part of the history that may have the
        /// record is lost at the Homeserver, the Homeserver gives this app no access to the
        /// folder, this app can't join the indexes after a provider loss, or it has left. The
        /// answer still changes once another own app writes the index.
        ///
        /// [`App::receive`]: super::App::receive
        later: bool,
    },
}

/// A history of this identity, as the app finds it.
#[derive(Clone, Debug)]
struct Place {
    /// The history record.
    target: RecordTarget,
    /// The history record's key.
    key: [u8; 32],
    folder: String,
}

impl Place {
    /// The history the records of `collection` under `policy` belong to.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a history record or a folder the protocol can't have.
    fn of(
        protocols: &ProtocolSet,
        identity: &[u8; 32],
        naming: &NamingKey,
        collection: &str,
        policy: &Policy,
    ) -> Result<Option<Self>, AppError> {
        let Some(History { record, folder }) = protocols.history_of(collection, policy) else {
            return Ok(None);
        };
        let Collection {
            name, policy: own, ..
        } = &record.collection;
        // The files are sealed for the readers of the history record, who have to be those of the
        // records in them.
        let same_scopes =
            own.read_scope == policy.read_scope && own.write_scopes == policy.write_scopes;
        let owner = protocols.of_collection(collection);
        let collections = owner.map(|owner| owner.protocol.collections());
        let collections = collections.unwrap_or_default();
        let registered = collections.iter().any(|c| c.name == *name && c.admits(own));
        // One that can hold history records, its own or another's, has no history.
        let holds_history_records = collections
            .iter()
            .any(|c| c.name == collection && is_permanent_in_every_generation(&c.policy));
        if holds_history_records
            || !is_permanent_in_every_generation(own)
            || !same_scopes
            || !registered
            || !folder.ends_with('/')
        {
            return Err(Refusal::Usage(
                "Dispatch spec 10.4: a history record is in another collection of its protocol, \
                 permanent in every generation, with the read and write scopes of the records \
                 that move, whose own collection has no such policy, and its folder ends with a \
                 slash"
                    .into(),
            )
            .into());
        }
        let key = record.key_with(identity, naming)?;
        Ok(Some(Self {
            target: record,
            key,
            folder,
        }))
    }

    fn read_scope(&self) -> &str {
        &self.target.collection.policy.read_scope
    }

    fn binding<'a>(&'a self, identity: &'a [u8; 32]) -> Binding<'a> {
        Binding {
            identity,
            record_key: &self.key,
            read_scope: self.read_scope(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn test_place(key_byte: u8) -> Place {
        let policy = Policy::new("sample-a", &["sample-a"]).permanent(None);
        Place {
            target: RecordTarget::new(Collection::new("sample.history", policy), b"h"),
            key: [key_byte; 32],
            folder: "/priv/sample/history/".into(),
        }
    }

    #[test]
    fn test_history_index_and_runner_state_isolate_forget_and_leave_resets() {
        let mut index = HistoryIndex::default();
        let mut runner = HistoryRunnerState::default();
        let place = test_place(0x11);

        // `note_scopes` ignores unscanned collections and adds only to already-scanned ones.
        index.note_scopes(vec![("unscanned".into(), "scope-x".into())]);
        assert!(!index.sub_scopes.contains_key("unscanned"));
        index
            .sub_scopes
            .insert("tasks".into(), BTreeSet::from(["scope-a".into()]));
        index.note_scopes(vec![("tasks".into(), "scope-b".into())]);
        assert_eq!(
            index.sub_scopes.get("tasks"),
            Some(&BTreeSet::from(["scope-a".into(), "scope-b".into()]))
        );

        // Seed runner lease, wanted history, and joined root independently of `HistoryIndex`.
        let lease = Arc::new(());
        runner.background = Arc::downgrade(&lease);
        runner.wanted.want(&place);
        runner.joined_roots.note(&place, &None, [0x22; 32]);
        assert!(runner.wanted.is_asked(&place));
        assert_eq!(runner.joined_roots.get(&place, &None), Some([0x22; 32]));

        // `HistoryIndex::forget` clears scanned scopes without touching `HistoryRunnerState`.
        index.forget();
        assert!(!index.sub_scopes.contains_key("tasks"));
        assert!(runner.wanted.is_asked(&place));
        assert_eq!(runner.joined_roots.get(&place, &None), Some([0x22; 32]));
        assert!(runner.background.upgrade().is_some());

        // `HistoryRunnerState::forget_on_leave` clears wanted + joined roots while keeping
        // the active run lease bound to its run.
        runner.forget_on_leave();
        assert!(!runner.wanted.is_asked(&place));
        assert_eq!(runner.wanted.iter().count(), 0);
        assert_eq!(runner.joined_roots.get(&place, &None), None);
        assert!(runner.background.upgrade().is_some());
    }

    impl HistoryIndex {
        pub(in crate::app) fn seed_scanned_collection_for_test(&mut self, collection: &str) {
            self.sub_scopes.entry(collection.to_owned()).or_default();
        }

        pub(in crate::app) fn has_sub_scope_for_test(&self, collection: &str, scope: &str) -> bool {
            self.sub_scopes
                .get(collection)
                .is_some_and(|scopes| scopes.contains(scope))
        }
    }

    impl HistoryRunnerState {
        pub(in crate::app) fn seed_observations_for_test(
            &mut self,
            target: RecordTarget,
            key: [u8; 32],
        ) {
            let place = Place {
                target,
                key,
                folder: "/priv/test/history/".into(),
            };
            self.wanted.want(&place);
            self.joined_roots.note(&place, &None, [0xAB; 32]);
        }

        pub(in crate::app) fn observation_counts(&self) -> (usize, usize) {
            (self.wanted.len(), self.joined_roots.len())
        }
    }
}
