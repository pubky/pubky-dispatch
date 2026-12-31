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
pub(super) use index::{KEPT_IN_PLACE, clear_on_leave, judge};
use index::{OpenIndexes, WithheldIndexes};
pub use look_up::{Found, LookUp, LookUpRead, Wanted};
pub use moving::{FileFill, Finished, Movable, ToJudge};
pub(super) use repair::unreadable_rows;
pub use run::{HistoryAnswer, HistoryRun, HistoryTask};
pub(super) use stubs::Stubs;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Weak;

use pubky_dispatch_core::history::Binding;
use pubky_dispatch_core::ident::Policy;

use super::protocols::is_permanent_in_every_generation;
use super::{
    AppError, AppState, Collection, HomeserverReader, HomeserverWriter, ProtocolSet, RecordTarget,
    Refusal,
};
use crate::error::TransportError;
use crate::transport::BoxFuture;

/// In-memory history caches bound to the loaded [`AppState`], reset on reload or key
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
}

/// History work shared by runs on this app instance (Dispatch spec 10.4).
/// These observations survive a reload after an interrupted call. A newly
/// loaded app starts without them.
#[derive(Default)]
pub(super) struct Histories {
    /// The background run, while the host still has it. Index reads may run beside it.
    background: Weak<()>,
    /// What reads ahead of the feed didn't find.
    absences: Absences,
    wanted: run::WantedHistories,
    /// Read scopes of the collections already scanned for histories.
    sub_scopes: BTreeMap<String, BTreeSet<String>>,
    joined_roots: join::JoinedRoots,
}

impl Histories {
    /// Destroying the app's keys forgets every observation. It doesn't release
    /// the host's run: outstanding answers still belong to that run alone.
    pub(super) fn forget_records(&mut self) {
        *self = Self {
            background: std::mem::take(&mut self.background),
            ..Self::default()
        };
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
        state: &AppState,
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
        let key = record.key_with(&state.meta.identity, &state.naming)?;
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
