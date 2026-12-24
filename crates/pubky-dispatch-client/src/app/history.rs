//! Histories: shared records that leave the Dispatch for files at the identity's Homeserver
//! (Dispatch spec 10.4, Dispatch wire 3.14).
//!
//! A protocol names the history of a collection ([`super::Protocol::history_of`]). The client
//! knows its files and its index; what a record means stays with the protocol. The app keeps the
//! whole index on the device. What has to be read at the Homeserver for that is background work,
//! which the host runs when idle ([`App::next_history_task`]).
//!
//! No call here waits for the Homeserver while it holds the app: each task runs on the host's own
//! handles, and its answer comes back in a call of its own.

mod files;
mod index;
mod run;

pub(super) use index::clear_on_leave;
pub use run::{HistoryAnswer, HistoryRun, HistoryTask};

use pubky_dispatch_core::history::Binding;
use pubky_dispatch_core::ident::Policy;

use super::{AppError, AppState, Collection, HomeserverReader, ProtocolSet, RecordTarget, Refusal};
use crate::error::TransportError;
use crate::transport::BoxFuture;

/// One history of a protocol ([`super::Protocol::history_of`]).
#[derive(Clone, Debug)]
pub struct History {
    /// The history record: its collection, one the protocol registers, whose policy is permanent
    /// and has the read and write scopes of the records that move, and its natural key.
    pub record: RecordTarget,
    /// The folder of its files at the identity's Homeserver, with its closing slash. No other
    /// history has the same one.
    pub folder: String,
}

/// The app's own identity's Homeserver, for its history files. The host implements it on the
/// session of the app's grant, which covers each history's folder. Its reads take a file of up to
/// [`MAX_STORED_LEN`](pubky_dispatch_core::history::MAX_STORED_LEN) bytes.
pub trait HistoryHomeserver: HomeserverReader {
    /// Whether these handles are at the Homeserver `identity` names now, looked up past every
    /// cache: a session goes on answering at a Homeserver the user has left.
    ///
    /// # Errors
    ///
    /// A [`TransportError`] when it can't be told now.
    fn is_current(&self, identity: [u8; 32]) -> BoxFuture<'_, Result<bool, TransportError>>;
}

/// A history of this identity, as the app finds it.
#[derive(Clone)]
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
        let permanent = own.permanent.is_some_and(|p| p.generation.is_none());
        // The files are sealed for the readers of the history record, who have to be those of the
        // records in them.
        let same_scopes =
            own.read_scope == policy.read_scope && own.write_scopes == policy.write_scopes;
        let registered = protocols.of_collection(collection).is_some_and(|owner| {
            let collections = owner.protocol.collections();
            collections.iter().any(|c| c.name == *name && c.admits(own))
        });
        if !permanent || !same_scopes || !registered || !folder.ends_with('/') {
            return Err(Refusal::Usage(
                "Dispatch spec 10.4: a history record is in a collection of its protocol, \
                 permanent in every generation, with the read and write scopes of the records \
                 that move, and its folder ends with a slash"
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
