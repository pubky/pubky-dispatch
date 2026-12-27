//! Reading the stored files of a history at the Homeserver, and opening what came.

use futures_util::StreamExt;
use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::{StoredKind, Unsealed};
use pubky_dispatch_core::keys::ScopeKeys;

use super::super::{App, AppState};
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

/// How many files are read at the same time, and the most that one task reads for the app. A stored
/// file is at most 343 KiB, so they take less than 3 MiB of memory together.
pub(super) const READS_AT_ONCE: usize = 8;

/// What a read of one file gave: its bytes, `None` where it isn't there.
pub(super) type FileRead = Result<Option<Vec<u8>>, TransportError>;

/// What the bytes read for a stored file are to the app.
pub(super) enum Opened<T> {
    /// The file its name says.
    File(T),
    /// It is there, and the app can't read it yet.
    Closed(Closed),
    /// It isn't there, or is another file than its name says.
    Gone,
}

/// Why the app can't read a value that another app of the identity can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Closed {
    /// It is sealed under the key of this data epoch, which a key bundle brings.
    Key(u64),
    /// It is of a later version.
    Version,
}

impl Closed {
    /// Whether it still is, for an app that holds `keys`. An app that reads a later version
    /// starts anew.
    pub(super) fn lasts(self, keys: &ScopeKeys, scope: &str) -> bool {
        match self {
            Self::Key(epoch) => keys.get(epoch, scope).is_none(),
            Self::Version => true,
        }
    }
}

/// Why nothing came of reading a stored file, for as long as another read would say the same: in
/// memory only, so a restart asks again.
#[derive(Clone, Copy, Debug)]
pub(super) struct Unusable {
    /// The certificate it was read under, which says what the app may read and write.
    certificate: [u8; 32],
    /// Why the app can't read one that is there; `None` where the Homeserver refused or doesn't
    /// have it.
    pub(super) closed: Option<Closed>,
}

/// The current authority to read one history (Dispatch spec 10.4).
pub(super) struct FileAccess<'a> {
    pub(super) certificate: [u8; 32],
    pub(super) keys: &'a ScopeKeys,
    pub(super) scope: &'a str,
}

impl<'a> FileAccess<'a> {
    pub(super) fn new(state: &'a AppState, place: &'a Place) -> Self {
        Self {
            certificate: state.cert.hash(),
            keys: &state.scope_keys,
            scope: place.read_scope(),
        }
    }

    /// Whether the earlier read would still give the same answer.
    pub(super) fn still_unusable(&self, answer: &Unusable) -> bool {
        answer.certificate == self.certificate
            && answer
                .closed
                .is_none_or(|why| why.lasts(self.keys, self.scope))
    }
}

impl Unusable {
    /// What this app got under `certificate`.
    pub(super) fn new(certificate: [u8; 32], closed: Option<Closed>) -> Self {
        Self {
            certificate,
            closed,
        }
    }

    /// Whether it still is what the app would get at `place`.
    pub(super) fn lasts(&self, state: &AppState, place: &Place) -> bool {
        FileAccess::new(state, place).still_unusable(self)
    }
}

impl<T> Opened<T> {
    pub(super) fn map<U>(self, change: impl FnOnce(T) -> U) -> Opened<U> {
        match self {
            Self::File(file) => Opened::File(change(file)),
            Self::Closed(why) => Opened::Closed(why),
            Self::Gone => Opened::Gone,
        }
    }
}

/// Read `paths`, [`READS_AT_ONCE`] at a time: what each gave, in their order.
pub(super) async fn read_all(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    paths: Vec<String>,
) -> Vec<FileRead> {
    futures_util::stream::iter(paths)
        .map(|path| homeserver.get(identity, path, None))
        .buffered(READS_AT_ONCE)
        .collect()
        .await
}

pub(super) async fn current(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
) -> Result<(), TransportError> {
    if homeserver.is_current(identity).await? {
        Ok(())
    } else {
        Err(TransportError::Other(
            "the identity names another Homeserver now".into(),
        ))
    }
}

impl App {
    /// What this app got now.
    pub(super) fn unusable(&self, closed: Option<Closed>) -> Unusable {
        Unusable::new(self.state.cert.hash(), closed)
    }

    /// What the Homeserver gave for the file `name` of `place`, read with `read`.
    pub(super) fn open_stored<T>(
        &self,
        place: &Place,
        kind: StoredKind,
        name: &[u8; 32],
        bytes: Option<&[u8]>,
        read: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Opened<T> {
        let Some(bytes) = bytes else {
            return Opened::Gone;
        };
        let binding = place.binding(&self.state.meta.identity);
        let file = match binding.open(kind, &self.state.scope_keys, name, bytes) {
            Ok(Unsealed::Json(json)) => read(&json),
            Ok(Unsealed::KeyNotHeld(epoch)) => return Opened::Closed(Closed::Key(epoch)),
            Err(error) => Err(error),
        };
        match file {
            Ok(file) => Opened::File(file),
            Err(Error::LaterVersion(_)) => Opened::Closed(Closed::Version),
            Err(_) => Opened::Gone,
        }
    }
}
