//! Reading the stored files of a history at the Homeserver, and opening what came.

use futures_util::StreamExt;
use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::{StoredKind, stored_epoch, stored_name};

use super::super::App;
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

/// How many files one call reads at the same time. A stored file is at most 343 KiB, so they
/// take less than 3 MiB of memory together.
pub(super) const READS_AT_ONCE: usize = 8;

/// What a read of one file gave: its bytes, `None` where it isn't there.
pub(super) type FileRead = Result<Option<Vec<u8>>, TransportError>;

/// What the bytes read for a stored file are to the app.
pub(super) enum Opened<T> {
    /// The file its name says.
    File(T),
    /// The app can't have it yet: it is of a later version or sealed under a key the app lacks,
    /// or the Homeserver didn't answer for it.
    Closed,
    /// It isn't there, or is another file than its name says.
    Gone,
}

impl<T> Opened<T> {
    pub(super) fn map<U>(self, change: impl FnOnce(T) -> U) -> Opened<U> {
        match self {
            Self::File(file) => Opened::File(change(file)),
            Self::Closed => Opened::Closed,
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
        .map(|path| homeserver.get(identity, path))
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
    /// What the Homeserver gave for the file `name` of `place`, read with `read`.
    pub(super) fn open_stored<T>(
        &self,
        place: &Place,
        kind: StoredKind,
        name: &[u8; 32],
        bytes: Option<&[u8]>,
        read: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Opened<T> {
        let Some(bytes) = bytes.filter(|bytes| stored_name(bytes) == *name) else {
            return Opened::Gone;
        };
        let keys = &self.state.scope_keys;
        if stored_epoch(bytes).is_ok_and(|epoch| keys.get(epoch, place.read_scope()).is_none()) {
            return Opened::Closed;
        }
        let binding = place.binding(&self.state.meta.identity);
        let json = binding.open(kind, keys, name, bytes);
        match json.and_then(|json| read(&json)) {
            Ok(file) => Opened::File(file),
            Err(Error::LaterVersion(_)) => Opened::Closed,
            Err(_) => Opened::Gone,
        }
    }
}
