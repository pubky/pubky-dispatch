//! Reading the stored files of a history at the Homeserver, and opening what came.

use futures_util::StreamExt;
use pubky_dispatch_core::Error;
use pubky_dispatch_core::history::StoredKind;

use super::super::App;
use super::{HistoryHomeserver, Place};
use crate::error::TransportError;

/// How many files one call reads at the same time. A stored file is at most 343 KiB, so they
/// take less than 3 MiB of memory together.
pub(super) const READS_AT_ONCE: usize = 8;

/// What a read of one file gave: its bytes, `None` where it isn't there.
pub(super) type FileRead = Result<Option<Vec<u8>>, TransportError>;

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
    /// What the Homeserver gave for the file `name` of `place`, read with `read`: `None` where it
    /// isn't there, is another file than its name says, or is one this app can't read yet.
    pub(super) fn open_stored<T>(
        &self,
        place: &Place,
        kind: StoredKind,
        name: &[u8; 32],
        bytes: Option<&[u8]>,
        read: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Option<T> {
        let binding = place.binding(&self.state.meta.identity);
        let json = binding.open(kind, &self.state.scope_keys, name, bytes?);
        json.and_then(|json| read(&json)).ok()
    }
}
