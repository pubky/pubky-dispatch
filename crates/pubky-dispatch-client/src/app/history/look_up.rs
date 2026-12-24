//! Looking records up in the history files: which files on the device, reading them without the
//! app, and what they say.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::StreamExt;
use pubky_dispatch_core::history::{HistoryFile, StoredKind};
use pubky_dispatch_core::ident::Policy;

use super::super::{App, AppError, ReceiveContext};
use super::index::{Judged, judge_index};
use super::{HistoryHomeserver, Moved, Place};
use crate::error::TransportError;

/// How many files one call reads at the same time. A stored file is at most 343 KiB, so they
/// take less than 3 MiB of memory together.
pub(super) const READS_AT_ONCE: usize = 8;

/// A record to look up in its history ([`App::look_up`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The name of the record's collection.
    pub collection: String,
    /// The record's policy.
    pub policy: Policy,
    /// The record's key.
    pub key: [u8; 32],
    /// The time the protocol gives the record, as for [`App::moved`].
    pub dated_ms: u64,
}

impl Wanted {
    fn judge(&self, cx: &ReceiveContext<'_>) -> Result<Judged, AppError> {
        judge_index(cx, &self.collection, &self.policy, &self.key, self.dated_ms)
    }
}

/// What the history says of a [`Wanted`] record.
#[derive(Clone, PartialEq, Eq)]
pub enum Found {
    /// The record's value in each file that has it, in the index's order, one at least: the
    /// JSON the record had at the Dispatch, byte for byte. The app that moved it wrote the file
    /// and nobody else has checked it, so check a value as one of a live record, that it
    /// belongs at the key included.
    Values(Vec<Vec<u8>>),
    /// As [`Moved::NotListed`].
    NotListed,
    /// As [`Moved::NoHistory`].
    NoHistory,
    /// As [`Moved::CantTell`], or a file that may have the record can't be read now, even where
    /// another gave a value.
    CantTell,
}

impl std::fmt::Debug for Found {
    // A value is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Values(values) => write!(f, "Values({})", values.len()),
            Self::NotListed => f.write_str("NotListed"),
            Self::NoHistory => f.write_str("NoHistory"),
            Self::CantTell => f.write_str("CantTell"),
        }
    }
}

/// The history files to read for some records ([`LookUp::read`]).
#[derive(Clone)]
pub struct LookUp {
    identity: [u8; 32],
    wanted: Vec<(Wanted, Judged)>,
    /// The files, each once, with the history each belongs to.
    files: Vec<(Place, [u8; 32])>,
}

/// What came of a [`LookUp`], for [`App::finish_look_up`].
pub struct LookUpRead {
    look_up: LookUp,
    files: Vec<Result<Option<Vec<u8>>, TransportError>>,
}

impl LookUp {
    /// Whether it reads anything: with nothing to read it makes no request.
    pub fn is_local(&self) -> bool {
        self.files.is_empty()
    }

    /// Read the files at `homeserver`, each once. It needs no app, so the app's other calls go
    /// on meanwhile.
    pub async fn read(self, homeserver: &dyn HistoryHomeserver) -> LookUpRead {
        let paths = self
            .files
            .iter()
            .map(|(place, name)| StoredKind::File.path(&place.folder, name))
            .collect();
        LookUpRead {
            files: read_all(homeserver, self.identity, paths).await,
            look_up: self,
        }
    }
}

/// Read `paths`, [`READS_AT_ONCE`] at a time: what each gave, in their order.
pub(super) async fn read_all(
    homeserver: &dyn HistoryHomeserver,
    identity: [u8; 32],
    paths: Vec<String>,
) -> Vec<Result<Option<Vec<u8>>, TransportError>> {
    futures_util::stream::iter(paths)
        .map(|path| homeserver.get(identity, path))
        .buffered(READS_AT_ONCE)
        .collect()
        .await
}

impl App {
    /// Begin to look `wanted` up in the history files (Dispatch spec 10.4): which files may have
    /// each record, from the device alone. Then read them ([`LookUp::read`]), and give what came
    /// of it to [`App::finish_look_up`].
    ///
    /// # Errors
    ///
    /// As [`App::moved`].
    pub async fn look_up(&self, wanted: &[Wanted]) -> Result<LookUp, AppError> {
        let view = self.history_view();
        let mut seen = BTreeSet::new();
        let mut files = Vec::new();
        let mut asked = Vec::with_capacity(wanted.len());
        for record in wanted {
            let judged = record.judge(&view)?;
            if let Moved::Listed(names) = &judged.moved
                && let Some(place) = self.place_of(&record.collection, &record.policy)?
            {
                for name in names {
                    if seen.insert((place.key, *name)) {
                        files.push((place.clone(), *name));
                    }
                }
            }
            asked.push((record.clone(), judged));
        }
        Ok(LookUp {
            identity: self.state.meta.identity,
            wanted: asked,
            files,
        })
    }

    /// What the files say of each wanted record, in the order they were asked for. An index that
    /// changed since [`App::look_up`] turns a record it didn't list into [`Found::CantTell`]:
    /// look it up again.
    ///
    /// # Errors
    ///
    /// As [`App::moved`].
    pub async fn finish_look_up(&self, read: LookUpRead) -> Result<Vec<Found>, AppError> {
        let LookUpRead { look_up, files } = read;
        let view = self.history_view();
        let mut opened = BTreeMap::new();
        for ((place, name), bytes) in look_up.files.iter().zip(files) {
            let file = bytes
                .ok()
                .flatten()
                .and_then(|bytes| self.open_history_file(place, name, &bytes));
            opened.insert((place.key, *name), file);
        }
        let mut found = Vec::with_capacity(look_up.wanted.len());
        for (wanted, judged) in look_up.wanted {
            let place = self.place_of(&wanted.collection, &wanted.policy)?;
            found.push(match (judged.moved, place) {
                (Moved::Listed(names), Some(place)) => {
                    let files: Option<Vec<&HistoryFile>> = names
                        .iter()
                        .map(|name| opened.get(&(place.key, *name))?.as_ref())
                        .collect();
                    match files.map(|files| values(&files, &wanted)) {
                        Some(Found::NotListed) if judged.lost => Found::CantTell,
                        Some(found) => found,
                        None => Found::CantTell,
                    }
                }
                (moved, _) => {
                    let now = wanted.judge(&view)?.moved;
                    match moved {
                        Moved::NoHistory if now == moved => Found::NoHistory,
                        Moved::NotListed if now == moved => Found::NotListed,
                        _ => Found::CantTell,
                    }
                }
            });
        }
        Ok(found)
    }

    /// The history file the Homeserver gave for `name`, `None` when it isn't that file, or not
    /// one this app can read now.
    pub(super) fn open_history_file(
        &self,
        place: &Place,
        name: &[u8; 32],
        bytes: &[u8],
    ) -> Option<HistoryFile> {
        let json = place
            .binding(&self.state.meta.identity)
            .open(StoredKind::File, &self.state.scope_keys, name, bytes)
            .ok()?;
        HistoryFile::read(&json).ok()
    }
}

/// What `files`, all that may have it, say of `wanted`. An index entry has only the first bytes
/// of each key, so a file can turn out not to have the record.
fn values(files: &[&HistoryFile], wanted: &Wanted) -> Found {
    let records: Vec<_> = files
        .iter()
        .filter_map(|file| file.record(&wanted.key))
        .collect();
    if records.is_empty() {
        Found::NotListed
    } else if records.iter().any(|r| r.collection != wanted.collection) {
        // A key belongs to one collection, so the file isn't what an app of the protocol writes.
        Found::CantTell
    } else {
        Found::Values(records.iter().map(|r| r.value().to_vec()).collect())
    }
}
