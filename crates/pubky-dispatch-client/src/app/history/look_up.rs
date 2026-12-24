//! Looking records up in the history files: which files on the device, reading them without the
//! app, and what they say.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::{HistoryFile, StoredKind, stored_name};
use pubky_dispatch_core::ident::Policy;

use super::super::{App, AppError};
use super::files::{FileRead, Opened, current, read_all};
use super::index::{Judge, Judged};
use super::{HistoryHomeserver, Moved, Place};
use crate::error::TransportError;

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
    /// As [`Moved::CantTell`], or a file that may have the record can't be read, even where
    /// another gave a value.
    CantTell {
        /// As for [`Moved::CantTell`]: `true` where the Homeserver didn't answer for such a file,
        /// or the app can't read it yet, `false` where it is lost there or refused to this app.
        later: bool,
    },
}

impl std::fmt::Debug for Found {
    // A value is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Values(values) => write!(f, "Values({})", values.len()),
            Self::NotListed => f.write_str("NotListed"),
            Self::NoHistory => f.write_str("NoHistory"),
            Self::CantTell { later } => write!(f, "CantTell(later: {later})"),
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
    files: Vec<FileRead>,
    /// Whether they were asked for at the identity's current Homeserver, `false` where that
    /// can't be told. Looked up only where one of them didn't come.
    current: bool,
}

impl LookUp {
    /// Whether it reads anything: with nothing to read it makes no request.
    pub fn is_local(&self) -> bool {
        self.files.is_empty()
    }

    /// Read the files at `homeserver`, each once. Where one doesn't come, it asks whether that is
    /// the Homeserver the identity has now: another one can't say that a file is lost. It needs no
    /// app, so the app's other calls go on meanwhile.
    pub async fn read(self, homeserver: &dyn HistoryHomeserver) -> LookUpRead {
        let paths = self
            .files
            .iter()
            .map(|(place, name)| StoredKind::File.path(&place.folder, name))
            .collect();
        let files = read_all(homeserver, self.identity, paths).await;
        let came = files.iter().zip(&self.files).all(
            |(file, (_, name))| matches!(file, Ok(Some(bytes)) if stored_name(bytes) == *name),
        );
        LookUpRead {
            current: came || current(homeserver, self.identity).await.is_ok(),
            files,
            look_up: self,
        }
    }
}

impl App {
    /// Begin to look `wanted` up in the history files (Dispatch spec 10.4): which files may have
    /// each record, from the device alone. Then read them ([`LookUp::read`]), and give what came
    /// of it to [`App::finish_look_up`].
    ///
    /// **After a read by key** that found the record gone ahead of the feed, the history record the
    /// app holds may be from before the move, so the record can't be told. This call reads
    /// nothing: read the history record by its key first, with [`App::read_record_fresh`], or the
    /// feed on ([`App::receive`]).
    ///
    /// # Errors
    ///
    /// As [`App::moved`].
    pub async fn look_up(&self, wanted: &[Wanted]) -> Result<LookUp, AppError> {
        self.require_loaded()?;
        let view = self.history_view();
        let mut index = Judge::new(&view);
        let mut seen = BTreeSet::new();
        let mut files = Vec::new();
        let mut asked = Vec::with_capacity(wanted.len());
        for record in wanted {
            let place = self.place_of(&record.collection, &record.policy)?;
            let judged = index.judge(place.as_ref(), &record.key, record.dated_ms)?;
            if let (Moved::Listed(names), Some(place)) = (&judged.moved, place) {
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
    /// changed since [`App::look_up`] turns a record that isn't in them into [`Found::CantTell`]:
    /// look it up again.
    ///
    /// # Errors
    ///
    /// As [`App::moved`].
    pub async fn finish_look_up(&self, read: LookUpRead) -> Result<Vec<Found>, AppError> {
        self.require_loaded()?;
        let LookUpRead {
            look_up,
            files,
            current,
        } = read;
        let view = self.history_view();
        let mut index = Judge::new(&view);
        let mut opened = BTreeMap::new();
        for ((place, name), bytes) in look_up.files.iter().zip(files) {
            let file = match bytes {
                Ok(bytes) => self.open_history_file(place, name, bytes.as_deref()),
                Err(TransportError::Refused(_) | TransportError::TooLarge(_)) => Opened::Gone,
                Err(_) => Opened::Closed,
            };
            opened.insert((place.key, *name), file);
        }
        let mut found = Vec::with_capacity(look_up.wanted.len());
        for (wanted, judged) in look_up.wanted {
            let place = self.place_of(&wanted.collection, &wanted.policy)?;
            let said = match (&judged.moved, &place) {
                (Moved::Listed(names), Some(place)) => {
                    let mut files = Vec::with_capacity(names.len());
                    let mut later = false;
                    for name in names {
                        match opened.get(&(place.key, *name)) {
                            Some(Opened::File(file)) => files.push(file),
                            Some(Opened::Gone) if current => {}
                            _ => later = true,
                        }
                    }
                    match values(&files, &wanted) {
                        _ if files.len() < names.len() => Found::CantTell { later },
                        Found::NotListed if judged.lost => Found::CantTell { later: false },
                        found => found,
                    }
                }
                (Moved::NoHistory, _) => Found::NoHistory,
                (Moved::NotListed, _) => Found::NotListed,
                (Moved::CantTell { later }, _) => Found::CantTell { later: *later },
                (Moved::Listed(_), None) => Found::CantTell { later: true },
            };
            // That it is in no file has to hold now too: it may have moved while the files were
            // read.
            let stands = match said {
                Found::Values(_) | Found::CantTell { .. } => true,
                Found::NoHistory | Found::NotListed => {
                    index.judge(place.as_ref(), &wanted.key, wanted.dated_ms)? == judged
                }
            };
            found.push(if stands {
                said
            } else {
                Found::CantTell { later: true }
            });
        }
        Ok(found)
    }

    /// The history file the Homeserver gave for `name`.
    pub(super) fn open_history_file(
        &self,
        place: &Place,
        name: &[u8; 32],
        bytes: Option<&[u8]>,
    ) -> Opened<HistoryFile> {
        self.open_stored(place, StoredKind::File, name, bytes, HistoryFile::read)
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
        Found::CantTell { later: false }
    } else {
        Found::Values(records.iter().map(|r| r.value().to_vec()).collect())
    }
}
