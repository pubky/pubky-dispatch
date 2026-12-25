//! Looking records up in the history files: which files on the device, reading them without the
//! app, and what they say.

use std::collections::BTreeMap;

use pubky_dispatch_core::history::{HistoryFile, StoredKind, stored_name};
use pubky_dispatch_core::ident::Policy;

use super::super::{App, AppError, AppState};
use super::files::{FileRead, Opened, current, read_all};
use super::index::{Judge, Judged};
use super::run::is_refusal;
use super::{HistoryHomeserver, Moved, Place};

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
    asked: Vec<Asked>,
    /// The files, each once, with the history each belongs to.
    files: Vec<(Place, [u8; 32])>,
}

/// A record to look up, and what the index on the device says of it.
#[derive(Clone)]
struct Asked {
    wanted: Wanted,
    place: Option<Place>,
    judged: Judged,
    /// The files that may have it, by their places in [`LookUp::files`].
    files: Vec<usize>,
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
    /// This call asks nobody. **After a read ahead of the feed** showed that the record isn't at
    /// the Dispatch, the history record the app holds may be from before the move, so the record
    /// can't be told. Go through a [`HistoryRun::index_of`] the wanted records first, which reads
    /// the history record then, and the index where the device hasn't all of it.
    ///
    /// [`HistoryRun::index_of`]: super::HistoryRun::index_of
    ///
    /// # Errors
    ///
    /// As [`App::moved`].
    pub async fn look_up(&self, wanted: &[Wanted]) -> Result<LookUp, AppError> {
        let state = self.history_state().await?;
        let view = self.history_view_of(&state);
        let mut index = Judge::new(&view);
        let mut places = BTreeMap::new();
        let mut files = Vec::new();
        let mut asked = Vec::with_capacity(wanted.len());
        for wanted in wanted {
            let (collection, key) = (&wanted.collection, &wanted.key);
            let place = Place::of(&self.protocols, &state, collection, &wanted.policy)?;
            let judged = index.judge(place.as_ref(), collection, key, wanted.dated_ms)?;
            let mut own = Vec::new();
            if let (Moved::Listed(names), Some(place)) = (&judged.moved, &place) {
                for name in names {
                    own.push(*places.entry((place.key, *name)).or_insert_with(|| {
                        files.push((place.clone(), *name));
                        files.len().saturating_sub(1)
                    }));
                }
            }
            asked.push(Asked {
                wanted: wanted.clone(),
                place,
                judged,
                files: own,
            });
        }
        Ok(LookUp {
            identity: state.meta.identity,
            asked,
            files,
        })
    }

    /// What the files say of each wanted record, in the order they were asked for. Where the index
    /// on the device doesn't say of a record what it said at [`App::look_up`], it is
    /// [`Found::CantTell`]: look it up again.
    ///
    /// # Errors
    ///
    /// As [`App::moved`].
    pub async fn finish_look_up(&self, read: LookUpRead) -> Result<Vec<Found>, AppError> {
        let state = self.history_state().await?;
        let LookUpRead {
            look_up,
            files,
            current,
        } = read;
        let view = self.history_view_of(&state);
        let mut index = Judge::new(&view);
        // What the Homeserver didn't answer for is `None`.
        let opened: Vec<_> = look_up
            .files
            .iter()
            .zip(files)
            .map(|((place, name), read)| match read {
                Ok(bytes) => Some(state.open_history_file(place, name, bytes.as_deref())),
                Err(error) => is_refusal(&error).then_some(Opened::Gone),
            })
            .collect();
        let mut found = Vec::with_capacity(look_up.asked.len());
        for asked in look_up.asked {
            let Asked {
                wanted,
                place,
                judged,
                files,
            } = asked;
            let (collection, key) = (&wanted.collection, &wanted.key);
            // It may have moved while the files were read, or moved again.
            let now = index.judge(place.as_ref(), collection, key, wanted.dated_ms)?;
            if now != judged {
                let later = !matches!(now.moved, Moved::CantTell { later: false });
                found.push(Found::CantTell { later });
                continue;
            }
            found.push(match judged.moved {
                Moved::NoHistory => Found::NoHistory,
                Moved::NotListed => Found::NotListed,
                Moved::CantTell { later } => Found::CantTell { later },
                Moved::Listed(_) => {
                    let mut came = Vec::with_capacity(files.len());
                    // Without one of its files the record can't be told, whatever comes of the others.
                    let mut lost = false;
                    for at in &files {
                        match opened.get(*at) {
                            Some(Some(Opened::File(file))) => came.push(file),
                            Some(Some(Opened::Gone)) if current => lost = true,
                            _ => {}
                        }
                    }
                    match values(&came, &wanted) {
                        _ if came.len() < files.len() => Found::CantTell { later: !lost },
                        Found::NotListed if judged.lost => Found::CantTell { later: false },
                        said => said,
                    }
                }
            });
        }
        Ok(found)
    }
}

impl AppState {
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
