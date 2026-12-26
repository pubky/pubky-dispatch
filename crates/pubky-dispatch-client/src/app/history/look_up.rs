//! Looking records up in the history files: which files, from the device alone, reading those the
//! device has nothing of without the app, and what they say.

use std::collections::BTreeMap;

use pubky_dispatch_core::history::{HistoryFile, StoredKind, stored_name};
use pubky_dispatch_core::ident::Policy;

use super::super::{App, AppError};
use super::filed::kept_value;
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
    /// As [`Moved::CantTell`], or a file that may have the record can't be read. Another file may
    /// have given a value all the same.
    CantTell {
        /// As for [`Moved::CantTell`]: `true` where the Homeserver didn't answer for such a file,
        /// or the app can't read it yet, `false` where it is lost there or refused to this app.
        later: bool,
        /// The record's value in each file that has it and could be read, as for
        /// [`Found::Values`], often none. They aren't all there is: one can show that something
        /// happened to the record, and never that something didn't, which the file that is
        /// missing may say.
        values: Vec<Vec<u8>>,
    },
}

impl std::fmt::Debug for Found {
    // A value is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Values(values) => write!(f, "Values({})", values.len()),
            Self::NotListed => f.write_str("NotListed"),
            Self::NoHistory => f.write_str("NoHistory"),
            Self::CantTell { later, values } => {
                write!(f, "CantTell(later: {later}, values: {})", values.len())
            }
        }
    }
}

/// The history files to read for some records ([`LookUp::read`]).
#[derive(Clone)]
pub struct LookUp {
    identity: [u8; 32],
    asked: Vec<Asked>,
    /// The files to read, each once, with the history each belongs to.
    files: Vec<(Place, [u8; 32])>,
}

/// A record to look up, and what the index on the device says of it.
#[derive(Clone)]
struct Asked {
    wanted: Wanted,
    place: Option<Place>,
    judged: Judged,
    /// The files that may have it, in the index's order.
    files: Vec<Listed>,
}

/// A file that may have a record.
#[derive(Clone)]
enum Listed {
    /// The device has this value of it.
    Kept(Vec<u8>),
    /// The file at this place in [`LookUp::files`] is to be read.
    Read(usize),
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
    /// each record, and what the device keeps of them ([`App::filed_records`]). Then read the others
    /// ([`LookUp::read`]), and give what came of it to [`App::finish_look_up`].
    ///
    /// This call reads nothing. **After a read ahead of the feed** showed that the record isn't at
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
        self.require_loaded()?;
        let view = self.history_view();
        let mut index = Judge::new(&view);
        let mut places = BTreeMap::new();
        let mut files = Vec::new();
        let mut asked = Vec::with_capacity(wanted.len());
        for wanted in wanted {
            let (collection, key) = (&wanted.collection, &wanted.key);
            let place = self.place_of(collection, &wanted.policy)?;
            let judged = index.judge(place.as_ref(), collection, key, wanted.dated_ms)?;
            let mut own = Vec::new();
            if let (Moved::Listed(names), Some(place)) = (&judged.moved, &place) {
                let id = self.collection_id(collection);
                for name in names {
                    let kept = kept_value(&view, place, &id, key, name)?;
                    own.push(kept.map_or_else(
                        || {
                            Listed::Read(*places.entry((place.key, *name)).or_insert_with(|| {
                                files.push((place.clone(), *name));
                                files.len().saturating_sub(1)
                            }))
                        },
                        Listed::Kept,
                    ));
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
            identity: self.state.meta.identity,
            asked,
            files,
        })
    }

    /// What the files say of each wanted record, in the order they were asked for. Where the index
    /// on the device doesn't say of a record what it said at [`App::look_up`], or that was another
    /// identity's app, it is [`Found::CantTell`] without a value: look it up again.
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
        let is_own = look_up.identity == self.state.meta.identity;
        let view = self.history_view();
        let mut index = Judge::new(&view);
        // What the Homeserver didn't answer for is `None`.
        let opened: Vec<_> = look_up
            .files
            .iter()
            .zip(files)
            .map(|((place, name), read)| match read {
                Ok(bytes) => Some(self.open_history_file(place, name, bytes.as_deref())),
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
            if now != judged || !is_own {
                let later = !matches!(now.moved, Moved::CantTell { later: false });
                let values = Vec::new();
                found.push(Found::CantTell { later, values });
                continue;
            }
            found.push(match judged.moved {
                Moved::NoHistory => Found::NoHistory,
                Moved::NotListed => Found::NotListed,
                Moved::CantTell { later } => Found::CantTell {
                    later,
                    values: Vec::new(),
                },
                Moved::Listed(_) => {
                    let mut values = Vec::with_capacity(files.len());
                    // Without one of its files the record can't be told, whatever the others say.
                    let (mut is_missing, mut lost, mut is_sound) = (false, false, true);
                    for file in files {
                        let file = match file {
                            Listed::Kept(value) => {
                                values.push(value);
                                continue;
                            }
                            Listed::Read(at) => opened.get(at),
                        };
                        let Some(Some(Opened::File(file))) = file else {
                            is_missing = true;
                            lost |= current && matches!(file, Some(Some(Opened::Gone)));
                            continue;
                        };
                        // An index entry has only the first bytes of each key, so a file can turn
                        // out not to have the record. A key belongs to one collection, so an app
                        // of the protocol writes no file with another's there.
                        if let Some(record) = file.record(key) {
                            if record.collection == *collection {
                                values.push(record.value().to_vec());
                            } else {
                                is_sound = false;
                            }
                        }
                    }
                    if is_missing || !is_sound || values.is_empty() && judged.lost {
                        let later = is_missing && !lost;
                        Found::CantTell { later, values }
                    } else if values.is_empty() {
                        Found::NotListed
                    } else {
                        Found::Values(values)
                    }
                }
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
