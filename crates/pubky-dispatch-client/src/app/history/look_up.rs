//! Looking records up in the history files: which files, from the device alone, reading those the
//! device has nothing of without the app, and what they say.

use std::collections::BTreeMap;

use pubky_dispatch_core::history::{HistoryFile, StoredKind, stored_name};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::keys::ScopeKeys;

use super::super::{App, AppError};
use super::filed::kept_value;
use super::files::{FileRead, Opened, current, open_stored, read_all};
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
        plan_look_up(
            self.state.meta.identity,
            wanted,
            |collection, policy| self.place_of(collection, policy),
            |place, collection, key, dated_ms| index.judge(place, collection, key, dated_ms),
            |place, collection, key, name| {
                let id = view.collection_id(collection);
                kept_value(&view, place, &id, key, name)
            },
        )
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
        let view = self.history_view();
        let mut index = Judge::new(&view);
        resolve_look_up(
            &self.state.meta.identity,
            &self.state.scope_keys,
            read,
            |place, collection, key, dated_ms| index.judge(place, collection, key, dated_ms),
        )
    }
}

/// Prepare a [`LookUp`] from explicit narrow inputs without borrowing [`App`] or `AppState`.
fn plan_look_up(
    identity: [u8; 32],
    wanted: &[Wanted],
    mut place_of: impl FnMut(&str, &Policy) -> Result<Option<Place>, AppError>,
    mut judge: impl FnMut(Option<&Place>, &str, &[u8; 32], u64) -> Result<Judged, AppError>,
    mut kept_value: impl FnMut(&Place, &str, &[u8; 32], &[u8; 32]) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<LookUp, AppError> {
    let mut places = BTreeMap::new();
    let mut files = Vec::new();
    let mut asked = Vec::with_capacity(wanted.len());
    for wanted in wanted {
        let (collection, key) = (&wanted.collection, &wanted.key);
        let place = place_of(collection, &wanted.policy)?;
        let judged = judge(place.as_ref(), collection, key, wanted.dated_ms)?;
        let mut own = Vec::new();
        if let (Moved::Listed(names), Some(place)) = (&judged.moved, &place) {
            for name in names {
                let kept = kept_value(place, collection, key, name)?;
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
        identity,
        asked,
        files,
    })
}

/// Resolve a completed [`LookUpRead`] from explicit identity, scope keys, and current-index
/// judgment without borrowing [`App`] or `AppState`.
fn resolve_look_up(
    identity: &[u8; 32],
    scope_keys: &ScopeKeys,
    read: LookUpRead,
    mut judge: impl FnMut(Option<&Place>, &str, &[u8; 32], u64) -> Result<Judged, AppError>,
) -> Result<Vec<Found>, AppError> {
    let LookUpRead {
        look_up,
        files,
        current,
    } = read;
    let is_own = look_up.identity == *identity;
    // What the Homeserver didn't answer for is `None`.
    let opened: Vec<_> = look_up
        .files
        .iter()
        .zip(files)
        .map(|((place, name), read)| match read {
            Ok(bytes) => Some(open_stored(
                place,
                identity,
                scope_keys,
                StoredKind::File,
                name,
                bytes.as_deref(),
                HistoryFile::read,
            )),
            Err(error) => is_refusal(&error).then_some(Opened::Gone),
        })
        .collect();
    let mut found = Vec::with_capacity(look_up.asked.len());
    for asked in look_up.asked {
        // It may have moved while the files were read, or moved again.
        let now = judge(
            asked.place.as_ref(),
            &asked.wanted.collection,
            &asked.wanted.key,
            asked.wanted.dated_ms,
        )?;
        found.push(resolve_found(asked, &now, is_own, &opened, current));
    }
    Ok(found)
}

/// Pure resolution of one wanted record from its pre-read and post-read judgments and opened
/// history files. Zero dependency on [`App`], `AppState`, or storage.
fn resolve_found(
    asked: Asked,
    now: &Judged,
    is_own: bool,
    opened: &[Option<Opened<HistoryFile>>],
    current: bool,
) -> Found {
    let Asked {
        wanted,
        place: _,
        judged,
        files,
    } = asked;
    let (collection, key) = (&wanted.collection, &wanted.key);
    if *now != judged || !is_own {
        let later = !matches!(now.moved, Moved::CantTell { later: false });
        return Found::CantTell {
            later,
            values: Vec::new(),
        };
    }
    match judged.moved {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::history::files::Closed;

    fn asked_for(key: [u8; 32], judged: Judged, files: Vec<Listed>) -> Asked {
        Asked {
            wanted: Wanted {
                collection: "sample.items".into(),
                policy: Policy::new("sample-a", &["sample-a"]),
                key,
                dated_ms: 1_000,
            },
            place: None,
            judged,
            files,
        }
    }

    fn file_with(collection: &str, key: [u8; 32], value: &[u8]) -> HistoryFile {
        let mut file = HistoryFile::default();
        file.add(collection, key, value).unwrap();
        file
    }

    #[test]
    fn test_resolve_found_covers_kept_remote_changed_identity_missing_refused_and_lost() {
        let key = [0x11; 32];
        let listed = Judged {
            moved: Moved::Listed(vec![[1; 32], [2; 32]]),
            lost: false,
        };
        let remote = file_with("sample.items", key, br#"{"n":2}"#);
        let opened = vec![Some(Opened::File(remote))];

        // Kept + remote values preserve index order.
        let ok = resolve_found(
            asked_for(
                key,
                listed.clone(),
                vec![Listed::Kept(br#"{"n":1}"#.to_vec()), Listed::Read(0)],
            ),
            &listed,
            true,
            &opened,
            true,
        );
        assert_eq!(
            ok,
            Found::Values(vec![br#"{"n":1}"#.to_vec(), br#"{"n":2}"#.to_vec()])
        );

        // Foreign identity forces `CantTell` without values.
        let foreign = resolve_found(
            asked_for(key, listed.clone(), vec![Listed::Read(0)]),
            &listed,
            false,
            &opened,
            true,
        );
        assert_eq!(
            foreign,
            Found::CantTell {
                later: true,
                values: Vec::new(),
            }
        );

        // Index judgment changing between `look_up` and `finish_look_up` fails closed.
        let now_lost = Judged {
            moved: Moved::CantTell { later: false },
            lost: false,
        };
        let shifted = resolve_found(
            asked_for(key, listed.clone(), vec![Listed::Read(0)]),
            &now_lost,
            true,
            &opened,
            true,
        );
        assert_eq!(
            shifted,
            Found::CantTell {
                later: false,
                values: Vec::new(),
            }
        );

        // Gone at current Homeserver sets `later: false` while preserving partial kept values;
        // transient failure (`None`) or closed key keeps `later: true`.
        let gone_opened: Vec<Option<Opened<HistoryFile>>> = vec![Some(Opened::Gone)];
        let gone_current = resolve_found(
            asked_for(
                key,
                listed.clone(),
                vec![Listed::Kept(br#"{"n":1}"#.to_vec()), Listed::Read(0)],
            ),
            &listed,
            true,
            &gone_opened,
            true,
        );
        assert_eq!(
            gone_current,
            Found::CantTell {
                later: false,
                values: vec![br#"{"n":1}"#.to_vec()],
            }
        );
        let gone_not_current = resolve_found(
            asked_for(key, listed.clone(), vec![Listed::Read(0)]),
            &listed,
            true,
            &gone_opened,
            false,
        );
        assert_eq!(
            gone_not_current,
            Found::CantTell {
                later: true,
                values: Vec::new(),
            }
        );
        let closed_opened: Vec<Option<Opened<HistoryFile>>> =
            vec![Some(Opened::Closed(Closed::Key(4)))];
        let closed = resolve_found(
            asked_for(key, listed.clone(), vec![Listed::Read(0)]),
            &listed,
            true,
            &closed_opened,
            true,
        );
        assert_eq!(
            closed,
            Found::CantTell {
                later: true,
                values: Vec::new(),
            }
        );

        // Mismatched collection in a listed history file marks lookup unsound.
        let wrong_coll = vec![Some(Opened::File(file_with("other.items", key, b"{}")))];
        let unsound = resolve_found(
            asked_for(key, listed.clone(), vec![Listed::Read(0)]),
            &listed,
            true,
            &wrong_coll,
            true,
        );
        assert_eq!(
            unsound,
            Found::CantTell {
                later: false,
                values: Vec::new(),
            }
        );

        // Listed file lacking the key: `NotListed` when index is whole, `CantTell { later: false }`
        // when a lost index part may have listed it.
        let other_key_file = vec![Some(Opened::File(file_with(
            "sample.items",
            [0x22; 32],
            b"{}",
        )))];
        assert_eq!(
            resolve_found(
                asked_for(key, listed.clone(), vec![Listed::Read(0)]),
                &listed,
                true,
                &other_key_file,
                true,
            ),
            Found::NotListed
        );
        let listed_with_lost = Judged {
            lost: true,
            ..listed
        };
        assert_eq!(
            resolve_found(
                asked_for(key, listed_with_lost.clone(), vec![Listed::Read(0)]),
                &listed_with_lost,
                true,
                &other_key_file,
                true,
            ),
            Found::CantTell {
                later: false,
                values: Vec::new(),
            }
        );
    }

    fn test_place(key_byte: u8) -> Place {
        use super::super::super::{Collection, RecordTarget};
        let policy = Policy::new("sample-a", &["sample-a"]).permanent(None);
        Place {
            target: RecordTarget::new(Collection::new("sample.history", policy), b"h"),
            key: [key_byte; 32],
            folder: "/priv/sample/history/".into(),
        }
    }

    fn test_wanted(key: [u8; 32]) -> Wanted {
        Wanted {
            collection: "sample.items".into(),
            policy: Policy::new("sample-a", &["sample-a"]),
            key,
            dated_ms: 1_000,
        }
    }

    fn test_keys(epochs: &[u64]) -> ScopeKeys {
        use pubky_dispatch_core::keys::ScopeKey;
        ScopeKeys {
            keys: epochs
                .iter()
                .map(|&data_epoch| ScopeKey {
                    data_epoch,
                    scope: "sample-a".into(),
                    key: [0x22; 32],
                })
                .collect(),
        }
    }

    #[test]
    fn test_plan_look_up_deduplicates_remote_files_and_propagates_errors_without_app() {
        use super::super::super::Refusal;
        use crate::error::StoreError;

        let identity = [0x11; 32];
        let place = test_place(0x33);
        let k1 = [0xA1; 32];
        let k2 = [0xA2; 32];
        let f_kept = [0x01; 32];
        let f_shared = [0x02; 32];
        let wanted = vec![test_wanted(k1), test_wanted(k2)];

        let plan = plan_look_up(
            identity,
            &wanted,
            |_, _| Ok(Some(place.clone())),
            |_, _, key, _| {
                let names = if *key == k1 {
                    vec![f_kept, f_shared]
                } else {
                    vec![f_shared]
                };
                Ok(Judged {
                    moved: Moved::Listed(names),
                    lost: false,
                })
            },
            |_, _, _, name| {
                if *name == f_kept {
                    Ok(Some(br#"{"v":1}"#.to_vec()))
                } else {
                    Ok(None)
                }
            },
        )
        .unwrap();
        assert_eq!(plan.identity, identity);
        assert!(!plan.is_local());
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].1, f_shared);
        assert_eq!(plan.asked.len(), 2);

        // Local-only lookup when all listed files are kept locally.
        let local = plan_look_up(
            identity,
            &[test_wanted(k1)],
            |_, _| Ok(Some(place.clone())),
            |_, _, _, _| {
                Ok(Judged {
                    moved: Moved::Listed(vec![f_kept]),
                    lost: false,
                })
            },
            |_, _, _, _| Ok(Some(br#"{"v":1}"#.to_vec())),
        )
        .unwrap();
        assert!(local.is_local());

        // Error propagation from place_of, judge, and kept_value.
        let place_err = plan_look_up(
            identity,
            &[test_wanted(k1)],
            |_, _| Err(Refusal::Usage("bad history".into()).into()),
            |_, _, _, _| unreachable!(),
            |_, _, _, _| unreachable!(),
        );
        assert!(matches!(
            place_err,
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        let judge_err = plan_look_up(
            identity,
            &[test_wanted(k1)],
            |_, _| Ok(Some(place.clone())),
            |_, _, _, _| Err(AppError::Store(StoreError::Corrupt)),
            |_, _, _, _| unreachable!(),
        );
        assert!(matches!(
            judge_err,
            Err(AppError::Store(StoreError::Corrupt))
        ));

        let kept_err = plan_look_up(
            identity,
            &[test_wanted(k1)],
            |_, _| Ok(Some(place.clone())),
            |_, _, _, _| {
                Ok(Judged {
                    moved: Moved::Listed(vec![f_shared]),
                    lost: false,
                })
            },
            |_, _, _, _| Err(AppError::Store(StoreError::Corrupt)),
        );
        assert!(matches!(
            kept_err,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }

    #[test]
    fn test_resolve_look_up_opens_sealed_files_and_handles_errors_without_app() {
        use crate::error::{StoreError, TransportError};

        let identity = [0x11; 32];
        let place = test_place(0x33);
        let key = [0xA1; 32];
        let keys = test_keys(&[1]);
        let file = file_with("sample.items", key, br#"{"n":2}"#);
        let sealed = place
            .binding(&identity)
            .seal(StoredKind::File, &keys, 1, &file.to_json().unwrap())
            .unwrap();
        let file_name = stored_name(&sealed.bytes);
        let judged = Judged {
            moved: Moved::Listed(vec![file_name]),
            lost: false,
        };
        let plan = plan_look_up(
            identity,
            &[test_wanted(key)],
            |_, _| Ok(Some(place.clone())),
            |_, _, _, _| Ok(judged.clone()),
            |_, _, _, _| Ok(None),
        )
        .unwrap();

        // Happy path: sealed remote file opens with matching identity + scope keys.
        let found = resolve_look_up(
            &identity,
            &keys,
            LookUpRead {
                look_up: plan.clone(),
                files: vec![Ok(Some(sealed.bytes.clone()))],
                current: true,
            },
            |_, _, _, _| Ok(judged.clone()),
        )
        .unwrap();
        assert_eq!(found, vec![Found::Values(vec![br#"{"n":2}"#.to_vec()])]);

        // Missing scope key yields retryable CantTell { later: true }.
        let closed = resolve_look_up(
            &identity,
            &test_keys(&[]),
            LookUpRead {
                look_up: plan.clone(),
                files: vec![Ok(Some(sealed.bytes.clone()))],
                current: true,
            },
            |_, _, _, _| Ok(judged.clone()),
        )
        .unwrap();
        assert_eq!(
            closed,
            vec![Found::CantTell {
                later: true,
                values: Vec::new(),
            }]
        );

        // Foreign identity fails closed without returning values.
        let foreign = resolve_look_up(
            &[0x99; 32],
            &keys,
            LookUpRead {
                look_up: plan.clone(),
                files: vec![Ok(Some(sealed.bytes))],
                current: true,
            },
            |_, _, _, _| Ok(judged.clone()),
        )
        .unwrap();
        assert_eq!(
            foreign,
            vec![Found::CantTell {
                later: true,
                values: Vec::new(),
            }]
        );

        // Homeserver refusal at current Homeserver sets later: false; transient error keeps true.
        let refused = resolve_look_up(
            &identity,
            &keys,
            LookUpRead {
                look_up: plan.clone(),
                files: vec![Err(TransportError::Refused("forbidden".into()))],
                current: true,
            },
            |_, _, _, _| Ok(judged.clone()),
        )
        .unwrap();
        assert_eq!(
            refused,
            vec![Found::CantTell {
                later: false,
                values: Vec::new(),
            }]
        );
        let transient = resolve_look_up(
            &identity,
            &keys,
            LookUpRead {
                look_up: plan.clone(),
                files: vec![Err(TransportError::Other("timeout".into()))],
                current: true,
            },
            |_, _, _, _| Ok(judged.clone()),
        )
        .unwrap();
        assert_eq!(
            transient,
            vec![Found::CantTell {
                later: true,
                values: Vec::new(),
            }]
        );

        // Re-judge error propagates cleanly.
        let rejudge_err = resolve_look_up(
            &identity,
            &keys,
            LookUpRead {
                look_up: plan,
                files: vec![Ok(None)],
                current: true,
            },
            |_, _, _, _| Err(AppError::Store(StoreError::Corrupt)),
        );
        assert!(matches!(
            rejudge_err,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }
}
