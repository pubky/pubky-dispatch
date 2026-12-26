//! What the device keeps of the history files it opened (Dispatch spec 8.2, 10.4): the value each
//! has of a record, so that a protocol can show what moved without the Homeserver.
//!
//! The rows of a file are written in one commit, and before the app gives up anything it holds of
//! a record in it, its own delete of one that it moves included. So nothing that moved is ever
//! missing from the device meanwhile. A file never changes, and neither do its rows.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::history::{HistoryFile, key_prefix};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::ops::RecordVersion;
use serde::{Deserialize, Serialize};

use super::super::records::{Collection, PolicyFamily, store_corrupt};
use super::super::state::decode;
use super::super::{App, AppError, ReceiveContext};
use super::Place;
use super::files::{Opened, Unusable};
use super::index::{
    KeptIndex, Standing, covers, is_fed, last_index, row_name, row_names, standing,
};
use super::look_up::Wanted;
use super::run::{FilesFor, Reads, Work};

/// `histr/<collection ID>/<key>/<file>`: what this history file has of the record at this key.
pub(super) const VALUE_PREFIX: &str = "histr/";
/// `histf/<K>/<file>`: how much the device has of what this file has ([`FileRow`]).
pub(super) const FILE_PREFIX: &str = "histf/";

/// `histr/<collection ID>/<key>/<file>`.
#[derive(Serialize, Deserialize)]
struct ValueRow {
    /// The key of the history record.
    #[serde(with = "serde_b64")]
    history: [u8; 32],
    /// The read scope of that history.
    scope: String,
    /// The value's JSON.
    value: String,
}

/// `histf/<K>/<file>`, of a file that the device has rows of.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub(in crate::app) struct FileRow {
    /// Whether it has those of each record. It may lack some after a restore in place that had to
    /// delete a damaged one.
    whole: bool,
    /// Whether the file was missing at the Homeserver, and others there have each value that the
    /// device has of it. Each of those has a row of its own, should it go missing too.
    again: bool,
}

/// What a history file has of a record, as the device keeps it ([`App::filed_records`]).
#[derive(Clone, PartialEq, Eq)]
pub struct FiledCopy {
    /// The record's key.
    pub key: [u8; 32],
    /// The policy that the record's collection has at the read scope of the history. The file
    /// doesn't say which one the record had.
    pub policy: Policy,
    /// The name of the history file.
    pub file: [u8; 32],
    /// The JSON the record had at the Dispatch, byte for byte. Nobody has checked it since the app
    /// that moved it: check it as one of a live record, that it belongs at the key included.
    pub value: Vec<u8>,
}

impl std::fmt::Debug for FiledCopy {
    // A value is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FiledCopy({}, {})", b64(&self.key), self.value.len())
    }
}

/// Where the rows of the collection `id` are.
fn values_prefix(id: &[u8; 32]) -> String {
    format!("{VALUE_PREFIX}{}/", b64(id))
}

fn value_key(id: &[u8; 32], key: &[u8; 32], file: &[u8; 32]) -> String {
    format!("{}{}/{}", values_prefix(id), b64(key), b64(file))
}

fn files_prefix(place: &Place) -> String {
    format!("{FILE_PREFIX}{}/", b64(&place.key))
}

fn file_key(place: &Place, file: &[u8; 32]) -> String {
    format!("{}{}", files_prefix(place), b64(file))
}

/// Whether `value` reads as the row `histr/<collection ID>/<key>/<file>` it is under, `rest` being
/// its key after the prefix.
pub(super) fn is_value_row(rest: &str, value: &[u8]) -> bool {
    let (id, names) = rest.split_once('/').unwrap_or_default();
    let is_named = unb64_array::<32>(id).is_ok() && row_names(names).is_some();
    is_named && decode::<ValueRow>(value).is_ok()
}

/// Whether `value` reads as the row `histf/<K>/<file>` it is under, `rest` being its key after the
/// prefix.
pub(super) fn is_file_row(rest: &str, value: &[u8]) -> bool {
    row_names(rest).is_some() && decode::<FileRow>(value).is_ok()
}

/// What the device has of the record at `key` of the collection `id` in the history file `file` of
/// `place`, `None` where it has no such row: it may not have opened that file.
pub(super) fn kept_value(
    cx: &ReceiveContext<'_>,
    place: &Place,
    id: &[u8; 32],
    key: &[u8; 32],
    file: &[u8; 32],
) -> Result<Option<Vec<u8>>, AppError> {
    let row = cx.committed::<ValueRow>(&value_key(id, key, file))?;
    let row = row.filter(|row| row.history == place.key);
    Ok(row.map(|row| row.value.into_bytes()))
}

/// The files of `place` that the device has rows of, by their names.
fn file_rows(
    cx: &ReceiveContext<'_>,
    place: &Place,
) -> Result<BTreeMap<[u8; 32], FileRow>, AppError> {
    let rows = cx.committed_under(&files_prefix(place))?.into_iter();
    rows.map(|(rest, value)| Ok((row_name(&rest)?, decode(&value)?)))
        .collect()
}

/// The names of the files of `place` that the device has all of.
fn kept_files(cx: &ReceiveContext<'_>, place: &Place) -> Result<BTreeSet<[u8; 32]>, AppError> {
    let rows = file_rows(cx, place)?.into_iter();
    let whole = rows.filter_map(|(name, row)| row.whole.then_some(name));
    Ok(whole.collect())
}

impl App {
    /// The values that history files have of the records of `collection`, from the device alone: of
    /// each record that moved, one for each file that has it, as one that came back and moved again
    /// is in several. A record can be at the Dispatch too.
    ///
    /// They are there to show what moved. Whether a record is at the Dispatch, or whether one was
    /// ever written, is for [`App::shared_record`] and [`App::moved`] to say.
    /// [`App::filed_left`] says whether the device lacks any. Both answer after a failed save too: a
    /// list doesn't go away for it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn filed_records(&self, collection: &str) -> Result<Vec<FiledCopy>, AppError> {
        self.filed_under(collection, "").await
    }

    /// As [`App::filed_records`], for the record at `key` alone.
    ///
    /// # Errors
    ///
    /// As [`App::filed_records`].
    pub async fn filed_record(
        &self,
        collection: &str,
        key: &[u8; 32],
    ) -> Result<Vec<FiledCopy>, AppError> {
        self.filed_under(collection, &b64(key)).await
    }

    /// How many records the device may lack in [`App::filed_records`]: those the index lists in a
    /// file the device has nothing of, but for the ones whose keys are in `here`, of which the
    /// caller has a value, as from [`App::records_of`] and [`App::filed_records`]. A run of
    /// [`HistoryRun::moving`] reads those files. The index doesn't say which collection a record is
    /// of, so those of the others with the same history count too. It covers what the app knows
    /// from its last complete read of the feed: a record that another app wrote and moved since
    /// counts after the next one.
    ///
    /// Until the device has read the current index, the last one it had counts, with the records it
    /// knows only as deleted: it keeps a copy of any other that moved since. After a provider loss
    /// or an older restore it may not know of all of them. It is one at least where the device has
    /// had no index, as a new one or after the first move, and where the app can't go by the
    /// history record.
    ///
    /// [`HistoryRun::moving`]: super::HistoryRun::moving
    ///
    /// # Errors
    ///
    /// A store failure, or [`super::super::Refusal::Usage`] for a history the protocol can't have.
    pub async fn filed_left(
        &self,
        collection: &str,
        here: &BTreeSet<[u8; 32]>,
    ) -> Result<usize, AppError> {
        let here: BTreeSet<_> = here.iter().map(key_prefix).collect();
        let mut left = 0_usize;
        for place in self.histories_of(collection).await? {
            let (standing, _) = standing(&self.history_view(), &place)?;
            let mut deleted = Vec::new();
            let last = match standing {
                Standing::None | Standing::Left => continue,
                Standing::Whole(index) => Some(index),
                Standing::Behind(_) => {
                    deleted = self.only_deleted(&place).await?;
                    last_index(&self.history_view(), &place)?
                }
                _ => None,
            };
            let missing = match last {
                Some(index) => {
                    let kept = kept_files(&self.history_view(), &place)?;
                    let mut lacking = index.listed_beside(&kept);
                    lacking.extend(deleted.iter().map(key_prefix));
                    lacking.difference(&here).count()
                }
                None => 1,
            };
            left = left.saturating_add(missing);
        }
        Ok(left)
    }

    /// The keys of those of `wanted` that the device has everything of that history files hold: what
    /// [`App::filed_records`] doesn't show of such a record hadn't happened to it when it moved
    /// last. A record that no file lists is never one of them.
    ///
    /// Until the device has read the current index, the last one it had counts for a record of which
    /// it holds nothing, where the feed brought the history record: of one that came back and moved
    /// again it then has a copy or the delete. None is among them after a provider loss until the
    /// indexes are joined, nor where the app can't go by the history record, nor where a lost part
    /// of the index may have listed the record too, by [`Wanted::dated_ms`], nor after a failed
    /// save until the next [`App::receive`].
    ///
    /// # Errors
    ///
    /// A store failure, or [`super::super::Refusal::Usage`] for a history the protocol can't have.
    pub async fn filed_in_full(&self, wanted: &[Wanted]) -> Result<BTreeSet<[u8; 32]>, AppError> {
        let view = self.history_view();
        let mut histories = BTreeMap::new();
        let mut whole = BTreeSet::new();
        if self.save_needs_reload {
            return Ok(whole);
        }
        for one in wanted {
            let Some(place) = self.place_of(&one.collection, &one.policy)? else {
                continue;
            };
            let history = match histories.entry(place.key) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => {
                    let (standing, known) = standing(&view, &place)?;
                    let (index, is_current) = match standing {
                        Standing::Whole(index) => (Some(index), true),
                        Standing::Behind(_) => (last_index(&view, &place)?, false),
                        _ => (None, false),
                    };
                    new.insert(index.map(|index| (index, is_current, known)))
                }
            };
            let Some((index, is_current, known)) = history else {
                continue;
            };
            let files = index.files_of(&one.key);
            let id = self.collection_id(&one.collection);
            let mut has_all = !files.is_empty();
            for file in &files {
                has_all = has_all && kept_value(&view, &place, &id, &one.key, file)?.is_some();
            }
            if has_all
                && !index.root.may_have_listed(one.dated_ms)
                && (*is_current
                    || view.held(&one.key, None)?.is_none()
                        && is_fed(&view, &place, &one.collection)?)
                && covers(&view, *known, &one.collection, &one.key)?
            {
                whole.insert(one.key);
            }
        }
        Ok(whole)
    }

    /// [`App::filed_records`] whose keys begin with `head`, in base64url.
    async fn filed_under(&self, collection: &str, head: &str) -> Result<Vec<FiledCopy>, AppError> {
        let prefix = values_prefix(&self.collection_id(collection)) + head;
        let rows: Vec<(_, ValueRow)> = self.reader().scan(&prefix).await?;
        let mut members = BTreeMap::new();
        let mut copies = Vec::new();
        for (rest, row) in rows {
            let names = row_names(&format!("{head}{rest}"));
            let (key, file) = names.ok_or_else(store_corrupt)?;
            let member = match members.entry((row.history, row.scope)) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => {
                    let (history, scope) = new.key();
                    let member = self.member_of(collection, scope, history);
                    new.insert(member)
                }
            };
            // A file can name any collection, also one whose records this history never has.
            if let Some(member) = member {
                copies.push(FiledCopy {
                    key,
                    policy: member.policy.clone(),
                    file,
                    value: row.value.into_bytes(),
                });
            }
        }
        Ok(copies)
    }

    /// The registered collection `name` as its records at the read scope `scope` are, where they
    /// belong to the history whose record is at `history`.
    fn member_of(&self, name: &str, scope: &str, history: &[u8; 32]) -> Option<Collection> {
        let named = self.protocols.collections().into_iter();
        let named = named.filter(|collection| collection.name == name);
        let mut members = named.filter_map(|collection| collection.at_scope(scope));
        members.find(|member| {
            let place = self.place_of(&member.name, &member.policy);
            matches!(place, Ok(Some(place)) if place.key == *history)
        })
    }

    /// The histories of the records of `collection` that this app reads: of a family, those of the
    /// sub-scopes that a certificate of an own app or a history record names.
    async fn histories_of(&self, collection: &str) -> Result<Vec<Place>, AppError> {
        let named = self.protocols.collections().into_iter();
        let named: Vec<_> = named.filter(|member| member.name == collection).collect();
        let mut scopes = BTreeSet::new();
        if named.iter().any(|c| c.family == PolicyFamily::SubScopes) {
            scopes = self.own_scopes().await?;
            for histories in self.protocols.history_collections() {
                scopes.extend(self.read_scopes_of(&histories).await?);
            }
        }
        let mut places = BTreeMap::new();
        for collection in named {
            let members = scopes.iter().filter_map(|scope| collection.at_scope(scope));
            for member in members.chain([collection.clone()]) {
                if let Some(place) = self.place_of(&member.name, &member.policy)?
                    && self.state.cert.holds_scope(place.read_scope())
                {
                    places.insert(place.key, place);
                }
            }
        }
        Ok(places.into_values().collect())
    }

    /// Read the latest file of `index` that the device doesn't have all of. One that the Homeserver
    /// answered for and didn't give, or gave in a form the app can't read yet, waits as long as
    /// that lasts ([`Unusable::lasts`]).
    pub(super) fn next_file(
        &self,
        place: &Place,
        index: &KeptIndex,
    ) -> Result<Option<Work>, AppError> {
        let kept = kept_files(&self.history_view(), place)?;
        let withheld = &self.state.withheld_indexes.files;
        let next = index.latest_first().find(|file| {
            let answer = withheld.get(*file);
            !kept.contains(*file) && !answer.is_some_and(|a| a.lasts(&self.state, place))
        });
        Ok(next.map(|file| Work::Read(Reads::Files(FilesFor::Listed), vec![*file])))
    }

    /// The next history file that the device has rows of and that is missing among `there`, the
    /// names a listing gave: its name, with a file of each value of it that none there has, as the
    /// device's rows of those say, or `None` once they have them all. Another device may write
    /// the same again at once, which does no harm.
    pub(super) async fn next_lost(
        &self,
        place: &Place,
        index: &KeptIndex,
        there: &BTreeSet<[u8; 32]>,
    ) -> Result<Option<([u8; 32], Option<HistoryFile>)>, AppError> {
        let too_large = &self.state.compared_copies.too_large;
        for (name, row) in file_rows(&self.history_view(), place)? {
            let refused = too_large.get(&(name, RecordVersion::NONE));
            let is_refused = refused.is_some_and(|answer| answer.lasts(&self.state, place));
            let keys: Vec<_> = index.keys_in(&name).collect();
            // Without its entry in an index, nothing tells which values it has.
            if row.again || there.contains(&name) || is_refused || keys.is_empty() {
                continue;
            }
            let (mut file, mut are_there) = (HistoryFile::default(), true);
            for collection in self.collections_of(place) {
                for prefix in keys.iter().copied() {
                    let copies = self.filed_under(&collection, &b64(prefix)).await?;
                    for copy in copies.iter().filter(|copy| copy.file == name) {
                        let is_there = copies.iter().any(|other| {
                            let is_same = other.key == copy.key && other.value == copy.value;
                            let is_listed = index.lists(&other.file, &other.key);
                            is_same && is_listed && there.contains(&other.file)
                        });
                        if !is_there {
                            are_there = false;
                            file.add(&collection, copy.key, &copy.value)?;
                        }
                    }
                }
            }
            // One with a value that no file has room for stays as it is.
            if are_there || !file.records().is_empty() {
                return Ok(Some((name, (!are_there).then_some(file))));
            }
        }
        Ok(None)
    }

    /// Other files at the Homeserver have what the device has of `file`, which is missing there.
    pub(super) async fn note_again(
        &mut self,
        place: &Place,
        file: &[u8; 32],
    ) -> Result<(), AppError> {
        let key = file_key(place, file);
        let row: FileRow = self.reader().get(&key).await?.unwrap_or_default();
        let mut tx = self.tx()?;
        tx.put(&key, &FileRow { again: true, ..row })?;
        self.commit(tx).await
    }

    /// Keep what these files, read under `certificate`, have of each record, before the app gives
    /// up anything for them.
    pub(super) async fn keep_files(
        &mut self,
        place: &Place,
        certificate: [u8; 32],
        files: &BTreeMap<[u8; 32], Opened<HistoryFile>>,
    ) -> Result<(), AppError> {
        for (name, file) in files {
            let closed = match file {
                Opened::File(file) => {
                    self.keep_file(place, name, file).await?;
                    continue;
                }
                Opened::Closed(why) => Some(*why),
                Opened::Gone => None,
            };
            let withheld = &mut self.state.withheld_indexes.files;
            withheld.insert(*name, Unusable::new(certificate, closed));
        }
        Ok(())
    }

    /// Keep what the history file `name` of `place` has of each record, once. The same commit lets
    /// go what the app has seen of those it holds nothing of, as after a restore from a backup that
    /// is older than the move, where the index lists the file and that accounts for it.
    pub(super) async fn keep_file(
        &mut self,
        place: &Place,
        name: &[u8; 32],
        file: &HistoryFile,
    ) -> Result<(), AppError> {
        let done = file_key(place, name);
        let row: FileRow = self.reader().get(&done).await?.unwrap_or_default();
        if row.whole {
            return Ok(());
        }
        let mut tx = self.tx()?;
        let view = self.history_view();
        let (standing, known) = standing(&view, place)?;
        let mut members = BTreeMap::new();
        for record in file.records() {
            let (key, collection) = (record.key, record.collection.as_str());
            let value = std::str::from_utf8(record.value()).map_err(|_| store_corrupt())?;
            let row = ValueRow {
                history: place.key,
                scope: place.read_scope().to_owned(),
                value: value.to_owned(),
            };
            let (id, member) = members.entry(collection).or_insert_with(|| {
                let member = self.member_of(collection, place.read_scope(), &place.key);
                (self.collection_id(collection), member)
            });
            tx.put(&value_key(id, &key, name), &row)?;
            if let Some(member) = member
                && matches!(&standing, Standing::Whole(index) if index.lists(name, &key))
                && view.held(&key, None)?.is_none()
                && covers(&view, known, collection, &key)?
                && self.is_all_seen(&view, member, &key, record.value())?
            {
                self.let_seen_go(key, member, &mut tx)?;
            }
        }
        let row = FileRow {
            whole: true,
            again: false,
        };
        tx.put(&done, &row)?;
        self.commit(tx).await
    }
}
