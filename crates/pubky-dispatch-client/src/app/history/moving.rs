//! Moving finished records to a history file (Dispatch spec 10.4 "Moving records", "Left-over
//! files").
//!
//! A run writes one full file at a time: the file, its index page, the index root, all read back,
//! then in one batch the history record that names the root and the first deletes, then the other
//! deletes. Before the first of these writes the app notes the file's name, so that a later run
//! lists a file that no index came to name. No history file is ever removed: only roots and pages
//! are, once others took their place.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::history::{
    HistoryFile, HistoryPointer, ListedFile, Sealing, Stored, StoredKind,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{Condition, RecordVersion, check_record_version};
use serde::{Deserialize, Serialize};

use super::super::records::{Collection, record_mark, store_corrupt};
use super::super::state::decode;
use super::super::{
    App, AppError, CLOCK_TOLERANCE_MS, DAY_MS, OpBatch, ProviderLoss, RecordContent, SharedRecord,
    server_time_in,
};
use super::Place;
use super::files::{FileAccess, Opened, READS_AT_ONCE, Unusable};
use super::index::{FileKeys, KeptIndex, Rests, Standing, is_trusted, pointer, standing};
use super::join::{NewIndex, Plan};
use super::run::{At, FilesFor, Reads, Step, Work};
use crate::error::ClientError;

/// How long after its last write, and after it was over, a record moves at the earliest: the 30
/// days in which a kept batch may be sent again (Dispatch spec 12.5), and the clock tolerance
/// twice, since two services may each be off by it in opposite directions.
const MOVE_AFTER_MS: u64 = 30 * DAY_MS + 2 * CLOCK_TOLERANCE_MS;

/// The most operations of a batch (Dispatch wire 6.4).
const BATCH_OPS: usize = 8;

/// `histn/<K>`: what this app wrote for the history whose record is `K`, to clear away.
pub(super) const NOTE_PREFIX: &str = "histn/";

/// A record the protocol is done with, for [`super::HistoryRun::moving`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished {
    /// The record's key.
    pub key: [u8; 32],
    /// The version the protocol found finished ([`SharedRecord::version`]). A record written
    /// since is left alone.
    pub version: RecordVersion,
    /// Since when it is, in Unix milliseconds: the latest of all times the protocol waits for. The
    /// app adds the time of the last write and the 30 days and 10 minutes itself.
    pub since_ms: u64,
}

/// A record that could move by now, if the protocol is done with it ([`App::movable_record`]).
#[derive(Clone, Debug)]
pub struct Movable {
    /// The record as the app holds it.
    pub record: SharedRecord,
    /// When it was last written ([`App::last_write_ms`]).
    pub written_ms: u64,
}

/// A record for the protocol to judge, whose last write is old enough by the index of its
/// collection ([`App::movable`]). [`App::movable_record`] opens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ToJudge {
    written_ms: u64,
    key: [u8; 32],
    version: RecordVersion,
    /// The key of the history record.
    history: [u8; 32],
    is_filed: bool,
}

impl ToJudge {
    /// Whether a file its index names may have the record already, as after a move that was cut
    /// off. A run then deletes it at the Dispatch without filling a file.
    pub fn is_filed(&self) -> bool {
        self.is_filed
    }
}

/// A history file being filled, as a run fills one. A protocol that has to ask somebody whether it
/// is done with a record asks only until the file of a history is full.
#[derive(Clone, Debug, Default)]
pub struct FileFill(HistoryFile);

impl FileFill {
    /// Add `record`, one of [`App::movable_record`]. `true` when it doesn't fit beside the others
    /// any more, so that the file is full.
    pub fn add(&mut self, record: &SharedRecord) -> bool {
        let value = record.content.value().unwrap_or_default();
        let added = self.0.add(&record.collection, record.key, value);
        matches!(added, Ok(false))
    }
}

/// What a run knows of the records it moves.
#[derive(Default)]
pub(super) struct Moving {
    /// The records whose time has come, the oldest first, once looked for.
    due: Option<Vec<Due>>,
    /// Those a history file read in this run has with exactly the value held, each with the
    /// file's name.
    filed: BTreeSet<([u8; 32], [u8; 32])>,
    /// The file this app wrote that no history record names yet.
    written: Option<Written>,
    /// The names of the files this run made.
    made: BTreeSet<[u8; 32]>,
    /// Whether the run moved all it could and looks for files that the Homeserver lost.
    pub(super) is_over: bool,
    /// Those it is still to write again, once looked for.
    missing: Option<FileKeys>,
}

struct Due {
    key: [u8; 32],
    version: RecordVersion,
    /// The service time from which it may go.
    start_ms: u64,
}

struct Written {
    file: ListedFile,
    /// The file itself until it is at the Homeserver.
    stored: Option<Stored>,
    /// Its records, for the device to keep, and what its bytes were made with.
    content: Option<(HistoryFile, Sealing)>,
    /// The due records it has with exactly the value held.
    filed: BTreeSet<[u8; 32]>,
    /// The index that names it, read back from the Homeserver. `None` where another app wrote the
    /// history record first, until this app built one over that.
    index: Option<Box<NewIndex>>,
}

impl Moving {
    /// Take the index `new`, written, for the file no history record names yet; give it back where
    /// it doesn't list that file, as one that joins others.
    pub(super) fn written(&mut self, new: Box<NewIndex>) -> Result<(), Box<NewIndex>> {
        let names = |file: &ListedFile| {
            let mut files = new.pages.iter().flat_map(|(_, page)| page.files());
            files.any(|named| named.name == file.name)
        };
        match &mut self.written {
            Some(written) if names(&written.file) => {
                written.index = Some(new);
                Ok(())
            }
            _ => Err(new),
        }
    }

    /// The records of the file no history record names yet, with its name.
    pub(super) fn content(&self) -> Option<([u8; 32], &HistoryFile, Sealing)> {
        let written = self.written.as_ref()?;
        let (file, sealing) = written.content.as_ref()?;
        Some((written.file.name, file, *sealing))
    }

    /// The file of this run that no history record names yet.
    pub(super) fn new_file(&self) -> Option<&ListedFile> {
        self.written.as_ref().map(|written| &written.file)
    }

    /// Whether an index is at the Homeserver that the history record is to name next.
    pub(super) fn to_name(&self) -> bool {
        self.written.as_ref().is_some_and(|w| w.index.is_some())
    }

    /// Note the due records of a file that the index lists now.
    fn note_filed(&mut self, written: Written) {
        let Written { file, filed, .. } = written;
        self.filed
            .extend(filed.into_iter().map(|key| (key, file.name)));
    }

    fn drop_due(&mut self, gone: impl Fn(&Due) -> bool) {
        if let Some(due) = &mut self.due {
            due.retain(|record| !gone(record));
        }
    }
}

/// `histn/<K>`.
#[derive(Serialize, Deserialize)]
struct Note {
    /// The history file.
    #[serde(with = "serde_b64")]
    file: [u8; 32],
    /// The paths of the root and the pages that the index with this file takes the place of.
    replaced: Vec<String>,
    /// The paths of the roots and the pages this app wrote to name the file. More than one root is
    /// there after another app wrote the history record first.
    own: Vec<String>,
}

impl Note {
    /// The paths of roots and pages in it.
    fn paths(&self) -> impl Iterator<Item = &String> {
        self.replaced.iter().chain(&self.own)
    }
}

/// The history folder of the root or page at `path`, `None` where it isn't the path of one.
fn folder_of(path: &str) -> Option<&str> {
    let (kind, name) = path.rsplit_once('/')?;
    let (folder, kind) = kind.split_at(kind.rfind('/')?.saturating_add(1));
    let kinds = [StoredKind::Root, StoredKind::Page];
    let is_kind = kinds.iter().any(|known| known.name() == kind);
    (is_kind && unb64_array::<32>(name).is_ok()).then_some(folder)
}

/// Whether `path` is that of a root or a page of `place`. Nothing else is ever removed.
fn is_index_path(place: &Place, path: &str) -> bool {
    folder_of(path) == Some(&place.folder)
}

/// Whether `value` reads as the row `histn/<K>` it is under. The key doesn't tell the folder that
/// its paths have to be in.
pub(super) fn is_note_row(_: &str, value: &[u8]) -> bool {
    decode::<Note>(value).is_ok_and(|note| note.paths().all(|path| folder_of(path).is_some()))
}

fn note_key(place: &Place) -> String {
    format!("{NOTE_PREFIX}{}", b64(&place.key))
}

/// Whether nothing is open about the copy the app holds, so that its value is the record's.
fn settled(record: &SharedRecord) -> bool {
    matches!(record.content, RecordContent::Value(_)) && is_trusted(record)
}

/// Whether an empty history file has room for `record` and gives its value back.
fn fits_a_file(record: &SharedRecord) -> bool {
    let value = record.content.value().unwrap_or_default();
    let added = HistoryFile::default().add(&record.collection, record.key, value);
    matches!(added, Ok(true))
}

/// [`App::last_write_ms`] of a record at `version` with the last provider loss.
fn last_write(
    written_at_ms: Option<u64>,
    version: RecordVersion,
    loss: Option<&ProviderLoss>,
) -> Option<u64> {
    written_at_ms.or_else(|| {
        let loss = loss.filter(|loss| {
            version.generation <= loss.lost_generation && loss.uncertain_until_ms > 0
        });
        loss.map(|loss| loss.uncertain_until_ms)
    })
}

/// The key of the record a `409 conflict` is about (Dispatch wire 7.6), `None` where it is about
/// another condition or the service doesn't say.
fn conflict_key(error: &AppError) -> Option<[u8; 32]> {
    let AppError::Dispatch(ClientError::Dispatch { current, .. }) = error.unkept() else {
        return None;
    };
    let shown = current
        .get("record")
        .or_else(|| current.get("record_version"))
        .or_else(|| current.get("record_view"))?;
    unb64_array(shown.get("key")?.as_str()?).ok()
}

impl App {
    /// The next step of moving the due records of `place`, whose current index is `index`, `None`
    /// where nothing was moved yet.
    pub(super) async fn move_records(
        &mut self,
        place: &Place,
        index: Option<&KeptIndex>,
        at: &mut At,
    ) -> Result<Step, AppError> {
        // While an earlier batch may still be answered, so may one that names a file of the note.
        if !self.can_seal(place) || !self.may_write_now().await? {
            return Ok(Step::Done);
        }
        // Where the Homeserver refuses the app the folder, only what a listed file has can go.
        if at.only_reads == Some(true) {
            let step = match index {
                Some(index) => self.delete_filed(place, index, at).await?,
                None => None,
            };
            return Ok(step.unwrap_or(Step::Done));
        }
        if at.moving.written.is_none()
            && let Some(step) = self.go_on_from_note(place, index, at).await?
        {
            return Ok(step);
        }
        if at.moving.written.is_none() {
            if let Some(index) = index
                && let Some(step) = self.delete_filed(place, index, at).await?
            {
                return Ok(step);
            }
            let Some(file) = self.full_file(at).await? else {
                if let Some(index) = index {
                    return self.write_missing(place, index, at).await;
                }
                // No file begins another index yet in place of one of which nothing is left.
                if at.lost.everything.is_some() {
                    let answer = self.unusable(None);
                    self.note_withheld(place, at.asked.as_ref(), answer, Rests::UntilAFile);
                }
                return Ok(Step::Done);
            };
            let sealed = self.seal_history(place, StoredKind::File, &file.to_json()?)?;
            at.moving.made.insert(sealed.name);
            at.moving.written = Some(Written {
                file: file.listed(sealed.name)?,
                filed: self.filed_in(&file, &at.moving).await?,
                content: Some((file, Sealing::of(&sealed.bytes)?)),
                stored: Some(sealed),
                index: None,
            });
        }
        // An account that was erased and begun again can have left files at the Homeserver.
        let roots = at.listed.get(&StoredKind::Root);
        if index.is_none() && at.lost.everything.is_none() && !roots.is_some_and(BTreeSet::is_empty)
        {
            return self.join_indexes(place, at, true).await;
        }
        self.write_index(place, index, at).await
    }

    /// Write each history file again that the Homeserver lost and that the device has all of, once
    /// this run moved something. It is the same file, so the index lists it already, and another
    /// device that writes it too does no harm.
    async fn write_missing(
        &self,
        place: &Place,
        index: &KeptIndex,
        at: &mut At,
    ) -> Result<Step, AppError> {
        if at.moving.made.is_empty() {
            return Ok(Step::Done);
        }
        at.moving.is_over = true;
        if at.moving.missing.is_none() {
            let Some(there) = at.listed.get(&StoredKind::File) else {
                return Ok(Step::Task(Work::List(StoredKind::File)));
            };
            // A listing without a file of this run isn't whole: nothing is missing by it. One that
            // lacks others only has the device write what is there.
            at.moving.missing = Some(if at.moving.made.is_subset(there) {
                self.missing_files(place, index, there)?
            } else {
                FileKeys::new()
            });
        }
        while let Some((name, keys)) = at.moving.missing.as_mut().and_then(FileKeys::pop_first) {
            if let Some(file) = self.file_again(place, &name, &keys).await? {
                return Ok(Step::Task(Work::WriteAgain(file)));
            }
        }
        Ok(Step::Done)
    }

    /// Look once in a run for the records of `finished` that may move.
    pub(super) async fn find_due(
        &self,
        place: &Place,
        moving: &mut Moving,
        finished: &[Finished],
    ) -> Result<(), AppError> {
        if moving.due.is_none() {
            moving.due = Some(self.due(place, finished).await?);
        }
        Ok(())
    }

    /// Those of `finished` that belong to `place` and may move by now, the oldest first.
    async fn due(&self, place: &Place, finished: &[Finished]) -> Result<Vec<Due>, AppError> {
        if !self.may_name_index(place).await? {
            return Ok(Vec::new());
        }
        let loss = self.loss().await?;
        let mut due = Vec::new();
        for record in finished {
            let held = self.shared_record(&record.key).await?;
            // The place first: judging one of another history takes much longer.
            let held = held.filter(|held| {
                held.version == record.version
                    && self.belongs_to(place, &held.collection, &held.policy)
            });
            if let Some(held) = held
                && let Some((_, written_ms)) = self.could_move(loss.as_ref(), &held).await?
                && let Some(start_ms) = self.may_move_from(record.since_ms.max(written_ms))
            {
                due.push(Due {
                    key: held.key,
                    version: held.version,
                    start_ms,
                });
            }
        }
        due.sort_by_key(|record| (record.start_ms, record.key));
        due.dedup_by_key(|record| record.key);
        Ok(due)
    }

    /// The records of `collections` that [`HistoryRun::moving`](super::HistoryRun::moving) could
    /// move or delete by now, if the protocol is done with them: the ones to judge, one list for
    /// each history, the oldest write first. Without those in `stays` at the version named there,
    /// which the protocol lets go only after another write. No record is opened for it, however
    /// many there are: [`App::movable_record`] opens one. A protocol that found enough for a file
    /// ([`FileFill::add`]) leaves the others of that list unopened: they come again after that file
    /// moved.
    ///
    /// A history whose records can't fill a file, by their sizes, gives only those that a file its
    /// index names may have already, as after a move that was cut off. So does one whose folder the
    /// Homeserver refused this app. There are none while the app can't write at the Dispatch, has a
    /// batch there without an answer, or lacks the current key. Nothing is asked of anybody.
    /// Records that were judged once and didn't fill a file needn't be judged again before the
    /// list has another one, unless one of them [is filed](ToJudge::is_filed). One that the
    /// protocol is done with only later, without a write, then moves later: with the next record
    /// that comes due, or after a restart. That is a delay and nothing else.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn movable(
        &self,
        collections: &[&str],
        stays: &BTreeMap<[u8; 32], RecordVersion>,
    ) -> Result<Vec<Vec<ToJudge>>, AppError> {
        self.require_loaded()?;
        if !self.may_write_now().await? {
            return Ok(Vec::new());
        }
        let loss = self.loss().await?;
        let mut histories = BTreeMap::new();
        for collection in collections {
            let mut places = BTreeMap::new();
            for (key, row) in self.held_rows(collection).await? {
                let record_len = HistoryFile::record_len(collection, row.value_len);
                let written = last_write(row.written_at_ms, row.version, loss.as_ref());
                let Some(written_ms) = written.filter(|at| self.may_move_since(*at)) else {
                    continue;
                };
                if !row.live
                    || stays.get(&key) == Some(&row.version)
                    || !HistoryFile::has_room_for(record_len)
                {
                    continue;
                }
                let places = places
                    .entry(row.read_scope)
                    .or_insert_with_key(|scope| self.places_at(collection, scope));
                for place in places {
                    if self.is_too_large(place, key, row.version) {
                        continue;
                    }
                    let history = histories.entry(place.key);
                    let (_, left, len) = history.or_insert_with(|| (place.clone(), Vec::new(), 0));
                    *len = usize::saturating_add(*len, record_len);
                    left.push(ToJudge {
                        written_ms,
                        key,
                        version: row.version,
                        history: place.key,
                        is_filed: false,
                    });
                }
            }
        }
        let mut movable = Vec::new();
        for (place, mut left, len) in histories.into_values() {
            if !self.can_seal(&place) || !self.may_name_index(&place).await? {
                continue;
            }
            if let (Standing::Whole(index), _) = standing(&self.history_view(), &place)? {
                for of in &mut left {
                    of.is_filed = self
                        .files_with(&place, &index, of.key, of.version)
                        .next()
                        .is_some();
                }
            }
            if HistoryFile::has_room_for(len) || self.is_refused_folder(&place) {
                left.retain(ToJudge::is_filed);
            }
            if !left.is_empty() {
                left.sort_unstable();
                movable.push(left);
            }
        }
        Ok(movable)
    }

    /// The record of `next`, one of [`App::movable`], if it could move by all the client knows, and
    /// `None` for one that something open about it keeps, or that was written since.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn movable_record(&self, next: &ToJudge) -> Result<Option<Movable>, AppError> {
        self.require_loaded()?;
        let record = self.shared_record(&next.key).await?;
        let Some(record) = record.filter(|record| record.version == next.version) else {
            return Ok(None);
        };
        let could_move = self
            .could_move(self.loss().await?.as_ref(), &record)
            .await?;
        let of_history = could_move.filter(|(place, _)| place.key == next.history);
        Ok(of_history.map(|(_, written_ms)| Movable { record, written_ms }))
    }

    /// The histories that a record of `collection` with the read scope `scope` can belong to: one,
    /// unless several policies of the collection have that scope. A collection whose history the
    /// protocol can't have holds up no other history: the run tells of it once it is through
    /// ([`App::next_history_task`]).
    fn places_at(&self, collection: &str, scope: &str) -> Vec<Place> {
        let mut places = BTreeMap::new();
        let collections = self.protocols.collections().into_iter();
        for member in collections.filter(|member| member.name == collection) {
            if let Some(member) = member.at_scope(scope)
                && let Ok(Some(place)) = self.place_of(&member.name, &member.policy)
            {
                places.insert(place.key, place);
            }
        }
        places.into_values().collect()
    }

    /// When `record` was last written, in Unix milliseconds. A write brought back after a provider
    /// loss has no date of its own. It was made before the loss, so by the end of the time in which
    /// the lost service could still take one. `None` where nothing dates it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn last_write_ms(&self, record: &SharedRecord) -> Result<Option<u64>, AppError> {
        let loss = self.loss().await?;
        Ok(last_write(
            record.written_at_ms,
            record.version,
            loss.as_ref(),
        ))
    }

    /// Whether a record that was over, and written for the last time, at `since_ms` could move by
    /// now: 30 days and 10 minutes later by the service's clock.
    pub fn may_move_since(&self, since_ms: u64) -> bool {
        self.may_move_from(since_ms).is_some()
    }

    /// From when a record that was over and last written at `since_ms` may move, where it may by
    /// now.
    fn may_move_from(&self, since_ms: u64) -> Option<u64> {
        let now = self.highest_service_time()?;
        let start_ms = since_ms.checked_add(MOVE_AFTER_MS)?;
        (start_ms <= now).then_some(start_ms)
    }

    async fn loss(&self) -> Result<Option<ProviderLoss>, AppError> {
        Ok(self.recovery_info().await?.map(|info| info.loss))
    }

    /// Whether this app may write the history record of `place` over what the Dispatch has of it.
    pub(super) async fn may_name_index(&self, place: &Place) -> Result<bool, AppError> {
        let held = self.held_record(&place.key).await?;
        let base = held.map_or(RecordVersion::NONE, |held| {
            held.base(&place.key, &self.state).0
        });
        let policy = &place.target.collection.policy;
        Ok(policy.allows_write(base, false, &self.state.cert))
    }

    /// The history of `record` and when the record was last written, where nothing the client knows
    /// keeps the record at the Dispatch: its last write is old enough, nothing is open about it, a
    /// file has room for it, and the app may delete it.
    async fn could_move(
        &self,
        loss: Option<&ProviderLoss>,
        record: &SharedRecord,
    ) -> Result<Option<(Place, u64)>, AppError> {
        let policy = &record.policy;
        let generation = self.state.meta.generation;
        let written = last_write(record.written_at_ms, record.version, loss);
        let Some(written_ms) = written.filter(|at| self.may_move_since(*at)) else {
            return Ok(None);
        };
        if !settled(record)
            || !policy.allows_write(record.version, true, &self.state.cert)
            || check_record_version(policy, record.version, true, generation).is_err()
            || !fits_a_file(record)
        {
            return Ok(None);
        }
        // A collection whose history the protocol can't have holds up no other history: the run
        // tells of it once it is through ([`App::next_history_task`]).
        let Ok(Some(place)) = self.place_of(&record.collection, policy) else {
            return Ok(None);
        };
        let may = record.key != place.key
            && !self.is_too_large(&place, record.key, record.version)
            && self.value_is_all(record).await?;
        Ok(may.then_some((place, written_ms)))
    }

    /// Whether a file with the record at `key`, at this version, was too large for the Homeserver
    /// ([`App::leave_too_large`]).
    fn is_too_large(&self, place: &Place, key: [u8; 32], version: RecordVersion) -> bool {
        let refused = self
            .state
            .history
            .compared_copies
            .too_large
            .get(&(key, version));
        refused.is_some_and(|answer| answer.lasts(&self.state, place))
    }

    /// Whether the value of `record`, which nothing is open about, accounts for all the app has
    /// seen of it: a file with that value then stands for the record. Where the mark made of the
    /// value alone is the one the app keeps, it has seen nothing else, which takes a protocol one
    /// reading of the value instead of three.
    async fn value_is_all(&self, record: &SharedRecord) -> Result<bool, AppError> {
        let Some(value) = record.content.value() else {
            return Ok(false);
        };
        let seen = self.record_seen(&record.key).await?;
        if seen.is_some() {
            let member = Collection::new(&record.collection, record.policy.clone());
            let (protocols, state) = (&self.protocols, &self.state);
            let alone = record_mark(protocols, state, record.key, &member, value, (None, None));
            if alone.is_ok_and(|alone| alone == seen) {
                return Ok(true);
            }
        }
        self.accounts_for(record, value).await
    }

    /// The copy of a due record, `None` once it changed.
    async fn still_due(&self, due: &Due) -> Result<Option<SharedRecord>, AppError> {
        Ok(self
            .shared_record(&due.key)
            .await?
            .filter(|held| held.version == due.version && settled(held)))
    }

    /// The due records `file` has with exactly the value held.
    async fn filed_in(
        &self,
        file: &HistoryFile,
        moving: &Moving,
    ) -> Result<BTreeSet<[u8; 32]>, AppError> {
        let mut keys = BTreeSet::new();
        for due in moving.due.iter().flatten() {
            if let Some(filed) = file.record(&due.key)
                && let Some(held) = self.still_due(due).await?
                && filed.collection == held.collection
                && Some(filed.value()) == held.content.value()
            {
                keys.insert(due.key);
            }
        }
        Ok(keys)
    }

    /// Take what these history files, read from the Homeserver, say of the due records the index
    /// lists in them.
    pub(super) async fn take_history_files(
        &mut self,
        place: &Place,
        certificate: [u8; 32],
        files: &BTreeMap<[u8; 32], Opened<HistoryFile>>,
        moving: &mut Moving,
    ) -> Result<(), AppError> {
        let (standing, _) = standing(&self.history_view(), place)?;
        for (name, file) in files {
            let filed = match file {
                Opened::File(file) => self.filed_in(file, moving).await?,
                Opened::Closed(_) | Opened::Gone => BTreeSet::new(),
            };
            let unread = match file {
                Opened::File(_) => None,
                Opened::Closed(why) => Some(Unusable::new(certificate, Some(*why))),
                Opened::Gone => Some(Unusable::new(certificate, None)),
            };
            if let Standing::Whole(index) = &standing {
                for due in moving.due.iter().flatten() {
                    if !filed.contains(&due.key)
                        && index.lists(name, &due.key)
                        && let Some(held) = self.still_due(due).await?
                    {
                        let compared = &mut self.state.history.compared_copies.finished;
                        compared.note(*name, &held, unread);
                    }
                }
            }
            moving
                .filed
                .extend(filed.into_iter().map(|key| (key, *name)));
        }
        Ok(())
    }

    /// Take the file this app noted, read from the Homeserver under `certificate`, to be listed
    /// next. The note goes where the file isn't there: the app stopped before it was written.
    pub(super) async fn take_noted(
        &mut self,
        place: &Place,
        certificate: [u8; 32],
        files: BTreeMap<[u8; 32], Opened<HistoryFile>>,
        moving: &mut Moving,
    ) -> Result<(), AppError> {
        for (name, file) in files {
            match file {
                Opened::File(file) => {
                    moving.written = Some(Written {
                        file: file.listed(name)?,
                        stored: None,
                        content: None,
                        filed: self.filed_in(&file, moving).await?,
                        index: None,
                    });
                }
                Opened::Closed(why) => {
                    self.note_closed(name, Unusable::new(certificate, Some(why)));
                }
                Opened::Gone => self.drop_note(place).await?,
            }
        }
        Ok(())
    }

    /// The files the history record's `index` lists the record at `key` in, but for those that lack
    /// the value it has at `version`.
    fn files_with<'a>(
        &'a self,
        place: &'a Place,
        index: &KeptIndex,
        key: [u8; 32],
        version: RecordVersion,
    ) -> impl Iterator<Item = [u8; 32]> {
        self.state.history.compared_copies.finished.remaining(
            index,
            (key, version),
            FileAccess::new(&self.state, place),
        )
    }

    /// Delete the due records a file of `index` has already, reading those files first; `None`
    /// when there is none left.
    async fn delete_filed(
        &mut self,
        place: &Place,
        index: &KeptIndex,
        at: &mut At,
    ) -> Result<Option<Step>, AppError> {
        let mut files = BTreeSet::new();
        for due in at.moving.due.iter().flatten() {
            if index.listed_in(due.key).next().is_some()
                && let Some(held) = self.still_due(due).await?
            {
                let listed = self.files_with(place, index, held.key, held.version);
                files.extend(listed.filter(|file| !at.moving.filed.contains(&(due.key, *file))));
            }
        }
        if !files.is_empty() {
            let files = files.into_iter().take(READS_AT_ONCE).collect();
            let reads = Reads::Files(FilesFor::Listed);
            return Ok(Some(Step::Task(Work::Read(reads, files))));
        }
        // On the version of the history record that names this index, which the app holds since the
        // step began: a later one may not name the file.
        let held = self.shared_record(&place.key).await?;
        let Some(held) = held.filter(|held| pointer(held).is_some_and(|p| p.index == index.name))
        else {
            return Ok(Some(Step::Again));
        };
        let named = Condition::RecordVersion {
            key: place.key,
            version: held.version,
        };
        let filed = at.moving.filed.iter();
        let filed = filed.filter(|(key, file)| index.lists(file, key));
        let filed = filed.map(|(key, _)| *key).collect();
        let (batch, deleted) = self
            .deletes(&mut at.moving, &filed, BATCH_OPS, Some(named))
            .await?;
        if deleted.is_empty() {
            return Ok(None);
        }
        let step = match self.submit_batch(batch).await {
            Ok(_) => {
                self.moved_away(&deleted, &mut at.moving).await?;
                Step::Again
            }
            Err(error) => self.after_conflict(place, error, &mut at.moving).await?,
        };
        Ok(Some(step.after_a_batch()))
    }

    /// This app deleted these records, each with its value in a file the index lists. The device
    /// keeps what that file has of them, and nothing else: from now on it looks them up as an app
    /// does that joined later.
    async fn moved_away(
        &mut self,
        keys: &BTreeSet<[u8; 32]>,
        moving: &mut Moving,
    ) -> Result<(), AppError> {
        moving.drop_due(|record| keys.contains(&record.key));
        let mut copies = Vec::with_capacity(keys.len());
        for key in keys {
            let held = self.shared_record(key).await?;
            copies.extend(
                held.filter(|held| held.content == RecordContent::Deleted && is_trusted(held)),
            );
        }
        self.let_all_go(&copies).await
    }

    /// A batch that deletes up to `most` of the due records whose keys are in `keys`, and those
    /// records' keys. Each delete goes over the version whose value is in the file, and no
    /// earlier than the record's time by the service's own clock. A record that changed is due no
    /// more.
    async fn deletes(
        &mut self,
        moving: &mut Moving,
        keys: &BTreeSet<[u8; 32]>,
        most: usize,
        condition: Option<Condition>,
    ) -> Result<(OpBatch, BTreeSet<[u8; 32]>), AppError> {
        let mut batch = OpBatch::new().moving_records();
        let mut deleted = BTreeSet::new();
        let mut changed = BTreeSet::new();
        for due in moving.due.iter().flatten() {
            if deleted.len() == most {
                break;
            }
            if !keys.contains(&due.key) {
                continue;
            }
            if self.still_due(due).await?.is_none() {
                changed.insert(due.key);
                continue;
            }
            let conditions = std::iter::once(server_time_in(Some(due.start_ms), None))
                .chain(condition)
                .collect();
            batch = batch.entry(self.moved_record_op(&due.key, conditions).await?);
            deleted.insert(due.key);
        }
        moving.drop_due(|record| changed.contains(&record.key));
        Ok((batch, deleted))
    }

    /// After a refused batch of deletes, or its error again: a record that changed stays where it
    /// is, and the rest goes on. Where the history record changed, the app reads it.
    async fn after_conflict(
        &mut self,
        place: &Place,
        error: AppError,
        moving: &mut Moving,
    ) -> Result<Step, AppError> {
        if error.code() != Some(ErrorCode::Conflict) {
            return Err(error);
        }
        match conflict_key(&error) {
            Some(key) if key == place.key => {
                Ok(self.another_write(place).await?.unwrap_or(Step::Done))
            }
            Some(key) if moving.due.iter().flatten().any(|due| due.key == key) => {
                moving.drop_due(|record| record.key == key);
                Ok(Step::Again)
            }
            _ => Ok(Step::Done),
        }
    }

    /// The Homeserver takes no file as large as the one this run made, so its records stay at the
    /// Dispatch, and the next run makes one of others.
    pub(super) fn leave_too_large(&mut self, moving: &Moving, answer: Unusable) {
        let Some(written) = &moving.written else {
            return;
        };
        let due = moving.due.iter().flatten();
        let due = due.filter(|due| written.filed.contains(&due.key));
        let due = due.map(|due| ((due.key, due.version), answer));
        self.state.history.compared_copies.too_large.extend(due);
    }

    /// A file of due records, the oldest first, once the next one doesn't fit; `None` when they
    /// don't fill one.
    pub(super) async fn full_file(&self, at: &At) -> Result<Option<HistoryFile>, AppError> {
        let mut file = FileFill::default();
        for due in at.moving.due.iter().flatten() {
            if let Some(held) = self.still_due(due).await?
                && file.add(&held)
            {
                return Ok(Some(file.0));
            }
        }
        Ok(None)
    }

    /// Have the index written that names this app's file beside those of `index`, after the file
    /// itself unless that is at the Homeserver already.
    async fn write_index(
        &mut self,
        place: &Place,
        index: Option<&KeptIndex>,
        at: &mut At,
    ) -> Result<Step, AppError> {
        let Some(written) = &at.moving.written else {
            return Ok(Step::Again);
        };
        let file = written.file.clone();
        let base = self.history_base(place).await?;
        let root = index.map(|index| &index.root);
        let files = std::slice::from_ref(&file);
        let new = match self.plan_index(place, base, root, files, at.lost.everything, at)? {
            Plan::Read(work) => return Ok(Step::Task(work)),
            Plan::Write(new) => new,
            Plan::Same => {
                // An index that was joined meanwhile lists it.
                if let Some(written) = at.moving.written.take() {
                    at.moving.note_filed(written);
                }
                return Ok(Step::Again);
            }
        };
        let replaced = index.map_or_else(Vec::new, |index| {
            let pages = index.root.pages().iter();
            let pages = pages.filter(|page| !new.root.1.pages().contains(page));
            index_paths(place, &index.name, pages)
        });
        self.write_noted(place, new, replaced, at).await
    }

    /// Have the index `new` written, after this run's history file, which it lists, unless that is
    /// at the Homeserver already. What the app writes to name that file is noted first, with the
    /// paths that `new` takes the place of. Where the run has no such file, `new` joins others.
    pub(super) async fn write_noted(
        &mut self,
        place: &Place,
        mut new: Box<NewIndex>,
        replaced: Vec<String>,
        at: &mut At,
    ) -> Result<Step, AppError> {
        let Some(file) = at.moving.new_file().cloned() else {
            return Ok(Step::Task(Work::Write(new)));
        };
        let noted = self.note(place).await?;
        let mut own = noted.map_or_else(Vec::new, |note| {
            if note.file == file.name {
                note.own
            } else {
                Vec::new()
            }
        });
        let pages = new.pages.iter().map(|(page, _)| &page.name);
        own.extend(index_paths(place, &new.root.0.name, pages));
        let note = Note {
            file: file.name,
            replaced,
            own,
        };
        let mut tx = self.tx()?;
        tx.put(&note_key(place), &note)?;
        self.commit(tx).await?;
        new.file = at.moving.written.as_mut().and_then(|w| w.stored.take());
        Ok(Step::Task(Work::Write(new)))
    }

    /// Name the index this run wrote in the history record, and delete the first records of its
    /// file in the same batch, so that an account at its limits has room for the write.
    pub(super) async fn name_written(
        &mut self,
        place: &Place,
        at: &mut At,
    ) -> Result<Step, AppError> {
        if !self.may_write_index(place).await? {
            return Ok(Step::Done);
        }
        let Some(mut written) = at.moving.written.take() else {
            return Ok(Step::Again);
        };
        let Some(new) = written.index.take() else {
            return Ok(Step::Again);
        };
        let name = new.root.0.name;
        let held = self.history_base(place).await?;
        if held != new.base {
            // Another app named an index this one isn't built on, and the app holds that record.
            // The file goes into that index next. This root and its pages are in the note.
            at.moving.written = Some(written);
            return Ok(Step::Again);
        }
        let (batch, deleted) = self
            .deletes(&mut at.moving, &written.filed, BATCH_OPS - 1, None)
            .await?;
        let value = match held.as_ref().and_then(|(record, _)| pointer(record)) {
            Some(pointer) => pointer.with_index(name),
            None => HistoryPointer::new(name),
        };
        let entry = self
            .record_op(&place.target, Some(&value.to_json()?), Vec::new())
            .await?;
        let step = match self.submit_batch(batch.entry(entry)).await {
            Ok(_) => {
                let NewIndex { pages, root, .. } = *new;
                let pages = pages.into_iter().map(|(stored, page)| (stored.name, page));
                self.keep_pages(place, pages.collect()).await?;
                self.keep_root(place, name, &root.1).await?;
                at.moving.note_filed(written);
                self.moved_away(&deleted, &mut at.moving).await?;
                self.changed_since(place, &held).await?
            }
            Err(error) => {
                self.rest_without_room(place, at.asked.as_ref(), &error);
                let step = self.after_conflict(place, error, &mut at.moving).await?;
                written.index = Some(new);
                at.moving.written = Some(written);
                step
            }
        };
        Ok(step.after_a_batch())
    }

    /// Go on from what an earlier write noted: first the roots and pages in the note go that the
    /// current index doesn't name, so that runs that don't get through leave no more behind than
    /// one does. Where nothing is left of the index that a history record names, or that a lost
    /// service may have had, all of them stay: they may be all that shows it.
    /// A file that no index lists, since the app stopped before its history record was accepted,
    /// is read then, to be listed next. While the app can't read it yet, no other file takes its
    /// place in the note.
    async fn go_on_from_note(
        &mut self,
        place: &Place,
        index: Option<&KeptIndex>,
        at: &At,
    ) -> Result<Option<Step>, AppError> {
        let Some(note) = self.note(place).await? else {
            return Ok(None);
        };
        let current = index.map_or_else(Vec::new, |index| {
            index_paths(place, &index.name, index.root.pages())
        });
        let paths = note.replaced.into_iter().chain(note.own);
        let left: Vec<_> = paths.filter(|path| !current.contains(path)).collect();
        let is_known = index.is_some() || at.over.is_none() && at.lost.everything.is_none();
        if is_known && !left.is_empty() {
            // Another app may have named or joined some of them since.
            let another = self.another_write(place).await?;
            return Ok(Some(another.unwrap_or(Step::Task(Work::Remove(left)))));
        }
        if index.is_some_and(|index| index.has_file(&note.file)) {
            self.drop_note(place).await?;
            return Ok(None);
        }
        if self.is_note_closed(place, &note.file) {
            return Ok(Some(Step::Done));
        }
        let reads = Reads::Files(FilesFor::Noted);
        Ok(Some(Step::Task(Work::Read(reads, vec![note.file]))))
    }

    /// Nothing is left to do for what this app noted for `place`.
    async fn drop_note(&mut self, place: &Place) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        tx.delete(&note_key(place))?;
        self.commit(tx).await
    }

    /// What this app noted for `place`.
    async fn note(&self, place: &Place) -> Result<Option<Note>, AppError> {
        let note = self.reader().get::<Note>(&note_key(place)).await?;
        let is_whole = |note: &Note| note.paths().all(|path| is_index_path(place, path));
        if note.as_ref().is_some_and(|note| !is_whole(note)) {
            return Err(store_corrupt());
        }
        Ok(note)
    }

    /// The files at `paths`, which the note named, are gone.
    pub(super) async fn note_removed(
        &mut self,
        place: &Place,
        paths: &[String],
    ) -> Result<(), AppError> {
        let Some(mut note) = self.note(place).await? else {
            return Ok(());
        };
        note.replaced.retain(|path| !paths.contains(path));
        note.own.retain(|path| !paths.contains(path));
        let mut tx = self.tx()?;
        tx.put(&note_key(place), &note)?;
        self.commit(tx).await
    }
}

/// Where a root is and those of its `pages`, in the order they are removed in: a root goes before
/// the pages it names, so that none is left that names a missing one.
fn index_paths<'a>(
    place: &Place,
    root: &[u8; 32],
    pages: impl IntoIterator<Item = &'a [u8; 32]>,
) -> Vec<String> {
    let pages = pages.into_iter();
    std::iter::once(StoredKind::Root.path(&place.folder, root))
        .chain(pages.map(|page| StoredKind::Page.path(&place.folder, page)))
        .collect()
}
