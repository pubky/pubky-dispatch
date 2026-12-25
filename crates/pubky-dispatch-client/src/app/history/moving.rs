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
use pubky_dispatch_core::history::{HistoryFile, HistoryPointer, ListedFile, Stored, StoredKind};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{Condition, OpKind, RecordVersion, check_record_version};
use serde::{Deserialize, Serialize};

use super::super::records::store_corrupt;
use super::super::{
    App, AppError, Batch, CLOCK_TOLERANCE_MS, DAY_MS, OpBatch, RecordContent, SharedRecord,
    server_time_in,
};
use super::Place;
use super::files::{Opened, READS_AT_ONCE};
use super::index::{KeptIndex, Standing, is_trusted, pointer, standing};
use super::join::{NewIndex, Plan};
use super::run::{At, Step, Work};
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

/// What a run knows of the records it moves.
#[derive(Default)]
pub(super) struct Moving {
    /// The records whose time has come, the oldest first, once looked for.
    due: Option<Vec<Due>>,
    /// Those a history file read in this run has with exactly the value held, each with the
    /// file's name.
    filed: BTreeSet<([u8; 32], [u8; 32])>,
    /// The file this app noted, once the run read it.
    noted: Option<[u8; 32]>,
    /// The file this app wrote that no history record names yet.
    written: Option<Written>,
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

/// Whether `path` is that of a root or a page of `place`. Nothing else is ever removed.
fn is_index_path(place: &Place, path: &str) -> bool {
    [StoredKind::Root, StoredKind::Page].iter().any(|kind| {
        path.strip_prefix(&kind.folder(&place.folder))
            .is_some_and(|name| unb64_array::<32>(name).is_ok())
    })
}

fn note_key(place: &Place) -> String {
    format!("{NOTE_PREFIX}{}", b64(&place.key))
}

/// Whether nothing is open about the copy the app holds, so that its value is the record's.
fn settled(record: &SharedRecord) -> bool {
    matches!(record.content, RecordContent::Value(_)) && is_trusted(record)
}

/// The key of the record a `409 conflict` is about (Dispatch wire 7.6), `None` where it is about
/// another condition or the service doesn't say.
fn conflict_key(error: &AppError) -> Option<[u8; 32]> {
    let AppError::Dispatch(ClientError::Dispatch { current, .. }) = error.unkept() else {
        return None;
    };
    let shown = current
        .get("record")
        .or_else(|| current.get("record_version"))?;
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
        if !self.can_seal(place) {
            return Ok(Step::Done);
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
                // No file begins another index yet in place of one of which nothing is left.
                if index.is_none() && at.lost.everything.is_some() {
                    self.note_withheld(place, at.asked.as_ref(), None);
                }
                return Ok(Step::Done);
            };
            let sealed = self.seal_history(place, StoredKind::File, &file.to_json()?)?;
            at.moving.written = Some(Written {
                file: file.listed(sealed.name)?,
                filed: self.filed_in(&file, &at.moving).await?,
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

    /// Those of `finished` that belong to `place`, have nothing open about them and whose time has
    /// come by the service's clock, the oldest first.
    async fn due(&self, place: &Place, finished: &[Finished]) -> Result<Vec<Due>, AppError> {
        let policy = &place.target.collection.policy;
        let held = self.shared_record(&place.key).await?;
        let base = held.map_or(RecordVersion::NONE, |record| record.version);
        let Some(now) = self.highest_service_time() else {
            return Ok(Vec::new());
        };
        if !policy.allows_write(base, false, &self.state.cert) {
            return Ok(Vec::new());
        }
        let generation = self.state.meta.generation;
        let loss = self.recovery_info().await?.map(|info| info.loss);
        let kept = self.keys_in_kept_batches().await?;
        let mut due = Vec::new();
        for record in finished {
            let Some(held) = self.shared_record(&record.key).await? else {
                continue;
            };
            if held.key == place.key
                || held.version != record.version
                || !settled(&held)
                || kept.contains(&held.key)
                || !held
                    .policy
                    .allows_write(held.version, true, &self.state.cert)
                || !self.value_is_all(&held).await?
                || check_record_version(&held.policy, held.version, true, generation).is_err()
                || self
                    .place_of(&held.collection, &held.policy)?
                    .is_none_or(|of| of.key != place.key)
            {
                continue;
            }
            // A write brought back after a provider loss has no date of its own. It was made
            // before the loss, so by the end of the time in which the lost service could still
            // take one.
            let written = held.written_at_ms.or_else(|| {
                loss.as_ref()
                    .filter(|loss| {
                        held.version.generation <= loss.lost_generation
                            && loss.uncertain_until_ms > 0
                    })
                    .map(|loss| loss.uncertain_until_ms)
            });
            if let Some(written) = written
                && let Some(start_ms) = record.since_ms.max(written).checked_add(MOVE_AFTER_MS)
                && start_ms <= now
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

    /// Whether the value of `record` accounts for all the app has seen of it: a file with that
    /// value then stands for the record.
    async fn value_is_all(&self, record: &SharedRecord) -> Result<bool, AppError> {
        match record.content.value() {
            Some(value) => self.accounts_for(record, value).await,
            None => Ok(false),
        }
    }

    /// The keys of the records an unanswered batch of this app writes.
    async fn keys_in_kept_batches(&self) -> Result<BTreeSet<[u8; 32]>, AppError> {
        let kept = self.kept_batches().await?;
        let bodies = kept
            .into_iter()
            .map(|(_, pending)| pending.body)
            .chain(self.state.pending_effect.iter().map(|e| e.body.clone()));
        let mut keys = BTreeSet::new();
        for body in bodies {
            for op in Batch::from_body(body)?.ops() {
                if let OpKind::RecordPut(put) = &op.body().kind {
                    keys.insert(put.key);
                }
            }
        }
        Ok(keys)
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

    /// Take what the history files read from the Homeserver say of the due records: those an index
    /// lists, or the one this app noted.
    pub(super) async fn take_history_files(
        &mut self,
        place: &Place,
        files: &BTreeMap<[u8; 32], Opened<HistoryFile>>,
        moving: &mut Moving,
    ) -> Result<(), AppError> {
        let (standing, _) = standing(&self.history_view(), place)?;
        for (name, file) in files {
            let filed = match file {
                Opened::File(file) => self.filed_in(file, moving).await?,
                Opened::Closed(_) | Opened::Gone => BTreeSet::new(),
            };
            if moving.noted == Some(*name) {
                if let Opened::File(file) = file {
                    moving.written = Some(Written {
                        file: file.listed(*name)?,
                        stored: None,
                        filed,
                        index: None,
                    });
                }
                continue;
            }
            let closed = match file {
                Opened::Closed(why) => Some(*why),
                Opened::File(_) | Opened::Gone => None,
            };
            if let Standing::Whole(index) = &standing {
                for due in moving.due.iter().flatten() {
                    if !filed.contains(&due.key)
                        && index.lists(name, &due.key)
                        && let Some(held) = self.still_due(due).await?
                    {
                        let compared = &mut self.state.compared_copies.finished;
                        compared.note(*name, &held, closed);
                    }
                }
            }
            moving
                .filed
                .extend(filed.into_iter().map(|key| (key, *name)));
        }
        Ok(())
    }

    /// Delete the due records a file of `index` has already, reading those files first; `None`
    /// when there is none left.
    async fn delete_filed(
        &mut self,
        place: &Place,
        index: &KeptIndex,
        at: &mut At,
    ) -> Result<Option<Step>, AppError> {
        let compared = &self.state.compared_copies.finished;
        let mut files = BTreeSet::new();
        for due in at.moving.due.iter().flatten() {
            let mut listed = index.files_of(&due.key);
            listed.retain(|file| {
                index.lists(file, &due.key) && !at.moving.filed.contains(&(due.key, *file))
            });
            if !listed.is_empty()
                && let Some(held) = self.still_due(due).await?
            {
                listed.retain(|file| !compared.has(&self.state, place, file, &held));
                files.extend(listed);
            }
        }
        if !files.is_empty() {
            let files = files.into_iter().take(READS_AT_ONCE).collect();
            return Ok(Some(Step::Task(Work::Read(StoredKind::File, files))));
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
        Ok(Some(step))
    }

    /// This app deleted these records, each with its value in a file the index lists. Nothing of
    /// them stays on the device: from now on it looks them up as an app does that joined later.
    async fn moved_away(
        &mut self,
        keys: &BTreeSet<[u8; 32]>,
        moving: &mut Moving,
    ) -> Result<(), AppError> {
        moving.drop_due(|record| keys.contains(&record.key));
        for key in keys {
            let held = self.shared_record(key).await?;
            if let Some(held) = held
                && held.content == RecordContent::Deleted
                && is_trusted(&held)
            {
                self.let_copy_go(&held).await?;
            }
        }
        Ok(())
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
            Some(key) if key == place.key => self.read_again(place).await,
            Some(key) if moving.due.iter().flatten().any(|due| due.key == key) => {
                moving.drop_due(|record| record.key == key);
                Ok(Step::Again)
            }
            _ => Ok(Step::Done),
        }
    }

    /// A file of due records, the oldest first, once the next one doesn't fit; `None` when they
    /// don't fill one. A record that fits no file stays where it is.
    async fn full_file(&self, at: &At) -> Result<Option<HistoryFile>, AppError> {
        let mut file = HistoryFile::default();
        for due in at.moving.due.iter().flatten() {
            let Some(held) = self.still_due(due).await? else {
                continue;
            };
            let value = held.content.value().unwrap_or_default();
            // The next one doesn't fit. One that no file has room for says nothing of this one.
            if let Ok(false) = file.add(&held.collection, held.key, value) {
                let alone = HistoryFile::default().add(&held.collection, held.key, value);
                if matches!(alone, Ok(true)) {
                    return Ok(Some(file));
                }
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
        let mut new = match self.plan_index(place, base, root, files, at.lost.everything, at)? {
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
            at.named();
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
        match self.submit_batch(batch.entry(entry)).await {
            Ok(_) => {
                self.keep_root(place, name, &new.root.1).await?;
                at.named();
                at.moving.note_filed(written);
                self.moved_away(&deleted, &mut at.moving).await?;
                Ok(Step::Again)
            }
            Err(error) => {
                let step = self.after_conflict(place, error, &mut at.moving).await?;
                written.index = Some(new);
                at.moving.written = Some(written);
                Ok(step)
            }
        }
    }

    /// Go on from what an earlier write noted: first the roots and pages in the note go that the
    /// current index doesn't name, so that runs that don't get through leave no more behind than
    /// one does. A file that no index lists, since the app stopped before its history record was
    /// accepted, is read then, to be listed next.
    async fn go_on_from_note(
        &mut self,
        place: &Place,
        index: Option<&KeptIndex>,
        at: &mut At,
    ) -> Result<Option<Step>, AppError> {
        let Some(note) = self.note(place).await? else {
            return Ok(None);
        };
        // The batch that names the file may still be answered.
        if self.keys_in_kept_batches().await?.contains(&place.key) {
            return Ok(Some(Step::Done));
        }
        let current = index.map_or_else(Vec::new, |index| {
            index_paths(place, &index.name, index.root.pages())
        });
        let paths = note.replaced.into_iter().chain(note.own);
        let left: Vec<_> = paths.filter(|path| !current.contains(path)).collect();
        if !left.is_empty() {
            // Another app may have named or joined some of them since.
            return Ok(Some(match self.read_again(place).await? {
                Step::Done => Step::Task(Work::Remove(left)),
                step => step,
            }));
        }
        if !index.is_some_and(|index| index.has_file(&note.file))
            && at.moving.noted != Some(note.file)
        {
            at.moving.noted = Some(note.file);
            let file = vec![note.file];
            return Ok(Some(Step::Task(Work::Read(StoredKind::File, file))));
        }
        // The file is listed, or it isn't there: the app stopped before it was written.
        let mut tx = self.tx()?;
        tx.delete(&note_key(place))?;
        self.commit(tx).await?;
        Ok(None)
    }

    /// What this app noted for `place`.
    async fn note(&self, place: &Place) -> Result<Option<Note>, AppError> {
        let note = self.reader().get::<Note>(&note_key(place)).await?;
        if let Some(Note { replaced, own, .. }) = &note
            && !replaced
                .iter()
                .chain(own)
                .all(|path| is_index_path(place, path))
        {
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
