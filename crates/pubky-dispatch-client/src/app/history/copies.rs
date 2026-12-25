//! Letting go what the app keeps of deleted records that a history file accounts for (Dispatch
//! spec 8.2, 10.4).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::{HistoryFile, StoredKind};
use pubky_dispatch_core::ops::RecordVersion;

use super::super::records::{Collection, record_mark};
use super::super::{App, AppError, AppState, FeedPosition, RecordContent, SharedRecord, WriteBase};
use super::Place;
use super::files::{Opened, READS_AT_ONCE, Unusable};
use super::index::{KeptIndex, Standing, covers, gone_at, standing};
use super::run::{Step, Work};

/// What the app holds of records that a history file lacks. In memory only, so a restart compares
/// them again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct ComparedCopies {
    /// What is kept of deleted records that the file doesn't account for.
    kept: Compared,
    /// The finished records whose value the file doesn't have.
    pub(super) finished: Compared,
    /// The finished records, by key and version, of the files that were too large for the
    /// Homeserver.
    pub(super) too_large: BTreeMap<([u8; 32], RecordVersion), Unusable>,
}

/// Files by the record's key and the version of the copy each was compared with, with why nothing
/// came of the file, if the app hasn't read it. A file never changes, so one read isn't read again
/// for the same copy, and another isn't while that lasts.
#[derive(Clone, Debug, Default)]
pub(super) struct Compared(BTreeMap<([u8; 32], [u8; 32], RecordVersion), Option<Unusable>>);

impl Compared {
    /// Whether reading `file` of `place` for `copy` would say what it did before.
    pub(super) fn has(
        &self,
        state: &AppState,
        place: &Place,
        file: &[u8; 32],
        copy: &SharedRecord,
    ) -> bool {
        let compared = self.0.get(&(*file, copy.key, copy.version));
        compared.is_some_and(|unread| unread.is_none_or(|unread| unread.lasts(state, place)))
    }

    /// Note that `file` lacks `copy`, or, `unread`, that the app hasn't got it.
    pub(super) fn note(&mut self, file: [u8; 32], copy: &SharedRecord, unread: Option<Unusable>) {
        self.0.insert((file, copy.key, copy.version), unread);
    }
}

impl App {
    /// Read the history files of the deleted records the app keeps something of, by `index`, which
    /// the history record names as far as `known`. A delete goes at once where the app has seen
    /// nothing of a record that the index lists.
    pub(super) async fn compare_copies(
        &mut self,
        place: &Place,
        index: &KeptIndex,
        known: Option<FeedPosition>,
    ) -> Result<Step, AppError> {
        let mut files = BTreeSet::new();
        for record in self.kept_deleted(place, index, known).await? {
            if record.content == RecordContent::Deleted
                && self.record_seen(&record.key).await?.is_none()
            {
                self.let_copy_go(&record).await?;
                continue;
            }
            let compared = &self.state.compared_copies.kept;
            let mut listed = index.files_of(&record.key);
            listed.retain(|file| !compared.has(&self.state, place, file, &record));
            files.extend(listed);
        }
        let files: Vec<_> = files.into_iter().take(READS_AT_ONCE).collect();
        Ok(if files.is_empty() {
            Step::Done
        } else {
            Step::Task(Work::Read(StoredKind::File, files))
        })
    }

    /// The names of the registered collections, each once also where several policies share one.
    pub(super) fn collection_names(&self) -> BTreeSet<String> {
        let collections = self.protocols.collections();
        collections.into_iter().map(|c| c.name).collect()
    }

    /// The deleted records of the history `place` that `index` lists and the app keeps something
    /// of: a copy over the delete, or the delete alone. Not one that no file can account for: a
    /// divergent one, one with a write the app doesn't take, or a copy whose value it can't read.
    /// One found gone later than `known`, as far as the app knows the history record, waits too:
    /// the record may have moved again since, to a file the index on the device doesn't name.
    async fn kept_deleted(
        &self,
        place: &Place,
        index: &KeptIndex,
        known: Option<FeedPosition>,
    ) -> Result<Vec<SharedRecord>, AppError> {
        let mut kept = Vec::new();
        for name in self.collection_names() {
            let mut records = self.records_needing_care(&name).await?;
            records.retain(|record| record.deleted && record.content.value().is_some());
            for key in self.deleted_keys(&name).await? {
                if !index.files_of(&key).is_empty() {
                    records.extend(self.shared_record(&key).await?.filter(|record| {
                        record.content == RecordContent::Deleted
                            && !record.flagged
                            && !record.not_taken
                    }));
                }
            }
            for record in records {
                if record.divergent
                    || record.key == place.key
                    || index.files_of(&record.key).is_empty()
                {
                    continue;
                }
                let gone = gone_at(&self.history_view(), &record.collection, &record.key)?;
                if !covers(&self.state, known, gone) {
                    continue;
                }
                // A collection whose history the protocol can't have holds up no other history.
                let own = self.place_of(&record.collection, &record.policy);
                if matches!(own, Ok(Some(own)) if own.key == place.key) {
                    kept.push(record);
                }
            }
        }
        Ok(kept)
    }

    /// Let what the app keeps of each deleted record go that one of these files accounts for: its
    /// value there goes back on nothing the app has seen of the record.
    pub(super) async fn let_copies_go(
        &mut self,
        place: &Place,
        files: &BTreeMap<[u8; 32], Opened<HistoryFile>>,
    ) -> Result<(), AppError> {
        // Without the index a later run compares them.
        let (Standing::Whole(index), known) = standing(&self.history_view(), place)? else {
            return Ok(());
        };
        for record in self.kept_deleted(place, &index, known).await? {
            for name in index.files_of(&record.key) {
                let unread = match files.get(&name) {
                    // It wasn't read this time.
                    None => continue,
                    Some(Opened::Closed(why)) => Some(Unusable::new(&self.state, Some(*why))),
                    Some(Opened::Gone) => Some(Unusable::new(&self.state, None)),
                    Some(Opened::File(file)) => {
                        if let Some(filed) = file.record(&record.key)
                            && filed.collection == record.collection
                            && self.accounts_for(&record, filed.value()).await?
                        {
                            self.let_copy_go(&record).await?;
                            break;
                        }
                        None
                    }
                };
                let compared = &mut self.state.compared_copies.kept;
                compared.note(name, &record, unread);
            }
        }
        Ok(())
    }

    /// Whether `value`, of a history file, goes back on nothing the app has seen of `copy`: by the
    /// rules the protocol has for a write of another app (Dispatch spec 8.2), one that builds on
    /// nothing held and one that builds on the copy. What the app has seen is the protocol's mark
    /// with the copy's own value, if there is one, which the mark may go beyond. Where the
    /// protocol keeps none, the value has to be the copy's. A mark that can't be made says
    /// nothing, so the copy stays.
    pub(super) async fn accounts_for(
        &self,
        copy: &SharedRecord,
        value: &[u8],
    ) -> Result<bool, AppError> {
        if copy.divergent {
            return Ok(false);
        }
        let held = copy.content.value();
        let member = Collection::new(&copy.collection, copy.policy.clone());
        let mark = |seen: Option<&[u8]>, value: &[u8]| {
            let (protocols, state) = (&self.protocols, &self.state);
            record_mark(protocols, state, copy.key, &member, value, (seen, seen))
        };
        let stored = self.record_seen(&copy.key).await?;
        let seen = match held {
            Some(held) => match mark(stored.as_deref(), held) {
                Ok(seen) => seen.or(stored),
                Err(_) => return Ok(false),
            },
            None => stored,
        };
        let Some(seen) = seen else {
            return Ok(held == Some(value));
        };
        if mark(Some(&seen), value).is_err() {
            return Ok(false);
        }
        let goes_back = |expected_version, held| {
            let base = WriteBase {
                repair: None,
                expected_version,
                held,
                conditions: Vec::new(),
                written_at_ms: None,
            };
            self.protocols
                .record_regression(&copy.collection, Some(&seen), Some(value), base)
                .is_some()
        };
        Ok(!goes_back(RecordVersion::NONE, false) && !goes_back(copy.version, true))
    }
}
