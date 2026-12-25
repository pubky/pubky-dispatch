//! Letting copies go that a history file accounts for (Dispatch spec 8.2, 10.4).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::StoredKind;
use pubky_dispatch_core::ops::RecordVersion;

use super::super::records::{Collection, record_mark};
use super::super::{App, AppError, AppState, FeedPosition, SharedRecord, WriteBase};
use super::Place;
use super::files::{Opened, READS_AT_ONCE, Unusable};
use super::index::{KeptIndex, Standing, covers, gone_at, standing};
use super::run::{Step, Work};

/// The copies that a history file doesn't account for: the file, the record's key and the version
/// of the copy, with why nothing came of the file, if the app hasn't read it. A file never
/// changes, so one read isn't read again for the same copy, and another isn't while that lasts.
/// In memory only, so a restart compares them again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct ComparedCopies(
    BTreeMap<([u8; 32], [u8; 32], RecordVersion), Option<Unusable>>,
);

impl ComparedCopies {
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

    /// Note that `file` doesn't account for `copy`, or, `unread`, that the app hasn't got it.
    pub(super) fn note(&mut self, file: [u8; 32], copy: &SharedRecord, unread: Option<Unusable>) {
        self.0.insert((file, copy.key, copy.version), unread);
    }
}

impl App {
    /// Read the history files of the copies kept over a delete, by `index`, which the history
    /// record names as far as `known`.
    pub(super) async fn compare_copies(
        &self,
        place: &Place,
        index: &KeptIndex,
        known: Option<FeedPosition>,
    ) -> Result<Step, AppError> {
        let compared = &self.state.compared_copies;
        let mut files = BTreeSet::new();
        for copy in self.kept_copies(place, known).await? {
            let mut listed = index.files_of(&copy.key);
            listed.retain(|file| !compared.has(&self.state, place, file, &copy));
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

    /// The copies this app keeps over a delete, of records of the history `place`, but for those
    /// no file can account for: a divergent one, and one whose value the app can't read. One found
    /// gone later than `known`, as far as the app knows the history record, waits too: the record
    /// may have moved again since, to a file the index on the device doesn't name.
    async fn kept_copies(
        &self,
        place: &Place,
        known: Option<FeedPosition>,
    ) -> Result<Vec<SharedRecord>, AppError> {
        let mut copies = Vec::new();
        for name in self.collection_names() {
            for record in self.records_needing_care(&name).await? {
                let comparable = !record.divergent && record.content.value().is_some();
                if !record.deleted || !comparable || record.key == place.key {
                    continue;
                }
                let gone = gone_at(&self.history_view(), &record.collection, &record.key)?;
                if !covers(&self.state, known, gone) {
                    continue;
                }
                // A collection whose history the protocol can't have holds up no other history.
                let own = self.place_of(&record.collection, &record.policy);
                if matches!(own, Ok(Some(own)) if own.key == place.key) {
                    copies.push(record);
                }
            }
        }
        Ok(copies)
    }

    /// Let each copy go that one of these files, read under `certificate`, accounts for: its value
    /// there goes back on nothing the app has seen of the record.
    pub(super) async fn let_copies_go(
        &mut self,
        place: &Place,
        certificate: [u8; 32],
        files: Vec<([u8; 32], Option<Vec<u8>>)>,
    ) -> Result<(), AppError> {
        // Without the index a later run compares them.
        let (Standing::Whole(index), known) = standing(&self.history_view(), place)? else {
            return Ok(());
        };
        let files: BTreeMap<_, _> = files
            .into_iter()
            .map(|(name, bytes)| {
                let file = self.state.open_history_file(place, &name, bytes.as_deref());
                (name, file)
            })
            .collect();
        for copy in self.kept_copies(place, known).await? {
            for name in index.files_of(&copy.key) {
                let unread = match files.get(&name) {
                    // It wasn't read this time.
                    None => continue,
                    Some(Opened::Closed(why)) => Some(Unusable::new(certificate, Some(*why))),
                    Some(Opened::Gone) => Some(Unusable::new(certificate, None)),
                    Some(Opened::File(file)) => {
                        if let Some(filed) = file.record(&copy.key)
                            && filed.collection == copy.collection
                            && self.accounts_for(&copy, filed.value()).await?
                        {
                            self.let_copy_go(&copy).await?;
                            break;
                        }
                        None
                    }
                };
                self.state.compared_copies.note(name, &copy, unread);
            }
        }
        Ok(())
    }

    /// Whether `value`, of a history file, goes back on nothing the app has seen of `copy`: by the
    /// rules the protocol has for a write of another app (Dispatch spec 8.2), one that builds on
    /// nothing held and one that builds on the copy. What the app has seen is the protocol's mark
    /// with the copy's own value, which the mark may go beyond. Where the protocol keeps none, the
    /// value has to be the copy's. A mark that can't be made says nothing, so the copy stays.
    pub(super) async fn accounts_for(
        &self,
        copy: &SharedRecord,
        value: &[u8],
    ) -> Result<bool, AppError> {
        let Some(held) = copy.content.value().filter(|_| !copy.divergent) else {
            return Ok(false);
        };
        let member = Collection::new(&copy.collection, copy.policy.clone());
        let mark = |seen: Option<&[u8]>, value: &[u8]| {
            let (protocols, state) = (&self.protocols, &self.state);
            record_mark(protocols, state, copy.key, &member, value, (seen, seen))
        };
        let stored = self.record_seen(&copy.key).await?;
        let Ok(seen) = mark(stored.as_deref(), held) else {
            return Ok(false);
        };
        let Some(seen) = seen.or(stored) else {
            return Ok(held == value);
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
