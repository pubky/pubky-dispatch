//! Letting go what the app keeps of deleted records that a history file accounts for (Dispatch
//! spec 8.2, 10.4).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::HistoryFile;
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::ops::RecordVersion;

use super::super::context::RecordView;
use super::super::records::{Collection, record_mark};
use super::super::{App, AppError, FeedPosition, RecordContent, SharedRecord, WriteBase};
use super::Place;
use super::filed::kept_files;
use super::files::{FileAccess, Opened, READS_AT_ONCE, Unusable};
use super::index::{KeptIndex, Standing, covers, standing};
use super::run::{FilesFor, Reads, Step, Work};

/// What the app holds of records that a history file lacks. In memory only, so a restart compares
/// them again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct ComparedCopies {
    /// What is kept of deleted records that the file doesn't account for.
    kept: Compared,
    /// The finished records whose value the file doesn't have.
    pub(super) finished: Compared,
    /// The finished records, by key and version, of the files that were too large for the
    /// Homeserver, and by its name, without a version, each such file that it had lost.
    pub(super) too_large: BTreeMap<([u8; 32], RecordVersion), Unusable>,
}

/// Files by the record's key and the version of the copy each was compared with, with why nothing
/// came of the file, if the app hasn't read it. A file never changes, so one read isn't read again
/// for the same copy, and another isn't while that lasts.
#[derive(Clone, Debug, Default)]
pub(super) struct Compared(BTreeMap<([u8; 32], [u8; 32], RecordVersion), Option<Unusable>>);

impl Compared {
    /// Only the current root can account for a copy. Check each candidate again when
    /// the copy changes or a previously unreadable file may now be readable.
    pub(super) fn remaining(
        &self,
        index: &KeptIndex,
        (key, version): ([u8; 32], RecordVersion),
        access: FileAccess<'_>,
    ) -> impl Iterator<Item = [u8; 32]> {
        index
            .listed_in(key)
            .filter(move |file| self.needs_read(*file, key, version, &access))
    }

    fn needs_read(
        &self,
        file: [u8; 32],
        key: [u8; 32],
        version: RecordVersion,
        access: &FileAccess<'_>,
    ) -> bool {
        match self.0.get(&(file, key, version)) {
            None => true,
            Some(None) => false,
            Some(Some(answer)) => !access.still_unusable(answer),
        }
    }

    /// Note that `file` lacks `copy`, or, `unread`, that the app hasn't got it.
    pub(super) fn note(&mut self, file: [u8; 32], copy: &SharedRecord, unread: Option<Unusable>) {
        self.0.insert((file, copy.key, copy.version), unread);
    }
}

impl App {
    /// Read the history files of a deleted record the app keeps something of, by `index`, which the
    /// history record names as far as `known`. That is one file, unless the record moved more than
    /// once, so that no call has the copies of many files to let go. Of more than [`READS_AT_ONCE`]
    /// files a step reads that many, those first that the device doesn't have all of. What was read
    /// stays on the device, so once that has each, one that accounts for the copy lets it go
    /// ([`App::let_copies_go`]).
    pub(super) async fn compare_copies(
        &self,
        place: &Place,
        index: &KeptIndex,
        known: Option<FeedPosition>,
    ) -> Result<Step, AppError> {
        let kept = self.kept_deleted(place, index, known).await?;
        let mut files = kept
            .iter()
            .map(|copy| self.uncompared(place, index, copy).collect::<Vec<_>>());
        let Some(mut files) = files.find(|files| !files.is_empty()) else {
            return Ok(Step::Done);
        };
        if files.len() > READS_AT_ONCE {
            let on_device = kept_files(&self.history_view(), place)?;
            files.sort_by_key(|name| on_device.contains(name));
            files.truncate(READS_AT_ONCE);
        }
        let reads = Reads::Files(FilesFor::Listed);
        Ok(Step::Task(Work::Read(reads, files)))
    }

    /// The files `index` lists the record of `copy` in that it is still to be compared with.
    fn uncompared<'a>(
        &'a self,
        place: &'a Place,
        index: &KeptIndex,
        copy: &SharedRecord,
    ) -> impl Iterator<Item = [u8; 32]> {
        self.state.history.compared_copies.kept.remaining(
            index,
            (copy.key, copy.version),
            FileAccess::new(&self.state, place),
        )
    }

    /// The names of the registered collections that can have records of the history `place`, each
    /// once also where several policies share one.
    pub(super) fn collections_of(&self, place: &Place) -> BTreeSet<String> {
        let collections = self.protocols.collections().into_iter();
        let members = collections.filter_map(|c| c.at_scope(place.read_scope()));
        let own = members.filter(|member| self.belongs_to(place, &member.name, &member.policy));
        own.map(|member| member.name).collect()
    }

    /// Whether the records of `collection` under `policy` are of the history `place`. A collection
    /// whose history the protocol can't have holds up no other history.
    pub(super) fn belongs_to(&self, place: &Place, collection: &str, policy: &Policy) -> bool {
        let own = self.place_of(collection, policy);
        matches!(own, Ok(Some(own)) if own.key == place.key)
    }

    /// The keys of the records of the history `place` that the app knows only as deleted: what a
    /// device gets of one that was written and moved while it was away.
    pub(super) async fn only_deleted(&self, place: &Place) -> Result<Vec<[u8; 32]>, AppError> {
        let mut keys = Vec::new();
        for name in self.collections_of(place) {
            let mut records = self.records_listed_for_care(&name).await?;
            records.retain(|(record, _)| {
                record.content == RecordContent::Deleted
                    && self.belongs_to(place, &record.collection, &record.policy)
            });
            keys.extend(records.into_iter().map(|(record, _)| record.key));
        }
        Ok(keys)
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
        for name in self.collections_of(place) {
            for (record, _) in self.records_listed_for_care(&name).await? {
                let is_kept = match &record.content {
                    RecordContent::Deleted => !record.flagged && !record.not_taken,
                    content => record.deleted && content.value().is_some(),
                };
                if !is_kept
                    || record.divergent
                    || index.listed_in(record.key).next().is_none()
                    || !self.belongs_to(place, &record.collection, &record.policy)
                {
                    continue;
                }
                if covers(&self.history_view(), known, &record.collection, &record.key)? {
                    kept.push(record);
                }
            }
        }
        Ok(kept)
    }

    /// Let what the app keeps of each deleted record go that one of these files, read under
    /// `certificate`, accounts for: its value there goes back on nothing the app has seen of the
    /// record. One that is listed in another file too, which neither is one of these nor all on the
    /// device, waits for that, since the device is to have each. All that go do so together
    /// ([`App::let_all_go`]).
    pub(super) async fn let_copies_go(
        &mut self,
        place: &Place,
        certificate: [u8; 32],
        files: &BTreeMap<[u8; 32], Opened<HistoryFile>>,
    ) -> Result<(), AppError> {
        // Without the index a later run compares them.
        let (Standing::Whole(index), known) = standing(&self.history_view(), place)? else {
            return Ok(());
        };
        let on_device = kept_files(&self.history_view(), place)?;
        let mut accounted = Vec::new();
        for record in self.kept_deleted(place, &index, known).await? {
            let has_each = self
                .uncompared(place, &index, &record)
                .all(|name| files.contains_key(&name) || on_device.contains(&name));
            for name in index.listed_in(record.key) {
                let unread = match files.get(&name) {
                    // It wasn't read this time.
                    None => continue,
                    Some(Opened::Closed(why)) => Some(Unusable::new(certificate, Some(*why))),
                    Some(Opened::Gone) => Some(Unusable::new(certificate, None)),
                    Some(Opened::File(file)) => {
                        if let Some(filed) = file.record(&record.key)
                            && filed.collection == record.collection
                            && self.accounts_for(&record, filed.value()).await?
                        {
                            if has_each {
                                accounted.push(record);
                                break;
                            }
                            continue;
                        }
                        None
                    }
                };
                let compared = &mut self.state.history.compared_copies.kept;
                compared.note(name, &record, unread);
            }
        }
        self.let_all_go(&accounted).await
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
            // Of a record it only knows as deleted, the app has seen nothing.
            let is_unseen = copy.content == RecordContent::Deleted;
            return Ok(is_unseen || held == Some(value));
        };
        Ok(self.goes_on(&member, &copy.key, &seen, value, Some(copy.version)))
    }

    /// Whether `value`, of a history file, goes back on nothing the app has seen of the record at
    /// `key` of `member`, of which it holds nothing.
    pub(super) fn is_all_seen(
        &self,
        view: &RecordView<'_>,
        member: &Collection,
        key: &[u8; 32],
        value: &[u8],
    ) -> Result<bool, AppError> {
        let seen = view.record_seen(key)?;
        Ok(seen.is_none_or(|seen| self.goes_on(member, key, &seen, value, None)))
    }

    /// Whether `value` goes back on nothing of `seen`, the mark of the record at `key` of `member`,
    /// as a write that builds on nothing held, and as one over the `copy` held at that version.
    fn goes_on(
        &self,
        member: &Collection,
        key: &[u8; 32],
        seen: &[u8],
        value: &[u8],
        copy: Option<RecordVersion>,
    ) -> bool {
        let from = (Some(seen), Some(seen));
        if record_mark(&self.protocols, &self.state, *key, member, value, from).is_err() {
            return false;
        }
        let mut bases =
            std::iter::once((RecordVersion::NONE, false)).chain(copy.map(|v| (v, true)));
        bases.all(|(expected_version, held)| {
            let base = WriteBase {
                repair: None,
                expected_version,
                held,
                conditions: Vec::new(),
                written_at_ms: None,
            };
            let (name, value) = (&member.name, Some(value));
            let back = self
                .protocols
                .record_regression(name, Some(seen), value, base);
            back.is_none()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::files::Closed;
    use super::{Compared, FileAccess, RecordVersion, Unusable};
    use pubky_dispatch_core::keys::{ScopeKey, ScopeKeys};

    #[test]
    fn test_history_rechecks_a_file_when_the_copy_or_read_access_changes() {
        let file = [1; 32];
        let key = [2; 32];
        let held = RecordVersion {
            generation: 1,
            version: 3,
        };
        let keys = ScopeKeys {
            keys: vec![ScopeKey {
                data_epoch: 4,
                scope: "tasks".into(),
                key: [5; 32],
            }],
        };
        let access = FileAccess {
            certificate: [6; 32],
            keys: &keys,
            scope: "tasks",
        };
        let mut compared = Compared::default();
        assert!(compared.needs_read(file, key, held, &access));

        // This exact copy was absent from an immutable file.
        compared.0.insert((file, key, held), None);
        assert!(!compared.needs_read(file, key, held, &access));
        let renewed = FileAccess {
            certificate: [7; 32],
            ..access
        };
        assert!(!compared.needs_read(file, key, held, &renewed));
        let newer = RecordVersion { version: 4, ..held };
        assert!(compared.needs_read(file, key, newer, &access));
        assert!(compared.needs_read(file, [3; 32], held, &access));

        // A missing key only prevents a retry until the matching scope and epoch arrive.
        let closed = Unusable::new(access.certificate, Some(Closed::Key(4)));
        compared.0.insert((file, key, held), Some(closed));
        let other = FileAccess {
            scope: "other",
            ..access
        };
        assert!(!compared.needs_read(file, key, held, &other));
        assert!(compared.needs_read(file, key, held, &access));

        let later = Unusable::new(access.certificate, Some(Closed::Key(5)));
        compared.0.insert((file, key, held), Some(later));
        assert!(!compared.needs_read(file, key, held, &access));

        let gone = Unusable::new(access.certificate, None);
        compared.0.insert((file, key, held), Some(gone));
        assert!(!compared.needs_read(file, key, held, &access));
        assert!(compared.needs_read(file, key, held, &renewed));
    }
}
