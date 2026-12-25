//! Letting copies go that a history file accounts for (Dispatch spec 8.2, 10.4).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::StoredKind;
use pubky_dispatch_core::ops::RecordVersion;

use super::super::records::{Collection, refuse_unmarkable};
use super::super::{App, AppError, SharedRecord, WriteBase};
use super::Place;
use super::files::{Opened, READS_AT_ONCE};
use super::index::{KeptIndex, Standing, standing};
use super::run::{Step, Work};

/// The copies that a history file doesn't account for: the file, the record's key and the version
/// of the copy. A file never changes, so none is read again for the same copy. In memory only, so
/// a restart compares them again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct ComparedCopies(BTreeSet<([u8; 32], [u8; 32], RecordVersion)>);

impl App {
    /// Read the history files of the copies kept over a delete.
    pub(super) async fn compare_copies(
        &self,
        place: &Place,
        index: &KeptIndex,
    ) -> Result<Step, AppError> {
        let compared = &self.state.compared_copies.0;
        let mut files = BTreeSet::new();
        for copy in self.kept_copies(place).await? {
            let mut listed = index.files_of(&copy.key);
            listed.retain(|file| !compared.contains(&(*file, copy.key, copy.version)));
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
    /// no file can account for: a divergent one, and one whose value the app can't read.
    async fn kept_copies(&self, place: &Place) -> Result<Vec<SharedRecord>, AppError> {
        let mut copies = Vec::new();
        for name in self.collection_names() {
            for record in self.records_needing_care(&name).await? {
                let comparable = !record.divergent && record.content.value().is_some();
                if !record.deleted || !comparable || record.key == place.key {
                    continue;
                }
                let member = Collection::new(&record.collection, record.policy.clone());
                if self
                    .place_of(&member.name, &member.policy)?
                    .is_some_and(|p| p.key == place.key)
                {
                    copies.push(record);
                }
            }
        }
        Ok(copies)
    }

    /// Let each copy go that one of these files accounts for: its value there goes back on
    /// nothing the app has seen of the record.
    pub(super) async fn let_copies_go(
        &mut self,
        place: &Place,
        files: Vec<([u8; 32], Option<Vec<u8>>)>,
    ) -> Result<(), AppError> {
        // Without the index a later run compares them.
        let (Standing::Whole(index), _) = standing(&self.history_view(), place)? else {
            return Ok(());
        };
        let files: BTreeMap<_, _> = files
            .into_iter()
            .map(|(name, bytes)| {
                let file = self.open_history_file(place, &name, bytes.as_deref());
                (name, file)
            })
            .collect();
        for copy in self.kept_copies(place).await? {
            for name in index.files_of(&copy.key) {
                let Some(file) = files.get(&name) else {
                    continue;
                };
                if let Opened::File(file) = file
                    && let Some(filed) = file.record(&copy.key)
                    && filed.collection == copy.collection
                    && self.accounts_for(&copy, filed.value()).await?
                {
                    self.let_copy_go(&copy).await?;
                    break;
                }
                let compared = &mut self.state.compared_copies.0;
                compared.insert((name, copy.key, copy.version));
            }
        }
        Ok(())
    }

    /// Whether `value`, of a history file, goes back on nothing the app has seen of `copy`, by
    /// the rules the protocol has for a write of another app that builds on nothing held
    /// (Dispatch spec 8.2).
    async fn accounts_for(&self, copy: &SharedRecord, value: &[u8]) -> Result<bool, AppError> {
        if copy.content.value() == Some(value) {
            return Ok(true);
        }
        let collection = &copy.collection;
        // The copy itself is what the app has seen where the protocol's mark wasn't kept.
        let seen = match self.record_seen(&copy.key).await? {
            Some(seen) => Some(seen),
            None => self
                .protocols
                .record_seen(collection, None, copy.content.value()),
        };
        let Some(seen) = seen else {
            return Ok(false);
        };
        let member = Collection::new(collection, copy.policy.clone());
        let marked = refuse_unmarkable(
            &self.protocols,
            &self.state,
            copy.key,
            &member,
            value,
            Some(&seen),
        );
        if marked.is_err() {
            return Ok(false);
        }
        let base = WriteBase {
            repair: None,
            expected_version: RecordVersion::NONE,
            held: false,
            conditions: Vec::new(),
            written_at_ms: None,
        };
        let regression =
            self.protocols
                .record_regression(collection, Some(&seen), Some(value), base);
        Ok(regression.is_none())
    }
}
