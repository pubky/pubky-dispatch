//! Letting go what the app keeps of deleted records that a history file accounts for (Dispatch
//! spec 8.2, 10.4).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::history::HistoryFile;
use pubky_dispatch_core::ident::{NamingKey, Policy};
use pubky_dispatch_core::ops::RecordVersion;

use super::super::context::RecordView;
use super::super::records::{Collection, SeenMark, record_mark, seen_key};
use super::super::state::Reader;
use super::super::{
    App, AppError, FeedPosition, ProtocolSet, RecordContent, SharedRecord, WriteBase,
};
use super::Place;
use super::filed::kept_files;
use super::files::{FileAccess, Opened, READS_AT_ONCE, Unusable};
use super::index::{KeptIndex, covers};
use super::run::{FilesFor, Reads, Step, Work};

/// What the app holds of records that a history file lacks. In memory only, so a restart compares
/// them again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct ComparedCopies {
    /// What is kept of deleted records that the file doesn't account for.
    pub(super) kept: Compared,
    /// The finished records whose value the file doesn't have.
    pub(super) finished: Compared,
    /// The finished records, by key and version, of the files that were too large for the
    /// Homeserver, and by its name, without a version, each such file that it had lost.
    pub(super) too_large: BTreeMap<([u8; 32], RecordVersion), Unusable>,
}

impl ComparedCopies {
    /// Record that a file containing `records` was refused as too large by the Homeserver.
    pub(super) fn note_too_large(
        &mut self,
        records: impl IntoIterator<Item = ([u8; 32], RecordVersion)>,
        answer: Unusable,
    ) {
        self.too_large
            .extend(records.into_iter().map(|key| (key, answer)));
    }

    /// Whether a file with the record at `key`, at this version, was too large for the Homeserver.
    pub(super) fn is_too_large(
        &self,
        access: &FileAccess<'_>,
        key: [u8; 32],
        version: RecordVersion,
    ) -> bool {
        let refused = self.too_large.get(&(key, version));
        refused.is_some_and(|answer| access.still_unusable(answer))
    }
}

/// One non-accounting file comparison outcome `(file, record_key, version, unreadable_reason)`.
pub(super) type CopyNote = ([u8; 32], [u8; 32], RecordVersion, Option<Unusable>);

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

    /// Record multiple comparison outcomes in one pass.
    pub(super) fn note_all(&mut self, entries: impl IntoIterator<Item = CopyNote>) {
        self.0
            .extend(entries.into_iter().map(|(f, k, v, u)| ((f, k, v), u)));
    }
}

/// The names of the registered collections that can have records of the history `place`, each
/// once also where several policies share one.
pub(super) fn collections_of(
    protocols: &ProtocolSet,
    identity: &[u8; 32],
    naming: &NamingKey,
    place: &Place,
) -> BTreeSet<String> {
    let collections = protocols.collections().into_iter();
    let members = collections.filter_map(|c| c.at_scope(place.read_scope()));
    let own = members.filter(|member| {
        belongs_to(
            protocols,
            identity,
            naming,
            place,
            &member.name,
            &member.policy,
        )
    });
    own.map(|member| member.name).collect()
}

/// Whether the records of `collection` under `policy` are of the history `place`. A collection
/// whose history the protocol can't have holds up no other history.
pub(super) fn belongs_to(
    protocols: &ProtocolSet,
    identity: &[u8; 32],
    naming: &NamingKey,
    place: &Place,
    collection: &str,
    policy: &Policy,
) -> bool {
    let own = Place::of(protocols, identity, naming, collection, policy);
    matches!(own, Ok(Some(own)) if own.key == place.key)
}

/// Limit a copy's uncompared file list to [`READS_AT_ONCE`], preferring files not yet kept on
/// the device so each batch makes forward progress.
fn prioritize_files_to_compare(
    mut files: Vec<[u8; 32]>,
    on_device: &BTreeSet<[u8; 32]>,
) -> Vec<[u8; 32]> {
    if files.len() > READS_AT_ONCE {
        files.sort_by_key(|name| on_device.contains(name));
        files.truncate(READS_AT_ONCE);
    }
    files
}

/// Single-lookup classification of one opened history file against a deleted record copy.
enum CopyFileMatch<'a> {
    /// The file holds a copy for the record's key and collection.
    Matched(&'a [u8]),
    /// The file lacks the copy or could not be opened (`Some(unusable)`).
    NotAccounted(Option<Unusable>),
}

/// Classify one opened history file against `record` with a single `file.record(&record.key)`
/// lookup.
fn classify_copy_file<'a>(
    certificate: [u8; 32],
    opened: &'a Opened<HistoryFile>,
    record: &SharedRecord,
) -> CopyFileMatch<'a> {
    match opened {
        Opened::Closed(why) => {
            CopyFileMatch::NotAccounted(Some(Unusable::new(certificate, Some(*why))))
        }
        Opened::Gone => CopyFileMatch::NotAccounted(Some(Unusable::new(certificate, None))),
        Opened::File(file) => match file.record(&record.key) {
            Some(filed) if filed.collection == record.collection => {
                CopyFileMatch::Matched(filed.value())
            }
            Some(_) | None => CopyFileMatch::NotAccounted(None),
        },
    }
}

/// Outcome of checking one opened history file against a deleted record copy.
#[cfg(test)]
#[derive(Debug)]
enum CopyFileCheck {
    /// The file accounts for the copy.
    Accounted,
    /// The file lacks the copy or could not be opened (`Some(unusable)`).
    NotAccounted(Option<Unusable>),
}

/// Evaluate one opened history file against `record` without borrowing [`App`].
#[cfg(test)]
fn evaluate_copy_file(
    certificate: [u8; 32],
    opened: &Opened<HistoryFile>,
    record: &SharedRecord,
    accounts_for_value: impl FnOnce(&[u8]) -> Result<bool, AppError>,
) -> Result<CopyFileCheck, AppError> {
    match classify_copy_file(certificate, opened, record) {
        CopyFileMatch::NotAccounted(unread) => Ok(CopyFileCheck::NotAccounted(unread)),
        CopyFileMatch::Matched(value) => {
            if accounts_for_value(value)? {
                Ok(CopyFileCheck::Accounted)
            } else {
                Ok(CopyFileCheck::NotAccounted(None))
            }
        }
    }
}

/// Whether `value`, of a history file, goes back on nothing the app has seen of `copy`, given the
/// already-loaded `stored_seen` mark for `copy.key` and `mark` computing the protocol's seen mark.
pub(super) fn accounts_for_with_seen(
    protocols: &ProtocolSet,
    copy: &SharedRecord,
    stored_seen: Option<Vec<u8>>,
    value: &[u8],
    mark: impl Fn(Option<&[u8]>, &[u8]) -> Result<Option<Vec<u8>>, AppError>,
) -> bool {
    if copy.divergent {
        return false;
    }
    let held = copy.content.value();
    let seen = match held {
        Some(held) => match mark(stored_seen.as_deref(), held) {
            Ok(seen) => seen.or(stored_seen),
            Err(_) => return false,
        },
        None => stored_seen,
    };
    let Some(seen) = seen else {
        // Of a record it only knows as deleted, the app has seen nothing.
        let is_unseen = copy.content == RecordContent::Deleted;
        return is_unseen || held == Some(value);
    };
    goes_on(
        protocols,
        &copy.collection,
        &seen,
        value,
        Some(copy.version),
        |s, v| mark(Some(s), v).map(|_| ()),
    )
}

/// Whether `value`, of a history file, goes back on nothing the app has seen of the record at
/// `key` of `member`, of which it holds nothing.
pub(super) fn is_all_seen(
    view: &RecordView<'_>,
    member: &Collection,
    key: &[u8; 32],
    value: &[u8],
) -> Result<bool, AppError> {
    let seen = view.record_seen(key)?;
    Ok(seen.is_none_or(|seen| {
        goes_on(view.protocols, &member.name, &seen, value, None, |s, v| {
            record_mark(
                view.protocols,
                view.state.meta.identity,
                view.state.naming,
                *key,
                member,
                v,
                (Some(s), Some(s)),
            )
            .map(|_| ())
        })
    }))
}

/// Whether `value` goes back on nothing of `seen`, the mark of the record in `collection`,
/// as a write that builds on nothing held, and as one over the `copy` held at that version.
fn goes_on(
    protocols: &ProtocolSet,
    collection: &str,
    seen: &[u8],
    value: &[u8],
    copy: Option<RecordVersion>,
    check_mark: impl FnOnce(&[u8], &[u8]) -> Result<(), AppError>,
) -> bool {
    if check_mark(seen, value).is_err() {
        return false;
    }
    let mut bases = std::iter::once((RecordVersion::NONE, false)).chain(copy.map(|v| (v, true)));
    bases.all(|(expected_version, held)| {
        let base = WriteBase {
            repair: None,
            expected_version,
            held,
            conditions: Vec::new(),
            written_at_ms: None,
        };
        let back = protocols.record_regression(collection, Some(seen), Some(value), base);
        back.is_none()
    })
}

/// Select deleted records accounted for by `files` (read under `certificate`) and comparison
/// notes to record for files that did not account for a copy.
pub(super) async fn select_accounted_copies(
    view: &RecordView<'_>,
    reader: &Reader,
    place: &Place,
    index: &KeptIndex,
    kept: Vec<SharedRecord>,
    certificate: [u8; 32],
    files: &BTreeMap<[u8; 32], Opened<HistoryFile>>,
) -> Result<(Vec<SharedRecord>, Vec<CopyNote>), AppError> {
    let on_device = kept_files(view, place)?;
    let access = FileAccess::for_place(view.state.cert.hash(), view.state.scope_keys, place);
    let mut accounted = Vec::new();
    let mut noted = Vec::new();
    for record in kept {
        let has_each = view
            .state
            .history
            .compared_copies
            .kept
            .remaining(index, (record.key, record.version), access)
            .all(|name| files.contains_key(&name) || on_device.contains(&name));
        for name in index.listed_in(record.key) {
            let Some(opened) = files.get(&name) else {
                continue;
            };
            let value = match classify_copy_file(certificate, opened, &record) {
                CopyFileMatch::NotAccounted(unread) => {
                    noted.push((name, record.key, record.version, unread));
                    continue;
                }
                CopyFileMatch::Matched(_) if record.divergent => {
                    noted.push((name, record.key, record.version, None));
                    continue;
                }
                CopyFileMatch::Matched(value) => value,
            };
            let stored = reader
                .get::<SeenMark>(&seen_key(&record.key))
                .await?
                .map(|mark| mark.mark);
            let member = Collection::new(&record.collection, record.policy.clone());
            let is_accounted =
                accounts_for_with_seen(view.protocols, &record, stored, value, |from, v| {
                    record_mark(
                        view.protocols,
                        view.state.meta.identity,
                        view.state.naming,
                        record.key,
                        &member,
                        v,
                        (from, from),
                    )
                });
            if is_accounted {
                if has_each {
                    accounted.push(record);
                    break;
                }
            } else {
                noted.push((name, record.key, record.version, None));
            }
        }
    }
    Ok((accounted, noted))
}

impl App {
    /// Read the history files of a deleted record the app keeps something of, by `index`, which the
    /// history record names as far as `known`. That is one file, unless the record moved more than
    /// once, so that no call has the copies of many files to let go. Of more than [`READS_AT_ONCE`]
    /// files a step reads that many, those first that the device doesn't have all of. What was read
    /// stays on the device, so once that has each, one that accounts for the copy lets it go
    /// ([`select_accounted_copies`]).
    pub(super) async fn compare_copies(
        &self,
        place: &Place,
        index: &KeptIndex,
        known: Option<FeedPosition>,
    ) -> Result<Step, AppError> {
        let kept = self.kept_deleted(place, index, known).await?;
        let access = self.file_access(place);
        let mut files = kept.iter().map(|copy| {
            self.state
                .history
                .compared_copies
                .kept
                .remaining(index, (copy.key, copy.version), access)
                .collect::<Vec<_>>()
        });
        let Some(files) = files.find(|files| !files.is_empty()) else {
            return Ok(Step::Done);
        };
        let files = if files.len() > READS_AT_ONCE {
            let on_device = kept_files(&self.history_view(), place)?;
            prioritize_files_to_compare(files, &on_device)
        } else {
            files
        };
        Ok(Step::Task(Work::Read(
            Reads::Files(FilesFor::Listed),
            files,
        )))
    }

    /// The keys of the records of the history `place` that the app knows only as deleted: what a
    /// device gets of one that was written and moved while it was away.
    pub(super) async fn only_deleted(&self, place: &Place) -> Result<Vec<[u8; 32]>, AppError> {
        let mut keys = Vec::new();
        let (identity, naming) = (&self.state.meta.identity, &self.state.naming);
        for name in collections_of(&self.protocols, identity, naming, place) {
            let mut records = self.records().records_listed_for_care(&name).await?;
            records.retain(|(record, _)| {
                record.content == RecordContent::Deleted
                    && belongs_to(
                        &self.protocols,
                        identity,
                        naming,
                        place,
                        &record.collection,
                        &record.policy,
                    )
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
    pub(super) async fn kept_deleted(
        &self,
        place: &Place,
        index: &KeptIndex,
        known: Option<FeedPosition>,
    ) -> Result<Vec<SharedRecord>, AppError> {
        let mut kept = Vec::new();
        let (identity, naming) = (&self.state.meta.identity, &self.state.naming);
        for name in collections_of(&self.protocols, identity, naming, place) {
            for (record, _) in self.records().records_listed_for_care(&name).await? {
                let is_kept = match &record.content {
                    RecordContent::Deleted => !record.flagged && !record.not_taken,
                    content => record.deleted && content.value().is_some(),
                };
                if !is_kept
                    || record.divergent
                    || index.listed_in(record.key).next().is_none()
                    || !belongs_to(
                        &self.protocols,
                        identity,
                        naming,
                        place,
                        &record.collection,
                        &record.policy,
                    )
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

    #[test]
    fn test_prioritize_files_to_compare_prefers_off_device_and_evaluate_copy_file_classifies_outcomes()
     {
        use super::{
            BTreeSet, CopyFileCheck, HistoryFile, Opened, Policy, READS_AT_ONCE, RecordContent,
            SharedRecord, evaluate_copy_file, prioritize_files_to_compare,
        };

        let files: Vec<[u8; 32]> = (0..12_u8).map(|i| [i; 32]).collect();
        let on_device = BTreeSet::from([[0; 32], [1; 32], [2; 32], [3; 32]]);
        let picked = prioritize_files_to_compare(files, &on_device);
        assert_eq!(picked.len(), READS_AT_ONCE);
        assert!(picked.iter().all(|name| !on_device.contains(name)));

        let key = [0xAA; 32];
        let cert = [0xBB; 32];
        let record = SharedRecord {
            key,
            collection: "sample.items".into(),
            policy: Policy::new("sample-a", &["sample-a"]),
            version: RecordVersion {
                generation: 1,
                version: 2,
            },
            authenticated: true,
            writer: [0x12; 16],
            written_at_ms: None,
            content: RecordContent::Deleted,
            doubtful: false,
            flagged: false,
            not_taken: false,
            may_be_deleted: false,
            deleted: true,
            deleted_as_held: false,
            different_write_at_held_version: false,
            divergent: false,
        };

        let mut matching = HistoryFile::default();
        matching.add("sample.items", key, br#"{"ok":1}"#).unwrap();
        assert!(matches!(
            evaluate_copy_file(cert, &Opened::File(matching), &record, |v| Ok(
                v == br#"{"ok":1}"#
            ))
            .unwrap(),
            CopyFileCheck::Accounted
        ));

        let mut wrong_coll = HistoryFile::default();
        wrong_coll.add("other.items", key, br#"{"ok":1}"#).unwrap();
        assert!(matches!(
            evaluate_copy_file(cert, &Opened::File(wrong_coll), &record, |_| Ok(true)).unwrap(),
            CopyFileCheck::NotAccounted(None)
        ));

        assert!(matches!(
            evaluate_copy_file(cert, &Opened::Closed(Closed::Key(7)), &record, |_| Ok(true))
                .unwrap(),
            CopyFileCheck::NotAccounted(Some(u)) if u.closed == Some(Closed::Key(7))
        ));
        assert!(matches!(
            evaluate_copy_file(cert, &Opened::Gone, &record, |_| Ok(true)).unwrap(),
            CopyFileCheck::NotAccounted(Some(u)) if u.closed.is_none()
        ));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_select_accounted_copies_uses_async_reader_and_skips_non_matching_or_divergent() {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::thread::ThreadId;

        use pubky_dispatch_core::history::{Index, ListedFile};
        use pubky_dispatch_core::ident::NamingKey;
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::{
            AppCert, AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox,
        };

        use super::super::super::checked::CheckedWrites;
        use super::super::super::context::{ContextState, RecordView};
        use super::super::super::feed::FeedState;
        use super::super::super::records::{Collection, seen_key};
        use super::super::super::state::{Cursor, Meta, Reader};
        use super::super::super::{ProtocolSet, RecordTarget};
        use super::super::{Absences, HistoryCache, Place};
        use super::{
            HistoryFile, KeptIndex, Opened, Policy, RecordContent, RecordVersion, SharedRecord,
            select_accounted_copies,
        };
        use crate::error::StoreError;
        use crate::store::{
            AcquireOutcome, CommitOutcome, KeyValue, MemoryStore, ReadOnly, StateStore,
            StoreHandle, StoreOwner, WriteBatch,
        };
        use crate::testing::{ProtocolSpec, TestProtocol};

        struct TrackedSeenStore {
            inner: Arc<MemoryStore>,
            target: Vec<u8>,
            seen_gets: AtomicUsize,
            seen_threads: Mutex<Vec<ThreadId>>,
        }

        impl StateStore for TrackedSeenStore {
            fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
                if key == self.target.as_slice() {
                    self.seen_gets.fetch_add(1, Ordering::SeqCst);
                    self.seen_threads
                        .lock()
                        .unwrap()
                        .push(std::thread::current().id());
                }
                self.inner.get(ns, key)
            }
            fn scan(
                &self,
                ns: &str,
                prefix: &[u8],
                after: Option<&[u8]>,
                limit: u32,
            ) -> Result<Vec<KeyValue>, StoreError> {
                self.inner.scan(ns, prefix, after, limit)
            }
            fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
                self.inner.commit(batch)
            }
            fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
                self.inner.acquire(ns, owner)
            }
            fn commit_if(
                &self,
                ns: &str,
                owner: StoreOwner,
                batch: WriteBatch,
            ) -> Result<CommitOutcome, StoreError> {
                self.inner.commit_if(ns, owner, batch)
            }
        }

        let ns = "client/history-copies-async";
        let id_key = IdentityKey::from_secret([51; 32]);
        let app_keys = AppKeys::from_secrets([52; 32], [53; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample-a".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let own_doc = IdentityDoc::sign(
            &id_key,
            IdentityBody::first(
                id_key.public(),
                [0; 16],
                Inbox::new("https://dispatch.example", [9; 32]),
                IdentityPolicy::default(),
            ),
        )
        .unwrap();
        let meta = Meta {
            identity: id_key.public(),
            app_id: app_keys.app_id_bytes(),
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
            generation: 1,
        };
        let naming = NamingKey::from_bytes([7; 32]);
        let scope_keys = ScopeKeys::default();
        let checked = CheckedWrites::default();
        let cursor = Cursor {
            generation: 1,
            ..Cursor::default()
        };
        let feed = FeedState::for_join();
        let history = HistoryCache::default();
        let absences = Absences::default();
        let protocols = ProtocolSet::from(Arc::new(TestProtocol::new(ProtocolSpec {
            name: "sample".into(),
            accepts: vec!["sample.note".into()],
            ..ProtocolSpec::default()
        })));
        let place = Place {
            target: RecordTarget::new(
                Collection::new(
                    "sample.history",
                    Policy::new("sample-a", &["sample-a"]).permanent(None),
                ),
                b"h",
            ),
            key: [0x33; 32],
            folder: "hist".into(),
        };

        let key = [0xAA; 32];
        let file_name = [0x44; 32];
        let listed = ListedFile::new(file_name, [&key]).unwrap();
        let update = Index::with_files(None, [&listed], None).unwrap().unwrap();
        let root = update.root(&[[0x10; 32]]).unwrap();
        let core_index = Index::new(root, update.pages).unwrap();
        let index = KeptIndex::open([0x20; 32], &core_index, &[], None);

        let backing = Arc::new(MemoryStore::new());
        let tracked = Arc::new(TrackedSeenStore {
            inner: Arc::clone(&backing),
            target: seen_key(&key).into_bytes(),
            seen_gets: AtomicUsize::new(0),
            seen_threads: Mutex::new(Vec::new()),
        });
        let reader = Reader::new(
            ns,
            StoreHandle::blocking(Arc::clone(&tracked) as Arc<dyn StateStore>),
        );
        let view = RecordView::for_history(
            ContextState {
                meta: &meta,
                cert: &cert,
                own_doc: &own_doc,
                naming: &naming,
                scope_keys: &scope_keys,
                checked: &checked,
                cursor: &cursor,
                service_time: None,
                feed: &feed,
                history: &history,
                restore_active: false,
                chain_gap: false,
                keys_deleted: false,
            },
            &protocols,
            ReadOnly::new(backing.as_ref()),
            ns,
            &absences,
        );

        let make_record = |divergent: bool| SharedRecord {
            key,
            collection: "sample.items".into(),
            policy: Policy::new("sample-a", &["sample-a"]),
            version: RecordVersion {
                generation: 1,
                version: 2,
            },
            authenticated: true,
            writer: [0x12; 16],
            written_at_ms: None,
            content: RecordContent::Deleted,
            doubtful: false,
            flagged: false,
            not_taken: false,
            may_be_deleted: false,
            deleted: true,
            deleted_as_held: false,
            different_write_at_held_version: false,
            divergent,
        };

        // 1. Matching non-divergent file reads `seen_key` via `StoreHandle::blocking` on a
        // blocking worker thread (distinct from the caller thread) and accounts for the copy.
        let mut matching = HistoryFile::default();
        matching.add("sample.items", key, br#"{"ok":1}"#).unwrap();
        let files = BTreeMap::from([(file_name, Opened::File(matching.clone()))]);
        let caller_thread = std::thread::current().id();
        let (accounted, noted) = select_accounted_copies(
            &view,
            &reader,
            &place,
            &index,
            vec![make_record(false)],
            cert.hash(),
            &files,
        )
        .await
        .unwrap();
        assert_eq!(accounted.len(), 1);
        assert!(noted.is_empty());
        assert_eq!(tracked.seen_gets.load(Ordering::SeqCst), 1);
        let threads = tracked.seen_threads.lock().unwrap().clone();
        assert_eq!(threads.len(), 1);
        assert_ne!(threads[0], caller_thread);

        // 2. Closed, Gone, missing key, wrong collection, and divergent record perform zero
        // `seen_key` reads and emit the expected `CopyNote`s.
        tracked.seen_gets.store(0, Ordering::SeqCst);
        let missing = HistoryFile::default();
        let mut wrong_coll = HistoryFile::default();
        wrong_coll.add("other.items", key, br#"{"ok":1}"#).unwrap();

        let cases = [
            (
                Opened::Closed(Closed::Key(7)),
                false,
                Some(Some(Closed::Key(7))),
            ),
            (Opened::Gone, false, Some(None)),
            (Opened::File(missing), false, None),
            (Opened::File(wrong_coll), false, None),
            (Opened::File(matching), true, None),
        ];
        for (opened, divergent, expected_closed) in cases {
            let files = BTreeMap::from([(file_name, opened)]);
            let (accounted, noted) = select_accounted_copies(
                &view,
                &reader,
                &place,
                &index,
                vec![make_record(divergent)],
                cert.hash(),
                &files,
            )
            .await
            .unwrap();
            assert!(accounted.is_empty());
            assert_eq!(noted.len(), 1);
            assert_eq!(
                (noted[0].0, noted[0].1, noted[0].2),
                (
                    file_name,
                    key,
                    RecordVersion {
                        generation: 1,
                        version: 2,
                    },
                )
            );
            assert_eq!(noted[0].3.map(|u| u.closed), expected_closed);
        }
        assert_eq!(tracked.seen_gets.load(Ordering::SeqCst), 0);
    }
}
