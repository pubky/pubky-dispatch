//! The index of the held records by their collection (`recc/`): what it saves a read, and
//! that it never differs from the records. Also the list of those needing care (`rcare/`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use super::*;
use crate::app::records::{
    HeldRecord, HeldRow, LIST_DUE, collection_prefix, previous, record_key_of,
};
use crate::app::state::SCAN_PAGE;
use crate::app::uploaded::{DIVERGENT_PREFIX, divergent_key};
use crate::error::StoreError;
use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner, WriteBatch};

/// A store that counts its reads and the value bytes they return.
#[derive(Default)]
pub(super) struct Counting {
    inner: MemoryStore,
    scans: AtomicU64,
    index_scans: AtomicU64,
    divergence_scans: AtomicU64,
    gets: AtomicU64,
    bytes: AtomicU64,
}

/// What a [`Counting`] store served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Reads {
    pub(super) scans: u64,
    pub(super) index_scans: u64,
    divergence_scans: u64,
    pub(super) gets: u64,
    bytes: u64,
}

impl Counting {
    /// What was read since the last call.
    pub(super) fn take(&self) -> Reads {
        Reads {
            scans: self.scans.swap(0, SeqCst),
            index_scans: self.index_scans.swap(0, SeqCst),
            divergence_scans: self.divergence_scans.swap(0, SeqCst),
            gets: self.gets.swap(0, SeqCst),
            bytes: self.bytes.swap(0, SeqCst),
        }
    }

    fn count(&self, value: &[u8]) {
        self.bytes.fetch_add(value.len() as u64, SeqCst);
    }
}

impl StateStore for Counting {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.gets.fetch_add(1, SeqCst);
        let value = self.inner.get(ns, key)?;
        self.count(value.as_deref().unwrap_or_default());
        Ok(value)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<KeyValue>, StoreError> {
        self.scans.fetch_add(1, SeqCst);
        if prefix.starts_with(b"recc/") {
            self.index_scans.fetch_add(1, SeqCst);
        } else if prefix == DIVERGENT_PREFIX.as_bytes() {
            self.divergence_scans.fetch_add(1, SeqCst);
        }
        let page = self.inner.scan(ns, prefix, after, limit)?;
        page.iter().for_each(|(_, value)| self.count(value));
        Ok(page)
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

/// The ordinary collection `sample.many<n>`.
fn many(n: usize) -> Collection {
    Collection::new(&format!("sample.many{n}"), items().policy)
}

/// An app on `store` whose protocol has `collections`.
pub(super) async fn wallet_on(
    s: &Setup,
    store: Arc<dyn StateStore>,
    collections: Vec<Collection>,
) -> App {
    *s.protocol.collections.lock().unwrap() = Some(collections);
    Box::pin(App::join(
        s.env_on(store),
        s.protocol.clone(),
        World::config(),
        s.approve(&app_keys("wallet"), &ALL_PERMISSIONS),
    ))
    .await
    .unwrap()
}

async fn load_on(s: &Setup, store: Arc<dyn StateStore>, app_id: [u8; 16]) -> App {
    Box::pin(App::load(
        s.env_on(store),
        s.protocol.clone(),
        World::config(),
        app_id,
    ))
    .await
    .unwrap()
}

/// Write `count` records of `pad` more bytes in `collection`, their keys in store order.
pub(super) async fn fill(
    app: &mut App,
    collection: &Collection,
    count: usize,
    pad: usize,
) -> Vec<[u8; 32]> {
    let value = json!({ "items": ["a"], "pad": "x".repeat(pad) }).to_string();
    let mut keys = Vec::new();
    for n in 0..count {
        let target = RecordTarget::new(collection.clone(), format!("n{n}").as_bytes());
        let written = app
            .put_record(&target, value.as_bytes(), vec![])
            .await
            .unwrap();
        keys.push(written.key);
    }
    keys.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
    keys
}

async fn keys_of(app: &App, collection: &Collection) -> Vec<[u8; 32]> {
    let held = app.records_of(&collection.name).await.unwrap();
    assert!(held.iter().all(|r| r.collection == collection.name));
    held.into_iter().map(|record| record.key).collect()
}

/// The index row of the record `key` in `collection`.
fn row_of(app: &App, collection: &Collection, key: &[u8; 32]) -> String {
    let index = collection_prefix(&app.collection_id(&collection.name));
    format!("{index}{}", pubky_dispatch_core::enc::b64(key))
}

async fn held_row(app: &App, collection: &Collection, key: &[u8; 32]) -> Option<HeldRow> {
    let row = row_of(app, collection, key);
    app.reader().get(&row).await.unwrap()
}

async fn row_is_live(app: &App, collection: &Collection, key: &[u8; 32]) -> Option<bool> {
    let row = held_row(app, collection, key).await;
    row.map(|row| row.live)
}

/// Every record the app holds has one row, which says of it what the record itself does, and there
/// is no other row. How many there are.
pub(super) async fn assert_rows_match(app: &App) -> usize {
    let mut expected = BTreeMap::new();
    let records = app.reader().scan::<HeldRecord>("rec/").await.unwrap();
    for (key, _) in &records {
        let key = pubky_dispatch_core::enc::unb64_array(key).unwrap();
        let record = app.shared_record(&key).await.unwrap().unwrap();
        let collection = Collection::new(&record.collection, record.policy.clone());
        let row = HeldRow {
            live: record.content != RecordContent::Deleted,
            version: record.version,
            written_at_ms: record.written_at_ms,
            read_scope: record.policy.read_scope,
            value_len: record.content.value().map_or(0, <[u8]>::len),
        };
        expected.insert(row_of(app, &collection, &key), row);
    }
    let rows = app.reader().scan::<HeldRow>("recc/").await.unwrap();
    let rows = rows
        .into_iter()
        .map(|(rest, row)| (format!("recc/{rest}"), row));
    assert_eq!(rows.collect::<BTreeMap<_, _>>(), expected);
    records.len()
}

#[tokio::test]
async fn test_collection_index_reads_one_collection_whatever_the_others_hold() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let (read, other) = (many(0), many(1));
    let mut app = wallet_on(&s, store.clone(), vec![read.clone(), other.clone()]).await;
    let mut keys = fill(&mut app, &read, 3, 1024).await;
    // A deleted record is held, and shown, as any other.
    let gone = RecordTarget::new(read.clone(), b"gone");
    app.put_record(&gone, &value(&["a"]), vec![]).await.unwrap();
    keys.push(app.delete_record(&gone, vec![]).await.unwrap().key);
    keys.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
    store.take();
    assert_eq!(keys_of(&app, &read).await, keys);
    let alone = store.take();
    let others = fill(&mut app, &other, 20, 4096).await;
    store.take();
    assert_eq!(keys_of(&app, &read).await, keys);
    assert_eq!(store.take(), alone);
    // The scan sees the other collection's marks too, but none apply here.
    let mut tx = app.tx().unwrap();
    for key in &others {
        tx.put(&divergent_key(key), &()).unwrap();
    }
    app.commit(tx).await.unwrap();
    store.take();
    let records = app.records_of(&read.name).await.unwrap();
    assert!(records.iter().all(|record| !record.divergent));
    assert_eq!(store.take().gets, alone.gets);
    assert_eq!(keys_of(&app, &other).await, others);
    assert!(store.take().bytes > alone.bytes);
    // Every record of the index is a record held, and the reverse.
    let rows = app.reader().scan_raw("recc/").await.unwrap().len();
    assert_eq!(rows, app.reader().scan_raw("rec/").await.unwrap().len());
    assert!(app.records_of("sample.unknown").await.unwrap().is_empty());
}

#[tokio::test]
async fn test_records_of_scans_divergence_once_for_several_records() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let mut app = wallet_on(&s, store.clone(), vec![items()]).await;
    fill(&mut app, &items(), 1, 0).await;
    store.take();
    assert_eq!(app.records_of(&items().name).await.unwrap().len(), 1);
    let reads = store.take();
    assert_eq!((reads.gets, reads.divergence_scans), (2, 0));

    let keys = fill(&mut app, &items(), 3, 0).await;
    for (count, scans) in [(1, 0), (2, 1)] {
        let mut tx = app.tx().unwrap();
        crate::app::uploaded::note_divergent(
            &app.records(),
            app.duty_cursor(),
            &keys[count],
            true,
            &mut tx,
        )
        .await
        .unwrap();
        app.commit(tx).await.unwrap();
        store.take();
        let care = app.records_needing_care(&items().name).await.unwrap();
        let reads = store.take();
        assert_eq!(care.len(), count);
        assert!(care.iter().all(|record| record.divergent));
        assert_eq!((reads.gets, reads.divergence_scans), (3, scans));
    }
    let records = app.records_of(&items().name).await.unwrap();
    let reads = store.take();
    assert_eq!((reads.gets, reads.divergence_scans), (3, 1));
    assert_eq!(records.len(), 3);
    for record in records {
        assert_eq!(record.divergent, record.key != keys[0]);
    }
}

#[tokio::test]
async fn test_collection_index_row_without_its_record_is_corrupt() {
    let s = Setup::new();
    let store = Arc::new(MemoryStore::new());
    let (read, other) = (many(0), many(1));
    let mut app = wallet_on(&s, store, vec![read.clone(), other.clone()]).await;
    let keys = fill(&mut app, &read, 2, 0).await;
    let foreign = fill(&mut app, &other, 1, 0).await;
    // A row naming another collection's record is no better than one naming none.
    let mut tx = app.tx().unwrap();
    let row = held_row(&app, &other, &foreign[0]).await.unwrap();
    tx.put(&row_of(&app, &read, &foreign[0]), &row).unwrap();
    app.commit(tx).await.unwrap();
    let refused = app.records_of(&read.name).await;
    assert!(matches!(refused, Err(AppError::Store(StoreError::Corrupt))));
    let mut tx = app.tx().unwrap();
    tx.delete(&row_of(&app, &read, &foreign[0])).unwrap();
    tx.delete(&record_key_of(&keys[0])).unwrap();
    app.commit(tx).await.unwrap();
    let refused = app.records_of(&read.name).await;
    assert!(matches!(refused, Err(AppError::Store(StoreError::Corrupt))));
    assert_eq!(keys_of(&app, &other).await, foreign);
}

#[tokio::test]
async fn test_collection_index_listing_scans_only_through_each_page() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let mut app = wallet_on(&s, store.clone(), vec![items()]).await;
    let pages = crate::app::LISTING_PAGES_PER_READ as usize;
    let keys = fill(&mut app, &items(), SCAN_PAGE as usize + pages, 0).await;
    s.w.dispatch.lock().max_page_bytes = 1;
    // The first row of the next call is already in the first store page.
    let mut tx = app.tx().unwrap();
    tx.put(&row_of(&app, &items(), &keys[pages]), &0).unwrap();
    app.commit(tx).await.unwrap();
    store.take();
    let listed = app.list_collection(&items()).await.unwrap();
    assert!(listed.more);
    assert_eq!(listed.records, pages as u64);
    assert_eq!(store.take().index_scans, listed.records);
    assert!(matches!(
        app.list_collection(&items()).await,
        Err(AppError::Store(StoreError::Corrupt))
    ));
}

/// The record held at `key` as it is once it is deleted.
async fn as_deleted(app: &App, key: &[u8; 32]) -> HeldRecord {
    let mut held: serde_json::Value = app
        .reader()
        .get(&record_key_of(key))
        .await
        .unwrap()
        .unwrap();
    held["content"] = serde_json::to_value(RecordContent::Deleted).unwrap();
    serde_json::from_value(held).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum BadRow {
    Unreadable,
    MissingRecord,
    OtherCollection,
    WrongFlag,
}

const BAD_ROWS: [BadRow; 4] = [
    BadRow::Unreadable,
    BadRow::MissingRecord,
    BadRow::OtherCollection,
    BadRow::WrongFlag,
];

async fn with_bad_row(s: &Setup, bad: BadRow) -> App {
    let mut app = wallet_on(s, s.w.store.clone(), vec![items(), kept_items()]).await;
    let collection = match bad {
        BadRow::OtherCollection => kept_items(),
        _ => items(),
    };
    let key = fill(&mut app, &collection, 1, 0).await[0];
    s.w.dispatch.drop_record(&key).unwrap();
    let row = row_of(&app, &items(), &key);
    let of_record = held_row(&app, &collection, &key).await.unwrap();
    let mut tx = app.tx().unwrap();
    match bad {
        BadRow::Unreadable => tx.put(&row, &true).unwrap(),
        BadRow::MissingRecord => tx.delete(&record_key_of(&key)).unwrap(),
        BadRow::OtherCollection => tx.put(&row, &of_record).unwrap(),
        // The record is held as a delete, and its row says that there is a copy.
        BadRow::WrongFlag => {
            tx.put(&record_key_of(&key), &as_deleted(&app, &key).await)
                .unwrap();
        }
    }
    app.commit(tx).await.unwrap();
    app
}

#[tokio::test]
async fn test_collection_index_records_of_rejects_bad_rows() {
    for bad in BAD_ROWS {
        let s = Setup::new();
        let app = with_bad_row(&s, bad).await;
        let result = app.records_of(&items().name).await;
        assert!(
            matches!(result, Err(AppError::Store(StoreError::Corrupt))),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn test_collection_index_note_unlisted_rejects_bad_rows() {
    for bad in BAD_ROWS {
        let s = Setup::new();
        let mut app = with_bad_row(&s, bad).await;
        let result = app.list_collection(&items()).await;
        assert!(
            matches!(result, Err(AppError::Store(StoreError::Corrupt))),
            "{bad:?}"
        );
    }
}

/// A row that says something else of its record than the record does isn't its row.
#[tokio::test]
async fn test_collection_index_rejects_a_row_that_differs_from_its_record() {
    let s = Setup::new();
    let mut app = wallet_on(&s, s.w.store.clone(), vec![items()]).await;
    let key = fill(&mut app, &items(), 1, 0).await[0];
    let row = held_row(&app, &items(), &key).await.unwrap();
    let mut others = vec![row.clone(); 4];
    others[0].version = RecordVersion::new(1, 0);
    others[1].written_at_ms = None;
    others[2].read_scope = "sample-b".into();
    others[3].value_len += 1;
    for (other, is_it) in others
        .iter()
        .map(|other| (other, false))
        .chain([(&row, true)])
    {
        let mut tx = app.tx().unwrap();
        tx.put(&row_of(&app, &items(), &key), other).unwrap();
        app.commit(tx).await.unwrap();
        let results = [
            app.records_of(&items().name)
                .await
                .map(|records| records.len()),
            previous_keys(&app).map(|keys| keys.len()),
        ];
        for result in results {
            match result {
                Ok(count) => assert!(is_it && count == 1, "{other:?}"),
                Err(AppError::Store(StoreError::Corrupt)) => assert!(!is_it, "{other:?}"),
                Err(error) => panic!("{other:?}: {error:?}"),
            }
        }
    }
}

fn previous_keys(app: &App) -> Result<Vec<[u8; 32]>, AppError> {
    previous::records(
        app.session.read_only(),
        app.session.ns(),
        &app.state.cert,
        &app.state.naming,
        ("sample", &app.protocols),
        vec![items()],
    )
    .map(|record| record.map(|record| record.key))
    .collect()
}

#[tokio::test]
async fn test_collection_index_previous_records_rejects_bad_rows() {
    for bad in BAD_ROWS {
        let s = Setup::new();
        let app = with_bad_row(&s, bad).await;
        let result = previous_keys(&app);
        assert!(
            matches!(result, Err(AppError::Store(StoreError::Corrupt))),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn test_collection_index_previous_records_stops_after_a_short_page() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let mut app = wallet_on(&s, store.clone(), vec![items()]).await;
    let keys = fill(&mut app, &items(), 3, 0).await;
    store.take();
    assert_eq!(previous_keys(&app).unwrap(), keys);
    assert_eq!(store.take().scans, 1);
}

/// A commit whose answer is lost, applied or not, leaves the record and its row or neither.
#[tokio::test]
async fn test_collection_index_unknown_commit_leaves_both_rows_or_neither() {
    for applied in [true, false] {
        let s = Setup::new();
        let store = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()),
            StoreFault::None,
        ));
        let mut app = wallet_on(&s, store.clone(), vec![items()]).await;
        let mut writer = s.join("phone").await;
        let written = writer
            .put_record(&s.target("n1"), &value(&["a"]), vec![])
            .await
            .unwrap();
        let id = app.app_id();
        if applied {
            store.apply_put_once_as_unknown(b"recc/");
        } else {
            store.fail_put_once_with(b"recc/", StoreError::Unknown);
        }
        let read = app.read_record(&s.target("n1")).await;
        assert!(
            matches!(read, Err(AppError::Store(StoreError::Unknown))),
            "{read:?}"
        );
        let count = |prefix: &[u8]| {
            let ns = crate::store::client_namespace(&id);
            store.scan(&ns, prefix, None, 10).unwrap().len()
        };
        assert_eq!(count(b"rec/"), usize::from(applied));
        assert_eq!(count(b"recc/"), usize::from(applied));
        // Read again, the record is held once and found by its collection.
        drop(app);
        let mut app = load_on(&s, store.clone(), id).await;
        app.read_record(&s.target("n1")).await.unwrap().unwrap();
        assert_eq!(keys_of(&app, &items()).await, vec![written.key]);
    }
}

/// A restore in place reads one collection of the installation through its index, and
/// refuses one whose index names a record it lacks, leaving the installation as it was.
#[tokio::test]
async fn test_collection_index_restore_in_place_reads_the_installations_collection() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let mut app = wallet_on(&s, store.clone(), vec![items(), many(1)]).await;
    let backup = app.backup_layered().await.unwrap();
    let keys = fill(&mut app, &items(), 3, 0).await;
    let others = fill(&mut app, &many(1), 3, 200 * 1024).await;
    s.protocol.read_previous.store(true, SeqCst);
    let restore = || {
        Box::pin(App::restore(
            s.env_on(store.clone()),
            s.protocol.clone(),
            World::config(),
            &backup,
        ))
    };
    let missing = record_key_of(&keys[1]);
    let record: serde_json::Value = app.reader().get(&missing).await.unwrap().unwrap();
    let mut tx = app.tx().unwrap();
    tx.delete(&missing).unwrap();
    app.commit(tx).await.unwrap();
    let entries = |app: &App| {
        let ns = crate::store::client_namespace(&app.app_id());
        store.inner.scan(&ns, b"", None, u32::MAX).unwrap()
    };
    let before = entries(&app);
    assert!(restore().await.is_err());
    assert_eq!(entries(&app), before);
    let mut tx = app.tx().unwrap();
    tx.put(&missing, &record).unwrap();
    app.commit(tx).await.unwrap();
    drop(app);
    s.protocol.previous_read_count.store(0, SeqCst);
    store.take();
    let restored = restore().await.unwrap();
    // The other collection's records, 200 KiB each, are never read.
    assert!(store.take().bytes < 200 * 1024);
    assert_eq!(s.protocol.previous_read_count.load(SeqCst) % keys.len(), 0);
    for key in &keys {
        assert!(
            restored
                .protocol_get("sample", key)
                .await
                .unwrap()
                .is_some()
        );
    }
    for key in &others {
        assert!(
            restored
                .protocol_get("sample", key)
                .await
                .unwrap()
                .is_none()
        );
    }
    // Neither a record nor a row of the replaced installation stays.
    for prefix in ["rec/", "recc/"] {
        assert!(restored.reader().scan_raw(prefix).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn test_collection_index_goes_with_the_records_on_a_leave() {
    let s = Setup::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = wallet_on(&s, store, vec![items(), kept_items()]).await;
    fill(&mut app, &items(), 2, 0).await;
    fill(&mut app, &kept_items(), 2, 0).await;
    assert_eq!(app.reader().scan_raw("recc/").await.unwrap().len(), 4);
    app.leave(crate::app::LeaveMode::Immediate(
        crate::app::UserConfirmed::new(),
    ))
    .await
    .unwrap();
    for prefix in ["rec/", "recc/"] {
        assert!(app.reader().scan_raw(prefix).await.unwrap().is_empty());
    }
    assert!(app.records_of("sample.items").await.unwrap().is_empty());
}

/// A policy is part of the record key, so one natural key under an ordinary and a permanent
/// policy is two records, each with its own row. A row follows its record between live and
/// not, and a listing judges by it.
#[tokio::test]
async fn test_collection_index_follows_an_ordinary_and_a_permanent_policy() {
    let s = Setup::new();
    let store = Arc::new(MemoryStore::new());
    let ordinary = many(0);
    let permanent = Collection::new(&ordinary.name, ordinary.policy.clone().permanent(None));
    let collections = vec![ordinary.clone(), permanent.clone()];
    let mut app = wallet_on(&s, store.clone(), collections).await;
    let first = fill(&mut app, &ordinary, 1, 0).await[0];
    let second = fill(&mut app, &permanent, 1, 0).await[0];
    assert_ne!(first, second);
    assert_eq!(row_is_live(&app, &ordinary, &first).await, Some(true));
    assert_eq!(row_is_live(&app, &permanent, &second).await, Some(true));
    let mut both = vec![first, second];
    both.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
    assert_eq!(keys_of(&app, &ordinary).await, both);
    // Held as a delete, a record is no longer live; written live again, it is.
    let live: HeldRecord = app
        .reader()
        .get(&record_key_of(&second))
        .await
        .unwrap()
        .unwrap();
    let deleted = as_deleted(&app, &second).await;
    for (held, expected) in [(deleted, false), (live, true)] {
        let mut tx = app.tx().unwrap();
        app.records()
            .put_held(&mut tx, &second, &held)
            .await
            .unwrap();
        app.commit(tx).await.unwrap();
        assert_eq!(row_is_live(&app, &permanent, &second).await, Some(expected));
    }
    // The ordinary record may read absent from a listing; the permanent one may not.
    let id = app.app_id();
    drop(app);
    let mut app = load_on(&s, store, id).await;
    s.w.dispatch.drop_record(&first).unwrap();
    app.list_collection(&permanent).await.unwrap();
    assert!(app.alarm().is_none(), "{:?}", app.alarm());
    s.w.dispatch.drop_record(&second).unwrap();
    app.list_collection(&permanent).await.unwrap_err();
    assert!(matches!(app.alarm(), Some(Alarm::Rollback { .. })));
}

/// The records of `collection` that need care, after a check that the list is what the
/// records held call for: each one that needs care is on it.
pub(in crate::app::tests) async fn needing_care(
    app: &App,
    collection: &Collection,
) -> Vec<[u8; 32]> {
    let listed = app.records_needing_care(&collection.name).await.unwrap();
    for record in app.records_of(&collection.name).await.unwrap() {
        let needs = matches!(record.content, RecordContent::Unreadable(_))
            || !record.authenticated
            || record.flagged
            || record.not_taken
            || record.different_write_at_held_version
            || record.divergent
            || (record.deleted && record.content != RecordContent::Deleted);
        assert!(!needs || listed.contains(&record), "{record:?}");
    }
    listed.into_iter().map(|record| record.key).collect()
}

#[tokio::test]
async fn test_records_needing_care_reads_no_other_record() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let (read, other) = (many(0), many(1));
    let mut app = wallet_on(&s, store.clone(), vec![read.clone(), other.clone()]).await;
    let mut alone = None;
    for count in [1, 20] {
        fill(&mut app, &read, count, 1024).await;
        store.take();
        assert!(
            app.records_needing_care(&read.name)
                .await
                .unwrap()
                .is_empty()
        );
        let reads = store.take();
        assert_eq!((reads.gets, reads.scans, reads.bytes), (1, 0, 0));
    }
    let keys = fill(&mut app, &read, 20, 1024).await;
    let others = fill(&mut app, &other, 2, 1024).await;
    let mut tx = app.tx().unwrap();
    for key in [&keys[3], &others[0], &others[1]] {
        crate::app::uploaded::note_divergent(&app.records(), app.duty_cursor(), key, true, &mut tx)
            .await
            .unwrap();
        // Once listed, a record counts once.
        crate::app::uploaded::note_divergent(&app.records(), app.duty_cursor(), key, true, &mut tx)
            .await
            .unwrap();
    }
    app.commit(tx).await.unwrap();
    for count in [20, 40] {
        fill(&mut app, &many(1), count, 1024).await;
        store.take();
        let listed = app.records_needing_care(&read.name).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].key == keys[3] && listed[0].divergent);
        let reads = store.take();
        assert_eq!(*alone.get_or_insert(reads), reads);
    }
    assert!(needing_care(&app, &read).await == [keys[3]]);
    assert!(
        app.records_needing_care("sample.unknown")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn test_records_needing_care_rejects_bad_rows() {
    for bad in ["count", "zero", "row", "record", "collection"] {
        let s = Setup::new();
        let (read, other) = (many(0), many(1));
        let mut app = wallet_on(&s, s.w.store.clone(), vec![read.clone(), other.clone()]).await;
        let keys = fill(&mut app, &read, 2, 0).await;
        let foreign = fill(&mut app, &other, 1, 0).await;
        let mut tx = app.tx().unwrap();
        crate::app::uploaded::note_divergent(
            &app.records(),
            app.duty_cursor(),
            &keys[0],
            true,
            &mut tx,
        )
        .await
        .unwrap();
        app.commit(tx).await.unwrap();
        assert_eq!(needing_care(&app, &read).await, [keys[0]]);
        let list = format!(
            "rcare/{}",
            pubky_dispatch_core::enc::b64(&app.collection_id(&read.name))
        );
        let row = |key: &[u8; 32]| format!("{list}/{}", pubky_dispatch_core::enc::b64(key));
        let mut tx = app.tx().unwrap();
        match bad {
            "count" => tx.put(&list, &2_u64).unwrap(),
            "zero" => {
                tx.delete(&row(&keys[0])).unwrap();
                tx.put(&list, &0_u64).unwrap();
            }
            "row" => tx.delete(&row(&keys[0])).unwrap(),
            "record" => tx.delete(&record_key_of(&keys[0])).unwrap(),
            _ => {
                tx.delete(&row(&keys[0])).unwrap();
                tx.put(&row(&foreign[0]), &()).unwrap();
            }
        }
        app.commit(tx).await.unwrap();
        let refused = app.records_needing_care(&read.name).await;
        assert!(
            matches!(refused, Err(AppError::Store(StoreError::Corrupt))),
            "{bad}: {refused:?}"
        );
    }
}

/// A put-back whose delete has a live successor takes the successor from the record's view.
/// The record had divergent uploads as far as the app knew (`before`), and the view shows it
/// so or not (`shown`): the record's flag, its event and the list go by the view.
async fn put_back_takes_a_live_successor(before: bool, shown: bool) {
    let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
    Box::pin(observe_deletion(
        &s,
        &mut writer,
        &mut reader,
        &target,
        true,
    ))
    .await;
    let hold = reader.state.holds.put_backs().next().unwrap().clone();
    let key = hold.observation.key;
    if before {
        let mut tx = reader.tx().unwrap();
        crate::app::uploaded::note_divergent(
            &reader.records(),
            reader.duty_cursor(),
            &key,
            true,
            &mut tx,
        )
        .await
        .unwrap();
        reader.commit(tx).await.unwrap();
    }
    reader.take_events();
    let mut third = join_scoped(&s, "desktop", &["sample-a", "sample-c"]).await;
    third.read_record_fresh(&target).await.unwrap();
    third
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    if shown {
        s.w.dispatch
            .make_divergent(writer.app_id(), key, [2; 32])
            .unwrap();
    }
    Box::pin(reader.try_put_back(hold)).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(held.content.value().is_some(), "{held:?}");
    let listed = needing_care(&reader, &target.collection).await;
    assert_eq!(held.divergent, shown);
    assert_eq!(listed, if shown { vec![key] } else { vec![] });
    let told = reader
        .take_events()
        .iter()
        .filter(|event| matches!(event, AppEvent::RecordDivergent { key: k, .. } if *k == key))
        .count();
    assert_eq!(told, usize::from(shown && !before));
}

#[tokio::test]
async fn test_records_needing_care_leave_with_the_mark_a_put_back_view_ends() {
    Box::pin(put_back_takes_a_live_successor(true, false)).await;
    Box::pin(put_back_takes_a_live_successor(false, false)).await;
}

#[tokio::test]
async fn test_records_needing_care_take_the_mark_a_put_back_view_shows() {
    Box::pin(put_back_takes_a_live_successor(false, true)).await;
    Box::pin(put_back_takes_a_live_successor(true, true)).await;
}

/// A record whose key arrives late needs care until the write that opens is observed, also
/// across a load, a restore in place and one from a backup.
#[tokio::test]
async fn test_records_needing_care_unreadable_until_its_key_arrives() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.receive(None).await.unwrap();
    assert_eq!(needing_care(&wallet, &items()).await, [key]);
    let backup = wallet.backup().await.unwrap();
    let id = wallet.app_id();
    drop(wallet);
    let wallet = load_on(&s, s.w.store.clone(), id).await;
    assert_eq!(needing_care(&wallet, &items()).await, [key]);
    drop(wallet);
    for env in [s.env_on(Arc::new(MemoryStore::new())), s.env()] {
        let mut wallet = Box::pin(App::restore(
            env,
            s.protocol.clone(),
            World::config(),
            &backup,
        ))
        .await
        .unwrap();
        // The records are listed again, and the list with them.
        assert!(wallet.listing_owed().await.unwrap());
        assert!(needing_care(&wallet, &items()).await.is_empty());
        wallet.list_collection(&items()).await.unwrap();
        assert_eq!(needing_care(&wallet, &items()).await, [key]);
        // The restored app registers a receive key of its own, then its part arrives.
        wallet.receive(None).await.unwrap();
        store_parts_for(&s, &wallet.cert().clone());
        wallet.receive(None).await.unwrap();
        let held = wallet.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), ["a"]);
        assert!(needing_care(&wallet, &items()).await.is_empty());
    }
}

/// A record whose latest write was refused needs care until a write is taken over it, a
/// delete included.
#[tokio::test]
async fn test_records_needing_care_followed_write_until_one_is_taken() {
    for deleted in [false, true] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("n1");
        let key = wallet.record_key(&target).unwrap();
        wallet
            .put_record(&target, &value(&["a", "b"]), vec![])
            .await
            .unwrap();
        phone.receive(None).await.unwrap();
        assert!(needing_care(&phone, &items()).await.is_empty());
        // The wallet drops an item the phone has seen.
        wallet
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        phone.receive(None).await.unwrap();
        assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
        assert_eq!(needing_care(&phone, &items()).await, [key]);
        if deleted {
            wallet.delete_record(&target, vec![]).await.unwrap();
        } else {
            wallet
                .put_record(&target, &value(&["a", "b", "c"]), vec![])
                .await
                .unwrap();
        }
        phone.receive(None).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content == RecordContent::Deleted, deleted);
        assert!(!held.flagged);
        assert!(needing_care(&phone, &items()).await.is_empty());
    }
}

/// A collection that an update of the app adds isn't taken for an empty one: the app hadn't listed
/// it, and had passed its writes in the feed. The next read lists it, once.
#[tokio::test]
async fn test_collection_registered_later_is_listed() {
    let s = Setup::new();
    *s.protocol.collections.lock().unwrap() = Some(vec![many(1)]);
    let mut creator = s.join("creator").await;
    let keys = fill(&mut creator, &many(1), 2, 0).await;
    let store = Arc::new(MemoryStore::new());
    let mut wallet = wallet_on(&s, store.clone(), vec![many(0)]).await;
    wallet.receive(None).await.unwrap();
    let me = wallet.app_id();
    drop(wallet);

    *s.protocol.collections.lock().unwrap() = Some(vec![many(0), many(1)]);
    let mut wallet = load_on(&s, store.clone(), me).await;
    let report = wallet.receive(None).await.unwrap();
    let current = wallet.current_collection(&many(1), &report).await.unwrap();
    let current = current.unwrap();
    assert_eq!(current.live.len(), 2);
    assert!(current.uncertain_keys.is_empty());
    assert_eq!(keys_of(&wallet, &many(1)).await, keys);

    drop(wallet);
    let wallet = load_on(&s, store, me).await;
    assert!(!wallet.reader().exists(LIST_DUE).await.unwrap());
}

/// Policies that an update of the app adds to a collection it had aren't taken for ones without
/// records: a policy beside the fixed one, or a wider family. The next read lists them.
#[tokio::test]
async fn test_policies_registered_later_are_listed() {
    let family = Collection::with_sub_scopes(&items().name, items().policy);
    let sub = family.sub_scope("b").unwrap();
    for wider in [vec![items(), sub.clone()], vec![family]] {
        let s = Setup::new();
        *s.protocol.collections.lock().unwrap() = Some(wider.clone());
        let mut creator = s.join("creator").await;
        let mut keys = fill(&mut creator, &items(), 1, 0).await;
        let added = fill(&mut creator, &sub, 1, 0).await[0];
        let store = Arc::new(MemoryStore::new());
        let mut wallet = wallet_on(&s, store.clone(), vec![items()]).await;
        wallet.receive(None).await.unwrap();
        assert_eq!(keys_of(&wallet, &items()).await, keys);
        let me = wallet.app_id();
        drop(wallet);

        *s.protocol.collections.lock().unwrap() = Some(wider.clone());
        let mut wallet = load_on(&s, store, me).await;
        let report = wallet.receive(None).await.unwrap();
        let asked = wider.last().unwrap();
        let current = wallet.current_collection(asked, &report).await.unwrap();
        let current = current.unwrap();
        assert!(
            current.live.iter().any(|record| record.key == added),
            "{wider:?}: {current:?}"
        );
        assert!(current.uncertain_keys.is_empty());
        keys.push(added);
        keys.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
        assert_eq!(keys_of(&wallet, &items()).await, keys);
    }
}
