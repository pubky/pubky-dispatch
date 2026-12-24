//! The index of the held records by their collection (`recc/`): what it saves a read, that
//! it never differs from the records, and the pass over a collection's rows it gives.

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use super::*;
use crate::app::records::{HeldRecord, SharedRecord, collection_prefix, previous, record_key_of};
use crate::app::state::SCAN_PAGE;
use crate::app::uploaded::divergent_key;
use crate::error::StoreError;
use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner, WriteBatch};

/// A store that counts its reads and the value bytes they return.
#[derive(Default)]
struct Counting {
    inner: MemoryStore,
    scans: AtomicU64,
    index_scans: AtomicU64,
    gets: AtomicU64,
    bytes: AtomicU64,
}

/// What a [`Counting`] store served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reads {
    scans: u64,
    index_scans: u64,
    gets: u64,
    bytes: u64,
}

impl Counting {
    /// What was read since the last call.
    fn take(&self) -> Reads {
        Reads {
            scans: self.scans.swap(0, SeqCst),
            index_scans: self.index_scans.swap(0, SeqCst),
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
async fn wallet_on(s: &Setup, store: Arc<dyn StateStore>, collections: Vec<Collection>) -> App {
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
async fn fill(app: &mut App, collection: &Collection, count: usize, pad: usize) -> Vec<[u8; 32]> {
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

async fn live_permanent(app: &App, collection: &Collection, key: &[u8; 32]) -> Option<bool> {
    app.reader()
        .get(&row_of(app, collection, key))
        .await
        .unwrap()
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
    // The marks of the others' divergent uploads aren't read either.
    let mut tx = app.tx().unwrap();
    for key in &others {
        tx.put(&divergent_key(key), &()).unwrap();
    }
    app.commit(tx).await.unwrap();
    store.take();
    assert_eq!(keys_of(&app, &read).await, keys);
    assert_eq!(store.take(), alone);
    assert_eq!(keys_of(&app, &other).await, others);
    assert!(store.take().bytes > alone.bytes);
    // Every record of the index is a record held, and the reverse.
    let rows = app.reader().scan_raw("recc/").await.unwrap().len();
    assert_eq!(rows, app.reader().scan_raw("rec/").await.unwrap().len());
    assert!(app.records_of("sample.unknown").await.unwrap().is_empty());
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
    tx.put(&row_of(&app, &read, &foreign[0]), &false).unwrap();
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

/// The key and hash of each row of `collection`, in order, opening those `wanted` names.
async fn rows_of(
    app: &App,
    collection: &Collection,
    wanted: &[[u8; 32]],
) -> (Vec<([u8; 32], [u8; 32])>, Vec<SharedRecord>) {
    let mut rows = app.record_rows(&collection.name).await.unwrap();
    let (mut hashes, mut opened) = (Vec::new(), Vec::new());
    while let Some(row) = rows.next().await.unwrap() {
        hashes.push((row.key(), row.hash()));
        if wanted.contains(&row.key()) {
            opened.push(row.open().await.unwrap().unwrap());
        }
    }
    assert!(rows.next().await.unwrap().is_none());
    (hashes, opened)
}

#[tokio::test]
async fn test_record_rows_open_to_the_records_of_the_collection() {
    let s = Setup::new();
    let (read, other) = (many(0), many(1));
    let store = Arc::new(MemoryStore::new());
    let mut app = wallet_on(&s, store, vec![read.clone(), other.clone()]).await;
    let keys = fill(&mut app, &read, 3, 0).await;
    fill(&mut app, &other, 1, 0).await;
    let mut tx = app.tx().unwrap();
    tx.put(&divergent_key(&keys[1]), &()).unwrap();
    app.commit(tx).await.unwrap();
    let (hashes, opened) = rows_of(&app, &read, &keys).await;
    assert_eq!(hashes.iter().map(|(key, _)| *key).collect::<Vec<_>>(), keys);
    assert_eq!(opened, app.records_of(&read.name).await.unwrap());
    let divergent: Vec<_> = opened.iter().map(|record| record.divergent).collect();
    assert_eq!(divergent, [false, true, false]);
    let unknown = app
        .record_rows("sample.unknown")
        .await
        .unwrap()
        .next()
        .await;
    assert!(unknown.unwrap().is_none());
    // One held under a policy no protocol registers any more is a row, and opens to nothing.
    *s.protocol.collections.lock().unwrap() = Some(vec![other]);
    let mut rows = app.record_rows(&read.name).await.unwrap();
    let row = rows.next().await.unwrap().unwrap();
    assert!(row.open().await.unwrap().is_none());
    assert!(app.records_of(&read.name).await.unwrap().is_empty());
}

/// A row is read once: opening it reads only whether the record is divergent, so the record
/// opened is the one hashed. A row passed over isn't checked.
#[tokio::test]
async fn test_record_rows_read_each_row_once_and_check_only_those_opened() {
    let s = Setup::new();
    let store = Arc::new(Counting::default());
    let mut app = wallet_on(&s, store.clone(), vec![items()]).await;
    let keys = fill(&mut app, &items(), 3, 1024).await;
    store.take();
    rows_of(&app, &items(), &[]).await;
    let passed = store.take();
    assert_eq!((passed.scans, passed.gets), (1, 3));
    rows_of(&app, &items(), &keys[1..]).await;
    let opened = store.take();
    assert_eq!((opened.scans, opened.gets), (1, 5));
    assert_eq!(opened.bytes, passed.bytes);
    let mut tx = app.tx().unwrap();
    tx.put(&record_key_of(&keys[0]), &"damaged").unwrap();
    app.commit(tx).await.unwrap();
    assert_eq!(rows_of(&app, &items(), &keys[1..]).await.1.len(), 2);
    let read = items();
    let mut rows = app.record_rows(&read.name).await.unwrap();
    let opened = rows.next().await.unwrap().unwrap().open().await;
    assert!(matches!(opened, Err(AppError::Store(StoreError::Corrupt))));
}

/// The hash follows the stored value of the record and of its row in the index, and nothing
/// else.
#[tokio::test]
async fn test_record_rows_hash_covers_the_record_and_its_index_row() {
    let s = Setup::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = wallet_on(&s, store.clone(), vec![items()]).await;
    let keys = fill(&mut app, &items(), 3, 0).await;
    let (first, _) = rows_of(&app, &items(), &[]).await;
    assert_ne!(first[0].1, first[1].1);
    let id = app.app_id();
    drop(app);
    let mut app = load_on(&s, store, id).await;
    let mut tx = app.tx().unwrap();
    tx.put(&divergent_key(&keys[2]), &()).unwrap();
    app.commit(tx).await.unwrap();
    assert_eq!(rows_of(&app, &items(), &keys).await.0, first);
    // The flag of the index row alone.
    let mut tx = app.tx().unwrap();
    tx.put(&row_of(&app, &items(), &keys[0]), &true).unwrap();
    app.commit(tx).await.unwrap();
    let (flagged, _) = rows_of(&app, &items(), &[]).await;
    assert_ne!(flagged[0].1, first[0].1);
    assert_eq!(flagged[1..], first[1..]);
    // One member of the record alone: whether the service still holds it.
    let row = record_key_of(&keys[1]);
    let mut held: serde_json::Value = app.reader().get(&row).await.unwrap().unwrap();
    held["gone"] = true.into();
    let mut tx = app.tx().unwrap();
    tx.put(&row, &held).unwrap();
    app.commit(tx).await.unwrap();
    let (changed, _) = rows_of(&app, &items(), &[]).await;
    assert_ne!(changed[1].1, first[1].1);
    assert_eq!((changed[0], changed[2]), (flagged[0], first[2]));
}

/// A record the store lacks stops the pass, also when the caller goes on: it is never
/// passed over.
#[tokio::test]
async fn test_record_rows_never_pass_over_a_record_that_does_not_read() {
    let s = Setup::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = wallet_on(&s, store, vec![items()]).await;
    let keys = fill(&mut app, &items(), 3, 0).await;
    let mut tx = app.tx().unwrap();
    tx.delete(&record_key_of(&keys[1])).unwrap();
    app.commit(tx).await.unwrap();
    let read = items();
    let mut rows = app.record_rows(&read.name).await.unwrap();
    assert_eq!(rows.next().await.unwrap().unwrap().key(), keys[0]);
    for _ in 0..2 {
        let missing = rows.next().await;
        assert!(matches!(missing, Err(AppError::Store(StoreError::Corrupt))));
    }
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

#[derive(Clone, Copy, Debug)]
enum BadRow {
    NonBoolean,
    MissingRecord,
    OtherCollection,
    WrongFlag,
}

const BAD_ROWS: [BadRow; 4] = [
    BadRow::NonBoolean,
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
    let mut tx = app.tx().unwrap();
    match bad {
        BadRow::NonBoolean => tx.put(&row, &0).unwrap(),
        BadRow::MissingRecord => {
            tx.delete(&record_key_of(&key)).unwrap();
            tx.put(&row, &true).unwrap();
        }
        BadRow::OtherCollection | BadRow::WrongFlag => tx.put(&row, &true).unwrap(),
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

fn previous_keys(app: &App) -> Result<Vec<[u8; 32]>, AppError> {
    previous::records(
        app.env.store.store().as_ref(),
        &app.ns,
        &app.state.cert,
        &app.state.naming,
        "sample",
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
    assert_eq!(live_permanent(&app, &ordinary, &first).await, Some(false));
    assert_eq!(live_permanent(&app, &permanent, &second).await, Some(true));
    let mut both = vec![first, second];
    both.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
    assert_eq!(keys_of(&app, &ordinary).await, both);
    // Held as a delete, the permanent record is no longer live; written live again, it is.
    let live: serde_json::Value = app
        .reader()
        .get(&record_key_of(&second))
        .await
        .unwrap()
        .unwrap();
    let mut deleted = live.clone();
    deleted["content"] = serde_json::to_value(RecordContent::Deleted).unwrap();
    for (record, expected) in [(deleted, false), (live, true)] {
        let held: HeldRecord = serde_json::from_value(record).unwrap();
        let mut tx = app.tx().unwrap();
        app.put_held(&mut tx, &second, &held).unwrap();
        app.commit(tx).await.unwrap();
        assert_eq!(
            live_permanent(&app, &permanent, &second).await,
            Some(expected)
        );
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
