//! Histories at the identity's Homeserver (Dispatch spec 10.4): the index on the device, looking
//! records up, joining indexes after a provider loss, and letting copies go.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::history::{
    Binding, HistoryFile, HistoryPointer, Index, ListedFile, StoredKind,
};

use super::*;
use crate::app::records::{LIST_DUE, owe_listing};
use crate::app::{
    FeedPosition, Found, HistoryAnswer, HistoryHomeserver, HistoryRun, HistoryTask,
    HomeserverReader, HomeserverWriter, LeaveMode, Moved, ReceiveContext, UserConfirmed, Wanted,
};
use crate::error::TransportError;
use crate::testing::TestHomeserver;
use crate::transport::BoxFuture;

mod earlier;
mod interrupted;
mod lost;
mod moving;

const FOLDER: &str = "/priv/sample/history/";

fn history() -> RecordTarget {
    let policy = Policy::new("sample-a", &["sample-a"]).permanent(None);
    RecordTarget::new(Collection::new("sample.history", policy), b"")
}

/// A setup whose [`items`] have a history.
fn with_history() -> Setup {
    let s = Setup::new();
    s.protocol.has_history.store(true, SeqCst);
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), history().collection]);
    s
}

/// An app that has read the feed on to its head.
async fn joined(s: &Setup, name: &str) -> App {
    let mut app = s.join(name).await;
    app.receive(None).await.unwrap();
    app
}

/// Put a file of `kind` at the Homeserver as an app of the identity does: its name.
fn put_stored(s: &Setup, app: &App, kind: StoredKind, json: &[u8]) -> [u8; 32] {
    put_stored_of(s, app, &items().policy, kind, json)
}

/// As [`put_stored`], for the history of the records under `policy`.
fn put_stored_of(s: &Setup, app: &App, policy: &Policy, kind: StoredKind, json: &[u8]) -> [u8; 32] {
    let identity = s.w.alice.public();
    let named = s.protocol.history_of("", policy).unwrap();
    let stored = Binding {
        identity: &identity,
        record_key: &app.record_key(&named.record).unwrap(),
        read_scope: &policy.read_scope,
    }
    .seal(
        kind,
        &app.state.scope_keys,
        app.state.own_doc.data_epoch(),
        json,
    )
    .unwrap();
    s.w.homeserver
        .put(identity, &kind.path(FOLDER, &stored.name), stored.bytes);
    stored.name
}

/// A history file with these [`items`], by natural key.
fn put_file(s: &Setup, app: &App, records: &[(&str, &[&str])]) -> ListedFile {
    let mut file = HistoryFile::default();
    for (natural, items) in records {
        let target = s.target(natural);
        let key = app.record_key(&target).unwrap();
        assert!(
            file.add(&target.collection.name, key, &value(items))
                .unwrap()
        );
    }
    let name = put_stored(s, app, StoredKind::File, &file.to_json().unwrap());
    file.listed(name).unwrap()
}

/// An index of these files: the name of its root.
fn put_index(s: &Setup, app: &App, files: &[ListedFile]) -> [u8; 32] {
    put_index_after_a_loss(s, app, files, None)
}

/// An index of these files, whose root says when a part of it was lost.
fn put_index_after_a_loss(
    s: &Setup,
    app: &App,
    files: &[ListedFile],
    lost_before: Option<u64>,
) -> [u8; 32] {
    let update = Index::with_files(None, files, lost_before)
        .unwrap()
        .unwrap();
    let pages: Vec<_> = update
        .pages
        .iter()
        .map(|page| put_stored(s, app, StoredKind::Page, &page.to_json().unwrap()))
        .collect();
    let root = update.root(&pages).unwrap();
    put_stored(s, app, StoredKind::Root, &root.to_json().unwrap())
}

/// Move the record `natural` as an app does: its file, the index and the history record, then its
/// delete. The file's name.
async fn move_record(s: &Setup, app: &mut App, natural: &str, held: &[&str]) -> [u8; 32] {
    let file = put_file(s, app, &[(natural, held)]);
    let root = put_index(s, app, std::slice::from_ref(&file));
    name_root(app, root).await;
    s.protocol.has_history.store(false, SeqCst);
    app.delete_record(&s.target(natural), vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    file.name
}

async fn name_root(app: &mut App, root: [u8; 32]) {
    let value = HistoryPointer::new(root).to_json().unwrap();
    app.put_record(&history(), &value, vec![]).await.unwrap();
}

async fn moved(s: &Setup, app: &App, natural: &str) -> Moved {
    moved_of(s, app, natural, 0).await
}

/// As [`moved`], for a record of the time `dated_ms`.
async fn moved_of(s: &Setup, app: &App, natural: &str, dated_ms: u64) -> Moved {
    let Collection { name, policy, .. } = s.target(natural).collection;
    let key = app.record_key(&s.target(natural)).unwrap();
    app.moved(&name, &policy, &key, dated_ms).await.unwrap()
}

fn wanted(s: &Setup, app: &App, natural: &str) -> Wanted {
    let target = s.target(natural);
    Wanted {
        key: app.record_key(&target).unwrap(),
        collection: target.collection.name,
        policy: target.collection.policy,
        dated_ms: 0,
    }
}

async fn look_up(s: &Setup, app: &App, natural: &[&str]) -> Vec<Found> {
    let asked: Vec<_> = natural.iter().map(|n| wanted(s, app, n)).collect();
    let look_up = app.look_up(&asked).await.unwrap();
    let read = look_up.read(s.w.homeserver.as_ref()).await;
    app.finish_look_up(read).await.unwrap()
}

/// Run `run` until it has nothing left: how many tasks it had.
async fn finish(s: &Setup, app: &mut App, run: &mut HistoryRun) -> usize {
    finish_at(s.w.homeserver.as_ref(), app, run).await
}

async fn finish_at(
    homeserver: &dyn HistoryHomeserver,
    app: &mut App,
    run: &mut HistoryRun,
) -> usize {
    let mut tasks = 0;
    while let Some(task) = app.next_history_task(run).await.unwrap() {
        tasks += 1;
        assert!(tasks < 50, "the run doesn't end");
        let answer = task.run(homeserver).await;
        app.finish_history_task(run, answer).await.unwrap();
    }
    tasks
}

async fn background(s: &Setup, app: &mut App) -> usize {
    finish(s, app, &mut HistoryRun::reading()).await
}

/// Run `run` until `app` wrote its joined index at the Homeserver: that task's answer. First come
/// the listing, the roots and the pages.
async fn joined_index(s: &Setup, app: &mut App, run: &mut HistoryRun) -> HistoryAnswer {
    for _ in 0..3 {
        let task = app.next_history_task(run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        app.finish_history_task(run, answer).await.unwrap();
    }
    let task = app.next_history_task(run).await.unwrap().unwrap();
    task.run(s.w.homeserver.as_ref()).await
}

/// `app` names `root` in a write of the history record that the other apps refuse.
async fn refused_by_others(s: &Setup, app: &mut App, root: [u8; 32]) {
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let value = json!({ "v": 1, "index": b64(&root), "items": ["x"] });
    let value = value.to_string().into_bytes();
    app.put_record(&history(), &value, vec![]).await.unwrap();
}

fn file_reads(s: &Setup, name: &[u8; 32]) -> u64 {
    s.w.homeserver
        .reads(&s.w.alice.public(), &StoredKind::File.path(FOLDER, name))
}

/// What a read of the Homeserver gives.
type Answer = fn() -> Result<Option<Vec<u8>>, TransportError>;

/// The Homeserver, but that its listings give other names.
struct Lists<'a> {
    homeserver: &'a TestHomeserver,
    /// The names, by how many listings came before and what the Homeserver has.
    names: fn(u64, Vec<String>) -> Vec<String>,
    /// What a read gives of a file that isn't there.
    absent: Answer,
    listings: AtomicU64,
}

impl<'a> Lists<'a> {
    fn new(s: &'a Setup, names: fn(u64, Vec<String>) -> Vec<String>) -> Self {
        Self {
            homeserver: &s.w.homeserver,
            names,
            absent: || Ok(None),
            listings: AtomicU64::new(0),
        }
    }
}

/// One more name, of a file that isn't there, and another one at each listing.
fn with_another_root(listings: u64, mut names: Vec<String>) -> Vec<String> {
    let mut name = [0; 32];
    name[..8].copy_from_slice(&listings.to_be_bytes());
    names.push(b64(&name));
    names
}

impl HomeserverReader for Lists<'_> {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        Box::pin(async move {
            match self.homeserver.get(identity, path).await? {
                Some(bytes) => Ok(Some(bytes)),
                None => (self.absent)(),
            }
        })
    }
}

impl HomeserverWriter for Lists<'_> {
    fn put(
        &self,
        identity: [u8; 32],
        path: String,
        bytes: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), TransportError>> {
        HomeserverWriter::put(self.homeserver, identity, path, bytes)
    }

    fn delete(
        &self,
        identity: [u8; 32],
        path: String,
    ) -> BoxFuture<'_, Result<(), TransportError>> {
        self.homeserver.delete(identity, path)
    }
}

impl HistoryHomeserver for Lists<'_> {
    fn list(
        &self,
        identity: [u8; 32],
        folder: String,
    ) -> BoxFuture<'_, Result<Vec<String>, TransportError>> {
        let before = self.listings.fetch_add(1, SeqCst);
        Box::pin(async move {
            let names = self.homeserver.list(identity, folder).await?;
            Ok((self.names)(before, names))
        })
    }

    fn is_current(&self, identity: [u8; 32]) -> BoxFuture<'_, Result<bool, TransportError>> {
        self.homeserver.is_current(identity)
    }
}

/// Replace the bytes of a stored file, or remove it.
fn spoil(s: &Setup, kind: StoredKind, name: &[u8; 32], bytes: Option<&[u8]>) {
    let (identity, path) = (s.w.alice.public(), kind.path(FOLDER, name));
    match bytes {
        Some(bytes) => s.w.homeserver.put(identity, &path, bytes.to_vec()),
        None => s.w.homeserver.remove(identity, &path),
    }
}

/// `app` follows the loss of the provider of generation `lost`.
async fn follow_the_loss(app: &mut App) {
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
}

#[tokio::test]
async fn test_history_without_a_record_asks_nobody() {
    let s = with_history();
    let mut phone = s.join("phone").await;
    s.w.homeserver.set_down(true);
    // It hasn't listed the shared records yet, so there may be a history record.
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    phone.receive(None).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    assert_eq!(background(&s, &mut phone).await, 0);
    let look_up = phone.look_up(&[wanted(&s, &phone, "a")]).await.unwrap();
    assert!(look_up.is_local());
    let read = look_up.read(s.w.homeserver.as_ref()).await;
    assert_eq!(
        phone.finish_look_up(read).await.unwrap(),
        [Found::NoHistory]
    );
    // Nor for a collection that has none.
    s.protocol.has_history.store(false, SeqCst);
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
}

#[tokio::test]
async fn test_history_index_answers_from_the_device_once_read() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.receive(None).await.unwrap();
    let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
    let second = put_file(&s, &phone, &[("a", &["1", "3"])]);
    let root = put_index(&s, &phone, &[first.clone(), second.clone()]);
    name_root(&mut phone, root).await;
    // The tablet hasn't read of the history yet, and then not its index.
    assert_eq!(moved(&s, &tablet, "a").await, Moved::NoHistory);
    tablet.receive(None).await.unwrap();
    assert_eq!(moved(&s, &tablet, "a").await, Moved::CantTell);
    assert_eq!(look_up(&s, &tablet, &["a"]).await, [Found::CantTell]);
    // The root, then its page.
    assert_eq!(background(&s, &mut tablet).await, 2);
    s.w.homeserver.set_down(true);
    assert_eq!(background(&s, &mut tablet).await, 0);
    assert_eq!(
        moved(&s, &tablet, "a").await,
        Moved::Listed(vec![first.name, second.name])
    );
    assert_eq!(
        moved(&s, &tablet, "b").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(moved(&s, &tablet, "c").await, Moved::NotListed);
    // A restart keeps it.
    let me = tablet.app_id();
    drop(tablet);
    let tablet = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    assert_eq!(moved(&s, &tablet, "c").await, Moved::NotListed);
}

/// An app whose protocol had no history yet read past the history record in the feed, as past a
/// write of a collection it doesn't know. Once the protocol has one, the app lists its collections
/// before it says that nothing moved.
#[tokio::test]
async fn test_history_of_an_updated_protocol_is_listed_first() {
    let s = with_history();
    let earlier = Arc::new(ItemsProtocol::default());
    let request = s.approve(&app_keys("phone"), &ALL_PERMISSIONS);
    let mut phone = App::join(s.env(), earlier, World::config(), request)
        .await
        .unwrap();
    let mut tablet = joined(&s, "tablet").await;
    let first = s.target("first");
    let live = value(&["first"]);
    tablet.put_record(&first, &live, vec![]).await.unwrap();
    let file = move_record(&s, &mut tablet, "first", &["first"]).await;
    phone.receive(None).await.unwrap();
    let me = phone.app_id();
    drop(phone);

    let load = || App::load(s.env(), s.protocol.clone(), World::config(), me);
    let mut phone = load().await.unwrap();
    assert_eq!(moved(&s, &phone, "first").await, Moved::CantTell);
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "first").await, Moved::Listed(vec![file]));
    // Once is enough: the next start owes no listing.
    drop(phone);
    let phone = load().await.unwrap();
    assert!(!phone.reader().exists(LIST_DUE).await.unwrap());
    assert_eq!(moved(&s, &phone, "first").await, Moved::Listed(vec![file]));
}

/// While the app owes a listing of its collections, or another read of the history record, that
/// record may be older than what it knows of the others, in a step of the same read too.
#[tokio::test]
async fn test_history_record_that_may_be_old_cant_tell() {
    for listing in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let root = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
        let mut tx = phone.tx().unwrap();
        if listing {
            owe_listing(&mut tx, &["sample".into()]).unwrap();
        } else {
            let key = phone.record_key(&history()).unwrap();
            let generation = phone.state.meta.generation;
            let at = FeedPosition { generation, seq: 1 };
            phone.mark_unlisted(&key, at, &mut tx).await.unwrap();
        }
        let step = ReceiveContext::new(
            &phone.state,
            &phone.protocols,
            "sample",
            phone.env.store.store().as_ref(),
            &phone.ns,
            false,
            &[],
            &[],
            tx.pending_writes(),
        );
        let Wanted {
            collection,
            policy,
            key,
            ..
        } = wanted(&s, &phone, "b");
        let answer = step.moved(&collection, &policy, &key, 0).unwrap();
        assert_eq!(answer, Moved::CantTell, "listing: {listing}");
        phone.commit(tx).await.unwrap();
        for natural in ["a", "b"] {
            assert_eq!(moved(&s, &phone, natural).await, Moved::CantTell);
        }
        assert_eq!(look_up(&s, &phone, &["b"]).await, [Found::CantTell]);
        phone.receive(None).await.unwrap();
        assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    }
}

/// A record found gone by a read ahead of the feed may have moved since the app last heard of
/// the history record. It can't be told until the app has read that one too.
#[tokio::test]
async fn test_history_record_from_before_the_read_that_found_a_record_gone_cant_tell() {
    for by_feed in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        phone
            .put_record(&target, &value(&["1"]), vec![])
            .await
            .unwrap();
        tablet.receive(None).await.unwrap();
        let root = move_record(&s, &mut phone, "a", &["1"]).await;
        assert_eq!(moved(&s, &tablet, "a").await, Moved::NoHistory);
        // The tablet reads the delete by the record's key.
        tablet.read_record_fresh(&target).await.unwrap();
        let key = tablet.record_key(&target).unwrap();
        assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
        assert_eq!(moved(&s, &tablet, "a").await, Moved::CantTell);
        assert_eq!(moved(&s, &tablet, "b").await, Moved::NoHistory);
        if by_feed {
            tablet.receive(None).await.unwrap();
        } else {
            tablet.read_record_fresh(&history()).await.unwrap();
        }
        background(&s, &mut tablet).await;
        assert_eq!(moved(&s, &tablet, "a").await, Moved::Listed(vec![root]));
    }
}

/// A message is judged after every write that comes before it in the feed, the delete of a record
/// and the history record included.
#[tokio::test]
async fn test_history_is_current_to_a_message_after_the_delete() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    let target = s.target("b");
    phone
        .put_record(&target, &value(&["1"]), vec![])
        .await
        .unwrap();
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    s.protocol.has_history.store(false, SeqCst);
    phone.delete_record(&target, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    let shop = s.peer.apps()[0].cert.app_id();
    let body = json!({ "text": "late" });
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &[tablet.app_id()])
        .unwrap();
    let key = tablet.record_key(&target).unwrap();
    *s.protocol.asks_moved.lock().unwrap() = Some(key);
    tablet.receive(None).await.unwrap();
    assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
    let told = std::mem::take(&mut *s.protocol.told_moved.lock().unwrap());
    assert_eq!(told, [Moved::NotListed]);
}

/// A listing reads the history record after the records of its history: one of them that moves
/// between the two is missing from the first and named by the second.
#[tokio::test]
async fn test_history_record_is_listed_after_the_records_of_its_history() {
    let s = with_history();
    let collections = vec![history().collection, items()];
    *s.protocol.collections.lock().unwrap() = Some(collections);
    let mut phone = joined(&s, "phone").await;
    let names = ["a", "b", "c", "d", "e", "f"];
    for natural in names {
        let target = s.target(natural);
        phone
            .put_record(&target, &value(&["1"]), vec![])
            .await
            .unwrap();
    }
    // The last of them in a listing, whose first call ends before it.
    let last = names
        .into_iter()
        .max_by_key(|natural| phone.record_key(&s.target(natural)).unwrap())
        .unwrap();
    let mut tablet = s.join("tablet").await;
    s.w.dispatch.lock().max_page_bytes = 1;
    assert!(tablet.list_collections().await.unwrap());
    let file = move_record(&s, &mut phone, last, &["1"]).await;
    while tablet.list_collections().await.unwrap() {}
    assert!(!tablet.listing_owed().await.unwrap());
    // The feed hasn't brought the history record yet.
    background(&s, &mut tablet).await;
    assert_eq!(moved(&s, &tablet, last).await, Moved::Listed(vec![file]));
}

#[tokio::test]
async fn test_history_look_up_reads_each_file_once_and_gives_every_value() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
    let second = put_file(&s, &phone, &[("a", &["1", "3"])]);
    let root = put_index(&s, &phone, &[first.clone(), second.clone()]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let found = look_up(&s, &phone, &["a", "b", "c"]).await;
    assert_eq!(
        found,
        [
            Found::Values(vec![value(&["1"]), value(&["1", "3"])]),
            Found::Values(vec![value(&["2"])]),
            Found::NotListed,
        ]
    );
    assert_eq!(file_reads(&s, &first.name), 1);
    assert_eq!(file_reads(&s, &second.name), 1);
    assert!(!format!("{found:?}").contains('3'));
}

/// A file that is gone, changed or out of reach is no word on the record, even where another
/// file has a value of it.
#[tokio::test]
async fn test_history_look_up_of_a_file_it_cant_read_cant_tell() {
    for spoiled in ["down", "gone", "changed"] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
        let second = put_file(&s, &phone, &[("a", &["1", "3"])]);
        let root = put_index(&s, &phone, &[first.clone(), second.clone()]);
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        match spoiled {
            "down" => s.w.homeserver.set_down(true),
            "gone" => spoil(&s, StoredKind::File, &second.name, None),
            _ => spoil(&s, StoredKind::File, &second.name, Some(b"{}")),
        }
        let found = look_up(&s, &phone, &["a", "b"]).await;
        assert_eq!(found.first(), Some(&Found::CantTell), "{spoiled}");
        assert_eq!(
            found.get(1) == Some(&Found::Values(vec![value(&["2"])])),
            spoiled != "down",
            "{spoiled}: {found:?}"
        );
    }
}

/// A record the index didn't list when the look-up began may have moved while it ran.
#[tokio::test]
async fn test_history_look_up_over_a_changed_index_cant_tell() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let asked = [wanted(&s, &phone, "a"), wanted(&s, &phone, "b")];
    let began = phone.look_up(&asked).await.unwrap();
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[first, second]);
    name_root(&mut phone, root).await;
    let read = began.read(s.w.homeserver.as_ref()).await;
    assert_eq!(
        phone.finish_look_up(read).await.unwrap(),
        [Found::Values(vec![value(&["1"])]), Found::CantTell]
    );
}

/// Two keys can begin alike, so a file can turn out not to have a record its page lists. By then
/// the record may be in another file.
#[tokio::test]
async fn test_history_look_up_of_a_file_without_the_record_goes_by_the_index_now() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let keys = ["a", "b"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let first = ListedFile::new(first.name, &keys).unwrap();
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let asked = [wanted(&s, &phone, "b")];
    for (moves, found) in [(false, Found::NotListed), (true, Found::CantTell)] {
        let began = phone.look_up(&asked).await.unwrap();
        if moves {
            let second = put_file(&s, &phone, &[("b", &["2"])]);
            let root = put_index(&s, &phone, &[first.clone(), second]);
            name_root(&mut phone, root).await;
            background(&s, &mut phone).await;
        }
        let read = began.read(s.w.homeserver.as_ref()).await;
        assert_eq!(phone.finish_look_up(read).await.unwrap(), [found]);
    }
    let found = look_up(&s, &phone, &["b"]).await;
    assert_eq!(found, [Found::Values(vec![value(&["2"])])]);
}

/// A root or page the Homeserver hasn't, or has other bytes for, leaves the history as one the
/// app can't tell of, and the next run reads it again.
#[tokio::test]
async fn test_history_index_that_cant_be_read_is_read_again() {
    for kind in [StoredKind::Root, StoredKind::Page] {
        for changed in [false, true] {
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            let root = put_index(&s, &phone, std::slice::from_ref(&file));
            name_root(&mut phone, root).await;
            let identity = s.w.alice.public();
            let path =
                s.w.homeserver
                    .paths(&identity, &kind.folder(FOLDER))
                    .pop()
                    .unwrap();
            let kept = s.w.homeserver.file(identity, &path).unwrap();
            if changed {
                s.w.homeserver.put(identity, &path, b"{}".to_vec());
            } else {
                s.w.homeserver.remove(identity, &path);
            }
            background(&s, &mut phone).await;
            assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell, "{kind:?}");
            assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell, "{kind:?}");
            s.w.homeserver.put(identity, &path, kept);
            background(&s, &mut phone).await;
            assert_eq!(
                moved(&s, &phone, "a").await,
                Moved::Listed(vec![file.name]),
                "{kind:?}"
            );
        }
    }
}

/// Once a part of the index was lost, a record the index doesn't list may have been listed there
/// if it is older than that.
#[tokio::test]
async fn test_history_after_a_lost_part_goes_by_the_records_date() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    // Its page lists "c", and the file turns out not to have it.
    let keys = ["a", "c"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let file = ListedFile::new(file.name, &keys).unwrap();
    let files = std::slice::from_ref(&file);
    let root = put_index_after_a_loss(&s, &phone, files, Some(5_000));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    assert_eq!(
        moved_of(&s, &phone, "a", 4_999).await,
        Moved::Listed(vec![file.name])
    );
    for (dated_ms, moved, found) in [
        (4_999, Moved::CantTell, Found::CantTell),
        (5_000, Moved::NotListed, Found::NotListed),
    ] {
        assert_eq!(moved_of(&s, &phone, "b", dated_ms).await, moved);
        let asked = ["a", "b", "c"].map(|natural| Wanted {
            dated_ms,
            ..wanted(&s, &phone, natural)
        });
        let look_up = phone.look_up(&asked).await.unwrap();
        let read = look_up.read(s.w.homeserver.as_ref()).await;
        assert_eq!(
            phone.finish_look_up(read).await.unwrap(),
            [Found::Values(vec![value(&["1"])]), found.clone(), found]
        );
    }
}

/// Of several indexes the joined one keeps the latest time of a loss.
#[tokio::test]
async fn test_history_joined_after_lost_parts_keeps_the_latest_time() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    for (natural, lost_before) in [("a", Some(5_000)), ("b", None), ("c", Some(7_000))] {
        let file = put_file(&s, &phone, &[(natural, &["1"])]);
        put_index_after_a_loss(&s, &phone, &[file], lost_before);
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    background(&s, &mut phone).await;
    assert_eq!(moved_of(&s, &phone, "d", 6_999).await, Moved::CantTell);
    assert_eq!(moved_of(&s, &phone, "d", 7_000).await, Moved::NotListed);
}

/// A root without the time of a loss that an earlier one had doesn't take it back, on the device
/// or in the index this app joins after a provider loss.
#[tokio::test]
async fn test_history_keeps_the_time_of_a_lost_part_that_a_later_root_leaves_out() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let files = std::slice::from_ref(&file);
    let lost = put_index_after_a_loss(&s, &phone, files, Some(5_000));
    name_root(&mut phone, lost).await;
    background(&s, &mut phone).await;
    let other = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[file, other]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let told = async |app: &App| {
        let before = moved_of(&s, app, "c", 4_999).await;
        (before, moved_of(&s, app, "c", 5_000).await)
    };
    let expected = (Moved::CantTell, Moved::NotListed);
    assert_eq!(told(&phone).await, expected);
    spoil(&s, StoredKind::Root, &lost, None);
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    background(&s, &mut phone).await;
    assert_eq!(told(&phone).await, expected);
    let mut tablet = joined(&s, "tablet").await;
    background(&s, &mut tablet).await;
    assert_eq!(told(&tablet).await, expected);
}

/// An app that writes a new root removes the one before. A run that listed that one lists the
/// folder again.
#[tokio::test]
async fn test_history_join_lists_again_when_a_root_goes_meanwhile() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let replaced = put_index(&s, &phone, std::slice::from_ref(&first));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let mut run = HistoryRun::reading();
    let list = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let answer = list.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    put_index(&s, &phone, &[first.clone(), second.clone()]);
    spoil(&s, StoredKind::Root, &replaced, None);
    finish(&s, &mut phone, &mut run).await;
    assert_eq!(
        moved(&s, &phone, "a").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(
        moved(&s, &phone, "b").await,
        Moved::Listed(vec![second.name])
    );
}

/// A run lists the folder again once, whatever the Homeserver names.
#[tokio::test]
async fn test_history_join_ends_when_every_listing_names_another_root() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let homeserver = Lists::new(&s, with_another_root);
    for run in 1..=2 {
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(homeserver.listings.load(SeqCst), 2 * run);
        assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    }
}

/// A name that is no file's may stand for one the app can't see, so a listing with it is neither
/// empty nor whole.
#[tokio::test]
async fn test_history_listing_with_a_name_that_doesnt_read_says_nothing() {
    for with_a_root in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        if with_a_root {
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            put_index(&s, &phone, &[file]);
        }
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        let homeserver = Lists::new(&s, |_, mut names| {
            names.push("root/cut".into());
            names
        });
        let written = s.w.dispatch.applied().len();
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell);
        assert_eq!(s.w.dispatch.applied().len(), written);
        background(&s, &mut phone).await;
        let now = [Moved::NoHistory, Moved::NotListed];
        assert_eq!(moved(&s, &phone, "b").await, now[usize::from(with_a_root)]);
    }
}

/// The index is read from the store once, and again after its rows changed.
#[tokio::test]
async fn test_history_index_is_opened_once_until_it_changes() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let listed = Moved::Listed(vec![first.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
    // Without its rows the store has no index any more: what answers now is in memory.
    let mut tx = phone.tx().unwrap();
    tx.delete_prefixes(&["hist/", "histp/"]).unwrap();
    phone.commit(tx).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, listed);
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[first, second.clone()]);
    name_root(&mut phone, root).await;
    for natural in ["a", "b"] {
        assert_eq!(moved(&s, &phone, natural).await, Moved::CantTell);
    }
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, listed);
    assert_eq!(
        moved(&s, &phone, "b").await,
        Moved::Listed(vec![second.name])
    );
}

/// A later index without a file an earlier one named doesn't take the file away on a device
/// that knows of it.
#[tokio::test]
async fn test_history_index_keeps_the_files_a_later_one_leaves_out() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&second));
    name_root(&mut phone, root).await;
    assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell);
    background(&s, &mut phone).await;
    assert_eq!(
        moved(&s, &phone, "a").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(
        moved(&s, &phone, "b").await,
        Moved::Listed(vec![second.name])
    );
}

/// After a provider loss the history record that comes back may be older than an index another
/// app wrote: the files of every root at the Homeserver go into one.
#[tokio::test]
async fn test_history_joins_every_index_after_a_provider_loss() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    // Another app wrote this one, and the loss took the record that named it.
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    put_index(&s, &phone, std::slice::from_ref(&second));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    for natural in ["a", "b"] {
        assert_eq!(moved(&s, &phone, natural).await, Moved::CantTell);
    }
    background(&s, &mut phone).await;
    let listed = |file: &ListedFile| Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed(&first));
    assert_eq!(moved(&s, &phone, "b").await, listed(&second));
    assert_eq!(moved(&s, &phone, "c").await, Moved::NotListed);
    // The other app reads what was joined, and joins nothing again.
    tablet.receive(None).await.unwrap();
    let written = s.w.dispatch.applied().len();
    background(&s, &mut tablet).await;
    assert_eq!(moved(&s, &tablet, "b").await, listed(&second));
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// Another app joins the indexes and adds a file while this app's joined index is on its way.
/// What this app then reads of that isn't written over.
#[tokio::test]
async fn test_history_join_gives_way_to_a_record_written_meanwhile() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let [first, second] = files;
    let root = put_index(&s, &tablet, &[first.clone(), second, later.clone()]);
    name_root(&mut tablet, root).await;
    phone.receive(None).await.unwrap();
    phone.finish_history_task(&mut run, written).await.unwrap();
    finish(&s, &mut phone, &mut run).await;
    let key = phone.record_key(&history()).unwrap();
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    let named = HistoryPointer::read(record.content.value().unwrap()).unwrap();
    assert_eq!(named.index, root);
    assert_eq!(
        moved(&s, &phone, "a").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(
        moved(&s, &phone, "c").await,
        Moved::Listed(vec![later.name])
    );
}

/// As above, where this app hears of the other one's write by its own being refused.
#[tokio::test]
async fn test_history_join_goes_on_from_the_write_that_came_first() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let root = put_index(&s, &tablet, std::slice::from_ref(&later));
    name_root(&mut tablet, root).await;
    phone.finish_history_task(&mut run, written).await.unwrap();
    finish(&s, &mut phone, &mut run).await;
    // The tablet's index lacks the first two files, which the phone goes on to know.
    for (natural, file) in ["a", "b", "c"].iter().zip(files.iter().chain([&later])) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// A write of the history record that this app refuses may name an index nothing else does, as
/// may the one it goes by that is no longer the current one. Both count, also when no listing
/// shows them.
#[tokio::test]
async fn test_history_joins_the_index_of_a_write_the_app_refuses() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let [first, second] = files
        .each_ref()
        .map(|file| put_index(&s, &phone, std::slice::from_ref(file)));
    name_root(&mut phone, first).await;
    tablet.receive(None).await.unwrap();
    refused_by_others(&s, &mut tablet, second).await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&history()).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    let homeserver = Lists::new(&s, |_, _| Vec::new());
    finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
    for (natural, file) in ["a", "b"].iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
    assert!(!phone.shared_record(&key).await.unwrap().unwrap().flagged);
    // A new app goes by what was written.
    let mut other = joined(&s, "other").await;
    background(&s, &mut other).await;
    assert_eq!(moved(&s, &other, "c").await, Moved::NotListed);
}

/// A write the app refuses that also has a later version stays: only an app that reads it can say
/// what it names.
#[tokio::test]
async fn test_history_record_refused_with_a_later_version_is_left_as_it_is() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let later = json!({ "v": 2, "index": b64(&root), "items": ["x"] });
    let later = later.to_string().into_bytes();
    tablet.put_record(&history(), &later, vec![]).await.unwrap();
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&history()).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
    let written = s.w.dispatch.applied().len();
    background(&s, &mut phone).await;
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell);
}

/// A write this app refuses while its joined index is on its way changes nothing of what it goes
/// by, and is still not written over unread.
#[tokio::test]
async fn test_history_join_gives_way_to_a_write_the_app_refuses() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    let [first, _] = files
        .each_ref()
        .map(|file| put_index(&s, &phone, std::slice::from_ref(file)));
    name_root(&mut phone, first).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    let written = joined_index(&s, &mut phone, &mut run).await;
    let key = phone.record_key(&history()).unwrap();
    let before = phone.shared_record(&key).await.unwrap().unwrap();
    let later = put_file(&s, &tablet, &[("c", &["3"])]);
    let root = put_index(&s, &tablet, std::slice::from_ref(&later));
    refused_by_others(&s, &mut tablet, root).await;
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.flagged && held.version == before.version);
    phone.finish_history_task(&mut run, written).await.unwrap();
    finish(&s, &mut phone, &mut run).await;
    let listed = Moved::Listed(vec![later.name]);
    assert_eq!(moved(&s, &phone, "c").await, listed);
}

/// A history record no app reads, written or first read so, is joined and written again.
#[tokio::test]
async fn test_history_record_without_a_value_is_written_again() {
    let written: [fn([u8; 32]) -> serde_json::Value; 3] = [
        |_| json!({ "v": 1 }),
        |root| json!({ "v": 0, "index": b64(&root) }),
        |root| json!({ "v": 1, "index": b64(&root), "items": ["x"] }),
    ];
    for (case, written) in written.into_iter().enumerate() {
        let s = with_history();
        let mut tablet = joined(&s, "tablet").await;
        let file = put_file(&s, &tablet, &[("a", &["1"])]);
        let root = put_index(&s, &tablet, std::slice::from_ref(&file));
        let written = written(root).to_string().into_bytes();
        // The last one is no write the phone takes.
        *s.protocol.forbidden.lock().unwrap() = Some("x".into());
        tablet
            .put_record(&history(), &written, vec![])
            .await
            .unwrap();
        let mut phone = joined(&s, "phone").await;
        let key = phone.record_key(&history()).unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content.value().is_none(), case == 2);
        assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
        background(&s, &mut phone).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed, "{case}");
        tablet.receive(None).await.unwrap();
        background(&s, &mut tablet).await;
        assert_eq!(moved(&s, &tablet, "a").await, listed, "{case}");
    }
}

/// An app that holds a scope reads the records of its sub-scopes, each with a history of its own,
/// also where no app's certificate names the sub-scope. The history record shows which there are,
/// and where a provider loss took it, the records do.
#[tokio::test]
async fn test_history_of_a_sub_scope_is_read_under_its_parent() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let shop = items.sub_scope("shop").unwrap();
    for lost in [false, true] {
        let s = with_history();
        let collections = vec![items.clone(), histories.clone()];
        *s.protocol.collections.lock().unwrap() = Some(collections);
        let mut phone = joined(&s, "phone").await;
        let gone = RecordTarget::new(shop.clone(), b"gone");
        let gone = phone.record_key(&gone).unwrap();
        let mut file = HistoryFile::default();
        file.add(&shop.name, gone, &value(&["2"])).unwrap();
        let put = |kind, json: Vec<u8>| put_stored_of(&s, &phone, &shop.policy, kind, &json);
        let file = file
            .listed(put(StoredKind::File, file.to_json().unwrap()))
            .unwrap();
        let update = Index::with_files(None, [&file], None).unwrap().unwrap();
        let page = put(StoredKind::Page, update.pages[0].to_json().unwrap());
        let root = update.root(&[page]).unwrap();
        let root = put(StoredKind::Root, root.to_json().unwrap());
        if lost {
            let held = RecordTarget::new(shop.clone(), b"held");
            let held = phone.put_record(&held, &value(&["1"]), vec![]).await;
            held.unwrap();
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
        } else {
            let record = RecordTarget::new(histories.sub_scope("shop").unwrap(), b"");
            let named = HistoryPointer::new(root).to_json().unwrap();
            phone.put_record(&record, &named, vec![]).await.unwrap();
        }
        background(&s, &mut phone).await;
        let answer = phone.moved(&shop.name, &shop.policy, &gone, 0).await;
        assert_eq!(answer.unwrap(), Moved::Listed(vec![file.name]), "{lost}");
    }
}

/// The history record has the scopes of the records that move, in a collection of their protocol:
/// their files are sealed for its readers.
#[tokio::test]
async fn test_history_refuses_a_record_of_other_scopes_or_no_collection() {
    let policy = |read: &str, write: &str| Policy::new(read, &[write]).permanent(None);
    for collections in [
        vec![Collection::new(
            "sample.history",
            policy("sample-b", "sample-a"),
        )],
        vec![Collection::new(
            "sample.history",
            policy("sample-a", "sample-b"),
        )],
        vec![Collection::new(
            "sample.history",
            Policy::new("sample-a", &["sample-a"]),
        )],
        vec![],
    ] {
        let s = with_history();
        let phone = joined(&s, "phone").await;
        let registered = [vec![items()], collections.clone()].concat();
        *s.protocol.collections.lock().unwrap() = Some(registered);
        let Wanted {
            collection,
            policy,
            key,
            ..
        } = wanted(&s, &phone, "a");
        let refused = phone.moved(&collection, &policy, &key, 0).await;
        assert!(
            matches!(refused, Err(AppError::Refused(Refusal::Usage(_)))),
            "{collections:?}: {refused:?}"
        );
    }
}

/// With one root at the Homeserver there is nothing to join: the record names it again, so
/// that the generation after the loss has its own word for it.
#[tokio::test]
async fn test_history_names_the_only_index_again_after_a_provider_loss() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
    let key = phone.record_key(&history()).unwrap();
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(record.version.generation, 2);
    let paths =
        s.w.homeserver
            .paths(&s.w.alice.public(), &StoredKind::Root.folder(FOLDER));
    assert_eq!(paths, [StoredKind::Root.path(FOLDER, &root)]);
}

/// The history record can go with the provider. The roots at the Homeserver still say that
/// records moved.
#[tokio::test]
async fn test_history_whose_record_a_loss_took_is_found_at_the_homeserver() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    phone.receive(None).await.unwrap();
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    put_index(&s, &phone, std::slice::from_ref(&file));
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
}

#[tokio::test]
async fn test_history_a_loss_with_no_index_at_the_homeserver_moved_nothing() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    // Neither a Homeserver that fails nor one the user has left says so.
    s.w.homeserver.set_down(true);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    s.w.homeserver.set_down(false);
    s.w.homeserver.set_left(true);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    s.w.homeserver.set_left(false);
    assert_eq!(background(&s, &mut phone).await, 1);
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// Another write of the history record, brought back by an upload, may name an index with more
/// files. The app joins every index there is and writes the record again, which settles it.
#[tokio::test]
async fn test_history_joins_the_indexes_of_a_divergent_record() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    put_index(&s, &phone, std::slice::from_ref(&second));
    let key = phone.record_key(&history()).unwrap();
    s.w.dispatch
        .make_divergent(app_keys("tablet").app_id_bytes(), key, [1; 32])
        .unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().divergent);
    assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell);
    background(&s, &mut phone).await;
    for (natural, file) in [("a", &first), ("b", &second)] {
        assert_eq!(
            moved(&s, &phone, natural).await,
            Moved::Listed(vec![file.name])
        );
    }
    assert!(!s.w.dispatch.lock().shared.divergent.contains_key(&key));
    assert_eq!(background(&s, &mut phone).await, 0);
}

/// Joining ends with a write of the history record, so an app that may not write it leaves the
/// indexes to one that may.
#[tokio::test]
async fn test_history_is_joined_by_an_app_that_may_write_the_record() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-update"]);
    let items = Collection::new("sample.items", policy.clone());
    let record = Collection::new("sample.history", policy.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), record.clone()]);
    let mut reader = joined(&s, "reader").await;
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    writer.receive(None).await.unwrap();
    let target = RecordTarget::new(record, b"");
    let file = put_file(&s, &writer, &[("a", &["1"])]);
    let root = put_index(&s, &writer, std::slice::from_ref(&file));
    let value = HistoryPointer::new(root).to_json().unwrap();
    writer.put_record(&target, &value, vec![]).await.unwrap();
    lose_service(&s, 1);
    follow_the_loss(&mut writer).await;
    follow_the_loss(&mut reader).await;
    background(&s, &mut reader).await;
    let key = reader.record_key(&s.target("a")).unwrap();
    let (name, policy) = (&items.name, &items.policy);
    let unjoined = reader.moved(name, policy, &key, 0).await.unwrap();
    assert_eq!(unjoined, Moved::CantTell);
    background(&s, &mut writer).await;
    reader.receive(None).await.unwrap();
    background(&s, &mut reader).await;
    let joined = reader.moved(name, policy, &key, 0).await.unwrap();
    assert_eq!(joined, Moved::Listed(vec![file.name]));
}

/// An index that can't be read may name files no other does, so nothing is joined without it.
#[tokio::test]
async fn test_history_joins_nothing_while_an_index_cant_be_read() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let other = put_index(&s, &phone, std::slice::from_ref(&second));
    spoil(&s, StoredKind::Root, &other, Some(b"{}"));
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let written = s.w.dispatch.applied().len();
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell);
    assert_eq!(s.w.dispatch.applied().len(), written);
}

/// A copy kept over a delete goes once a history file accounts for all the app has seen of the
/// record, and stays where the file has less.
#[tokio::test]
async fn test_history_lets_a_copy_go_that_a_file_accounts_for() {
    let cases: [(&[&str], bool); 4] = [
        (&["original"], true),
        (&["original", "later"], true),
        (&["other"], false),
        (&[], false),
    ];
    for (filed, goes) in cases {
        let (s, mut creator, mut phone, target) = Box::pin(delete_scoped_record()).await;
        let (_, delete) = creator.record_op(&target, None, vec![]).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);
        let collections = vec![target.collection.clone(), history().collection];
        *s.protocol.collections.lock().unwrap() = Some(collections);
        phone.receive(None).await.unwrap();
        let mut content = HistoryFile::default();
        let key = phone.record_key(&target).unwrap();
        content
            .add(&target.collection.name, key, &value(filed))
            .unwrap();
        let name = put_stored(&s, &phone, StoredKind::File, &content.to_json().unwrap());
        let root = put_index(&s, &phone, &[content.listed(name).unwrap()]);
        name_root(&mut phone, root).await;
        s.w.dispatch
            .app_op(&app_keys("creator"), delete)
            .map(drop)
            .unwrap();
        phone.receive(None).await.unwrap();
        let copy = phone.shared_record(&key).await.unwrap().unwrap();
        assert!(copy.deleted);
        assert_eq!(ids(copy.content.value()), ["original"]);
        background(&s, &mut phone).await;
        let care = phone
            .records_needing_care(&target.collection.name)
            .await
            .unwrap();
        assert_eq!(care.is_empty(), goes, "{filed:?}");
        let held = phone.shared_record(&key).await.unwrap();
        assert_eq!(
            held.is_some_and(|record| record.deleted),
            !goes,
            "{filed:?}"
        );
        // Either way the record is found by its key.
        assert_eq!(
            phone
                .moved(&target.collection.name, &target.collection.policy, &key, 0)
                .await
                .unwrap(),
            Moved::Listed(vec![name])
        );
        // A later run compares a copy that stays again, and only that.
        assert_eq!(background(&s, &mut phone).await, usize::from(!goes));
    }
}

#[tokio::test]
async fn test_history_has_one_run_at_a_time() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    let mut first = HistoryRun::reading();
    let task: HistoryTask = phone.next_history_task(&mut first).await.unwrap().unwrap();
    // Neither the run itself, whose answer isn't in, nor another one goes on.
    assert!(phone.next_history_task(&mut first).await.unwrap().is_none());
    assert_eq!(background(&s, &mut phone).await, 0);
    let answer = task.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut first, answer).await.unwrap();
    assert_eq!(finish(&s, &mut phone, &mut first).await, 1);
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
    // A run that ended leaves the way free, and so does one dropped with its task out.
    let root = put_index(&s, &phone, &[file.clone(), file]);
    name_root(&mut phone, root).await;
    let mut dropped = HistoryRun::reading();
    let task = phone.next_history_task(&mut dropped).await.unwrap();
    assert!(task.is_some());
    drop((task, dropped));
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
}

/// The history record can't be read under a certificate without its read scope, and a value of
/// a later version says nothing this app knows.
#[tokio::test]
async fn test_history_record_that_cant_be_read_cant_tell() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let later = json!({ "v": 2, "index": "x" }).to_string().into_bytes();
    phone.put_record(&history(), &later, vec![]).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    assert_eq!(background(&s, &mut phone).await, 0);
}

#[tokio::test]
async fn test_history_rows_go_when_the_app_leaves() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    assert!(!phone.reader().scan_raw("hist").await.unwrap().is_empty());
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    let began = phone.look_up(&[wanted(&s, &phone, "b")]).await.unwrap();
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(phone.reader().scan_raw("hist").await.unwrap().is_empty());
    // An app without its keys knows of no history, which isn't that there is none.
    assert_eq!(moved(&s, &phone, "b").await, Moved::CantTell);
    let read = began.read(s.w.homeserver.as_ref()).await;
    assert_eq!(phone.finish_look_up(read).await.unwrap(), [Found::CantTell]);
}
