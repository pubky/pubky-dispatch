//! Histories at the identity's Homeserver (Dispatch spec 10.4): the index on the device, looking
//! records up, joining indexes after a provider loss, and letting copies go.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::history::{
    Binding, HistoryFile, HistoryPointer, Index, ListedFile, StoredKind,
};

use super::*;
use crate::app::{
    Found, HistoryHomeserver, HistoryRun, HistoryTask, HomeserverReader, HomeserverWriter,
    LeaveMode, Moved, UserConfirmed, Wanted,
};
use crate::error::TransportError;
use crate::testing::TestHomeserver;
use crate::transport::BoxFuture;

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

/// Put a file of `kind` at the Homeserver as an app of the identity does: its name.
fn put_stored(s: &Setup, app: &App, kind: StoredKind, json: &[u8]) -> [u8; 32] {
    let identity = s.w.alice.public();
    let named = s.protocol.history_of("", &items().policy).unwrap();
    let stored = Binding {
        identity: &identity,
        record_key: &app.record_key(&named.record).unwrap(),
        read_scope: "sample-a",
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
    file.listed(name)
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

fn file_reads(s: &Setup, name: &[u8; 32]) -> u64 {
    s.w.homeserver
        .reads(&s.w.alice.public(), &StoredKind::File.path(FOLDER, name))
}

/// The Homeserver, but that every listing names more files, which aren't there.
struct NamesMore<'a> {
    homeserver: &'a TestHomeserver,
    /// The names, by how many listings came before.
    more: fn(u64) -> Vec<[u8; 32]>,
    listings: AtomicU64,
}

impl<'a> NamesMore<'a> {
    fn new(s: &'a Setup, more: fn(u64) -> Vec<[u8; 32]>) -> Self {
        Self {
            homeserver: &s.w.homeserver,
            more,
            listings: AtomicU64::new(0),
        }
    }
}

/// Another name at each listing.
fn another_root(listings: u64) -> Vec<[u8; 32]> {
    let mut name = [0; 32];
    name[..8].copy_from_slice(&listings.to_be_bytes());
    vec![name]
}

impl HomeserverReader for NamesMore<'_> {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        self.homeserver.get(identity, path)
    }
}

impl HomeserverWriter for NamesMore<'_> {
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

impl HistoryHomeserver for NamesMore<'_> {
    fn list(
        &self,
        identity: [u8; 32],
        folder: String,
    ) -> BoxFuture<'_, Result<Vec<String>, TransportError>> {
        let more = (self.more)(self.listings.fetch_add(1, SeqCst));
        Box::pin(async move {
            let mut names = self.homeserver.list(identity, folder).await?;
            names.extend(more.iter().map(|name| b64(name)));
            Ok(names)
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
    let mut phone = s.join("phone").await;
    let mut tablet = s.join("tablet").await;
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

#[tokio::test]
async fn test_history_look_up_reads_each_file_once_and_gives_every_value() {
    let s = with_history();
    let mut phone = s.join("phone").await;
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
        let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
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

/// A root or page the Homeserver hasn't, or has other bytes for, leaves the history as one the
/// app can't tell of, and the next run reads it again.
#[tokio::test]
async fn test_history_index_that_cant_be_read_is_read_again() {
    for kind in [StoredKind::Root, StoredKind::Page] {
        for changed in [false, true] {
            let s = with_history();
            let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    // Its page lists "c", and the file turns out not to have it.
    let keys = ["a", "c"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let file = ListedFile::new(file.name, &keys);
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
    let mut phone = s.join("phone").await;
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

/// An app that writes a new root removes the one before. A run that listed that one lists the
/// folder again.
#[tokio::test]
async fn test_history_join_lists_again_when_a_root_goes_meanwhile() {
    let s = with_history();
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    let homeserver = NamesMore::new(&s, another_root);
    for run in 1..=2 {
        finish_at(&homeserver, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(homeserver.listings.load(SeqCst), 2 * run);
        assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    }
}

/// The index is read from the store once, and again after its rows changed.
#[tokio::test]
async fn test_history_index_is_opened_once_until_it_changes() {
    let s = with_history();
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
    let mut tablet = s.join("tablet").await;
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
    let mut phone = s.join("phone").await;
    let mut tablet = s.join("tablet").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        put_index(&s, &phone, std::slice::from_ref(file));
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let mut run = HistoryRun::reading();
    // The list, the roots and the pages; then the joined index is written.
    for _ in 0..3 {
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
    }
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let written = task.run(s.w.homeserver.as_ref()).await;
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

/// With one root at the Homeserver there is nothing to join: the record names it again, so
/// that the generation after the loss has its own word for it.
#[tokio::test]
async fn test_history_names_the_only_index_again_after_a_provider_loss() {
    let s = with_history();
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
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
    let policy = Policy::new("sample-a", &["sample-update"]).permanent(None);
    let record = Collection::new("sample.history", policy);
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), record.clone()]);
    let mut reader = s.join("reader").await;
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    let target = RecordTarget::new(record, b"");
    let file = put_file(&s, &writer, &[("a", &["1"])]);
    let root = put_index(&s, &writer, std::slice::from_ref(&file));
    let value = HistoryPointer::new(root).to_json().unwrap();
    writer.put_record(&target, &value, vec![]).await.unwrap();
    lose_service(&s, 1);
    follow_the_loss(&mut writer).await;
    follow_the_loss(&mut reader).await;
    background(&s, &mut reader).await;
    assert_eq!(moved(&s, &reader, "a").await, Moved::CantTell);
    background(&s, &mut writer).await;
    reader.receive(None).await.unwrap();
    background(&s, &mut reader).await;
    assert_eq!(
        moved(&s, &reader, "a").await,
        Moved::Listed(vec![file.name])
    );
}

/// An index that can't be read may name files no other does, so nothing is joined without it.
#[tokio::test]
async fn test_history_joins_nothing_while_an_index_cant_be_read() {
    let s = with_history();
    let mut phone = s.join("phone").await;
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
        let root = put_index(&s, &phone, &[content.listed(name)]);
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
    let mut phone = s.join("phone").await;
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
    let mut phone = s.join("phone").await;
    let later = json!({ "v": 2, "index": "x" }).to_string().into_bytes();
    phone.put_record(&history(), &later, vec![]).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, Moved::CantTell);
    assert_eq!(background(&s, &mut phone).await, 0);
}

#[tokio::test]
async fn test_history_rows_go_when_the_app_leaves() {
    let s = with_history();
    let mut phone = s.join("phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    assert!(!phone.reader().scan_raw("hist").await.unwrap().is_empty());
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(phone.reader().scan_raw("hist").await.unwrap().is_empty());
}
