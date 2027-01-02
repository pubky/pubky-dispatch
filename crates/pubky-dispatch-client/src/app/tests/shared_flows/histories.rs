//! Histories at the identity's Homeserver (Dispatch spec 10.4): the index on the device, looking
//! records up, joining indexes after a provider loss, and letting copies go.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;

use pubky_dispatch_core::enc::{b64, unb64_array};
use pubky_dispatch_core::history::{
    Binding, HistoryFile, HistoryPointer, Index, IndexRoot, ListedFile, StoredKind, Unsealed,
};
use pubky_dispatch_core::keys::ScopeKeys;

use super::*;
use crate::app::records::record_key_of;
use crate::app::{
    Found, HistoryAnswer, HistoryHomeserver, HistoryRun, HistoryTask, HomeserverReader,
    HomeserverWriter, LeaveMode, LeaveReport, Moved, ProtocolSet, UserConfirmed, Wanted,
};
use crate::error::TransportError;
use crate::testing::TestHomeserver;
use crate::transport::BoxFuture;

mod batches;
mod copies;
mod filed;
mod idle;
mod interrupted;
mod join;
mod look_up;
mod lost;
mod meanwhile;
mod missing;
mod movable;
mod moved;
mod moving;
mod removed;
mod stubs;

const FOLDER: &str = "/priv/sample/history/";
/// Can't tell, but asking again may.
const MOVED_LATER: Moved = Moved::CantTell { later: true };
const FOUND_LATER: Found = Found::CantTell {
    later: true,
    values: Vec::new(),
};
/// Can't tell, and asking again doesn't help.
const MOVED_LOST: Moved = Moved::CantTell { later: false };
const FOUND_LOST: Found = Found::CantTell {
    later: false,
    values: Vec::new(),
};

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

/// The JSON of a stored file of `kind`.
fn stored_json(s: &Setup, app: &App, kind: StoredKind, name: &[u8; 32]) -> Value {
    let identity = s.w.alice.public();
    let binding = Binding {
        identity: &identity,
        record_key: &app.record_key(&history()).unwrap(),
        read_scope: "sample-a",
    };
    let path = kind.path(FOLDER, name);
    let bytes = s.w.homeserver.file(identity, &path).unwrap();
    let opened = binding.open(kind, &app.state.scope_keys, name, &bytes);
    let Ok(Unsealed::Json(json)) = opened else {
        panic!("the app can't open it");
    };
    serde_json::from_slice(&json).unwrap()
}

/// The root that the history record `app` holds names.
async fn named_root(app: &App) -> [u8; 32] {
    let key = app.record_key(&history()).unwrap();
    let record = app.shared_record(&key).await.unwrap().unwrap();
    HistoryPointer::read(record.content.value().unwrap())
        .unwrap()
        .index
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
    let path = kind.path(&named.folder, &stored.name);
    s.w.homeserver.put(identity, &path, stored.bytes);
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
    move_record_after(s, app, natural, held, vec![]).await.name
}

/// As [`move_record`], where the index names these files already.
async fn move_record_after(
    s: &Setup,
    app: &mut App,
    natural: &str,
    held: &[&str],
    mut files: Vec<ListedFile>,
) -> ListedFile {
    let file = put_file(s, app, &[(natural, held)]);
    files.push(file.clone());
    let root = put_index(s, app, &files);
    name_root(app, root).await;
    delete_as_moved(s, app, natural).await;
    file
}

/// `app` deletes the record of `natural` as one that moved it: no other write may, where the
/// protocol names a history. It holds the delete as one of a collection with a history.
async fn delete_as_moved(s: &Setup, app: &mut App, natural: &str) {
    let target = s.target(natural);
    s.protocol.has_history.store(false, SeqCst);
    app.delete_record(&target, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    let key = app.record_key(&target).unwrap();
    let held = app.records().held_for(&key, None).await.unwrap().unwrap();
    let mut tx = app.tx().unwrap();
    app.records().put_held(&mut tx, &key, &held).await.unwrap();
    app.commit(tx).await.unwrap();
}

/// The app after a restart of its process.
async fn restarted(s: &Setup, app: App) -> App {
    let me = app.app_id();
    drop(app);
    let app = App::load(s.env(), s.protocol.clone(), World::config(), me);
    app.await.unwrap()
}

async fn name_root(app: &mut App, root: [u8; 32]) {
    let value = HistoryPointer::new(root).to_json().unwrap();
    app.put_record(&history(), &value, vec![]).await.unwrap();
}

/// Name an index with one file containing just the record "a" with value "1".
async fn name_index_with_a(s: &Setup, phone: &mut App) -> (ListedFile, [u8; 32]) {
    let file = put_file(s, phone, &[("a", &["1"])]);
    let root = put_index(s, phone, std::slice::from_ref(&file));
    name_root(phone, root).await;
    (file, root)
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

async fn finish(s: &Setup, app: &mut App, run: &mut HistoryRun) -> usize {
    finish_at(s.w.homeserver.as_ref(), app, run).await
}

/// Run `run` at `homeserver` until it has nothing left: how many tasks it had.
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

/// As [`finish_at`], for a run that ends with an error: how many tasks came before it. A call
/// after it has nothing left.
async fn failed_at(
    homeserver: &dyn HistoryHomeserver,
    app: &mut App,
    run: &mut HistoryRun,
) -> (usize, AppError) {
    let mut tasks = 0;
    loop {
        match app.next_history_task(run).await {
            Ok(Some(task)) => {
                tasks += 1;
                assert!(tasks < 50, "the run doesn't end");
                let answer = task.run(homeserver).await;
                app.finish_history_task(run, answer).await.unwrap();
            }
            Ok(None) => panic!("the run ended without an error after {tasks} tasks"),
            Err(error) => {
                assert!(app.next_history_task(run).await.unwrap().is_none());
                return (tasks, error);
            }
        }
    }
}

async fn background(s: &Setup, app: &mut App) -> usize {
    finish(s, app, &mut HistoryRun::reading()).await
}

/// Read the index of these records, as for somebody who waits: how many tasks it took.
async fn index_of(s: &Setup, app: &mut App, natural: &[&str]) -> usize {
    let asked: Vec<_> = natural.iter().map(|n| wanted(s, app, n)).collect();
    let mut run = HistoryRun::index_of(&asked);
    finish_at(s.w.homeserver.as_ref(), app, &mut run).await
}

/// The key of the scope the records of [`items`] are read with at data epoch 2.
fn next_key(s: &Setup) -> ScopeKeys {
    ScopeKeys::derive_range(&s.w.alice, &["sample-a".into()], 2, 2)
}

/// As [`put_stored`], sealed with [`next_key`].
fn put_closed(s: &Setup, app: &App, kind: StoredKind, json: &[u8]) -> [u8; 32] {
    let identity = s.w.alice.public();
    let binding = Binding {
        identity: &identity,
        record_key: &app.record_key(&history()).unwrap(),
        read_scope: "sample-a",
    };
    let stored = binding.seal(kind, &next_key(s), 2, json).unwrap();
    s.w.homeserver
        .put(identity, &kind.path(FOLDER, &stored.name), stored.bytes);
    stored.name
}

/// What a read of the Homeserver gives.
type Answer = fn() -> Result<Option<Vec<u8>>, TransportError>;

/// The Homeserver, but that its listings give other names or no answer, or that one file isn't
/// answered for.
struct Lists<'a> {
    homeserver: &'a TestHomeserver,
    /// The names, by how many listings came before and what the Homeserver has.
    names: fn(u64, Vec<String>) -> Vec<String>,
    /// What a read gives of a file that isn't there.
    absent: Answer,
    listings: AtomicU64,
    /// The kind of files whose listing it doesn't answer.
    unlisted: Option<StoredKind>,
    unanswered: Option<String>,
    timeouts: AtomicU64,
}

impl<'a> Lists<'a> {
    fn new(s: &'a Setup, names: fn(u64, Vec<String>) -> Vec<String>) -> Self {
        Self {
            homeserver: &s.w.homeserver,
            names,
            absent: || Ok(None),
            listings: AtomicU64::new(0),
            unlisted: None,
            unanswered: None,
            timeouts: AtomicU64::new(0),
        }
    }
}

impl HomeserverReader for Lists<'_> {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        if self.unanswered.as_ref() == Some(&path) {
            self.timeouts.fetch_add(1, SeqCst);
            return Box::pin(async { Err(TransportError::Timeout) });
        }
        Box::pin(async move {
            match self.homeserver.get(identity, path, limit_ms).await? {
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
        let is_kind = |kind: StoredKind| folder.ends_with(&kind.folder("/"));
        let unlisted = self.unlisted.is_some_and(is_kind);
        Box::pin(async move {
            if unlisted {
                return Err(TransportError::Timeout);
            }
            let names = self.homeserver.list(identity, folder).await?;
            Ok((self.names)(before, names))
        })
    }

    fn is_current(&self, identity: [u8; 32]) -> BoxFuture<'_, Result<bool, TransportError>> {
        self.homeserver.is_current(identity)
    }
}

/// The Homeserver, for a grant without the history folder: with `writes` only the writes there
/// are refused.
struct Refuses<'a> {
    homeserver: &'a TestHomeserver,
    writes: bool,
}

impl Refuses<'_> {
    fn answer(&self, write: bool) -> Result<(), TransportError> {
        if write == self.writes {
            return Err(TransportError::Refused("no access".into()));
        }
        Ok(())
    }
}

impl HomeserverReader for Refuses<'_> {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        Box::pin(async move {
            self.answer(false)?;
            self.homeserver.get(identity, path, limit_ms).await
        })
    }
}

impl HomeserverWriter for Refuses<'_> {
    fn put(
        &self,
        identity: [u8; 32],
        path: String,
        bytes: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            self.answer(true)?;
            HomeserverWriter::put(self.homeserver, identity, path, bytes).await
        })
    }

    fn delete(
        &self,
        identity: [u8; 32],
        path: String,
    ) -> BoxFuture<'_, Result<(), TransportError>> {
        self.homeserver.delete(identity, path)
    }
}

impl HistoryHomeserver for Refuses<'_> {
    fn list(
        &self,
        identity: [u8; 32],
        folder: String,
    ) -> BoxFuture<'_, Result<Vec<String>, TransportError>> {
        Box::pin(async move {
            self.answer(false)?;
            self.homeserver.list(identity, folder).await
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
    // The listing the loss owes once its steps are done.
    app.receive(None).await.unwrap();
}

/// What the device keeps: the root whose pages it has all, and the names of its pages.
async fn kept(app: &App) -> (Option<String>, Vec<String>) {
    let mut roots = Vec::new();
    for (_, row) in app.reader().scan_raw("hist/").await.unwrap() {
        let row: Value = serde_json::from_slice(&row).unwrap();
        roots.push(row["d"]["root"]["name"].as_str().unwrap().to_owned());
    }
    assert!(roots.len() <= 1);
    let pages = app.reader().scan_raw("histp/").await.unwrap();
    let name = |row: String| row.rsplit('/').next().unwrap().to_owned();
    (
        roots.pop(),
        pages.into_iter().map(|(row, _)| name(row)).collect(),
    )
}

/// The names of the pages the Homeserver has.
fn pages_there(s: &Setup) -> Vec<String> {
    let folder = StoredKind::Page.folder(FOLDER);
    let paths = s.w.homeserver.paths(&s.w.alice.public(), &folder);
    let names = paths.iter().map(|path| path.strip_prefix(&folder).unwrap());
    names.map(ToOwned::to_owned).collect()
}

#[tokio::test]
async fn test_history_index_is_read_once_and_kept() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    s.w.homeserver.set_down(true);
    // Without a history record there is nothing to read, and nobody is asked.
    assert_eq!(background(&s, &mut tablet).await, 0);
    s.w.homeserver.set_down(false);
    let (_, root) = name_index_with_a(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    // The root, then its page.
    assert_eq!(background(&s, &mut tablet).await, 2);
    let index = (Some(b64(&root)), pages_there(&s));
    assert_eq!(kept(&tablet).await, index);
    s.w.homeserver.set_down(true);
    assert_eq!(background(&s, &mut tablet).await, 0);
    // A restart keeps it.
    let me = tablet.app_id();
    drop(tablet);
    let mut tablet = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    assert_eq!(background(&s, &mut tablet).await, 0);
    assert_eq!(kept(&tablet).await, index);
}

/// A root can name any number of pages. One task reads eight of them at most.
#[tokio::test]
async fn test_history_index_pages_are_read_eight_at_a_time() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let names: Vec<_> = (0..9_u8)
        .map(|n| {
            let file = put_file(&s, &phone, &[(&n.to_string(), &["1"])]);
            let update = Index::with_files(None, [&file], None).unwrap().unwrap();
            let page = update.pages[0].to_json().unwrap();
            put_stored(&s, &phone, StoredKind::Page, &page)
        })
        .collect();
    let root = IndexRoot::new(names).unwrap().to_json().unwrap();
    let root = put_stored(&s, &phone, StoredKind::Root, &root);
    name_root(&mut phone, root).await;
    assert_eq!(background(&s, &mut phone).await, 3);
    assert_eq!(kept(&phone).await, (Some(b64(&root)), pages_there(&s)));
}

/// A page goes from the device once a later index names all of its files, and stays while it has
/// one that no later index names.
#[tokio::test]
async fn test_history_index_keeps_the_files_a_later_one_leaves_out() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        let root = put_index(&s, &phone, std::slice::from_ref(file));
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        assert_eq!(kept(&phone).await, (Some(b64(&root)), pages_there(&s)));
    }
    let earlier = pages_there(&s);
    assert_eq!(earlier.len(), 2);
    let root = put_index(&s, &phone, &files);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let mut pages = pages_there(&s);
    pages.retain(|page| !earlier.contains(page));
    assert_eq!(pages.len(), 1);
    assert_eq!(kept(&phone).await, (Some(b64(&root)), pages));
}

/// A root or page the Homeserver hasn't, or has other bytes for, is asked for once: again for a
/// record somebody waits for, and after a restart.
#[tokio::test]
async fn test_history_index_that_cant_be_read_is_asked_for_once() {
    for kind in [StoredKind::Root, StoredKind::Page] {
        for changed in [None, Some(b"{}".as_slice())] {
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let (_, root) = name_index_with_a(&s, &mut phone).await;
            let name = match kind {
                StoredKind::Root => root,
                _ => unb64_array(&pages_there(&s)[0]).unwrap(),
            };
            let path = kind.path(FOLDER, &name);
            let stored = s.w.homeserver.file(s.w.alice.public(), &path).unwrap();
            spoil(&s, kind, &name, changed);
            let tasks = if kind == StoredKind::Root { 1 } else { 2 };
            for tasks in [tasks, 0] {
                assert_eq!(background(&s, &mut phone).await, tasks, "{kind:?}");
                assert_eq!(kept(&phone).await, (None, vec![]), "{kind:?}");
            }
            assert_eq!(index_of(&s, &mut phone, &["a"]).await, tasks, "{kind:?}");
            spoil(&s, kind, &name, Some(&stored));
            if changed.is_some() {
                phone = restarted(&s, phone).await;
                assert_eq!(background(&s, &mut phone).await, 2, "{kind:?}");
            } else {
                assert_eq!(background(&s, &mut phone).await, 0, "{kind:?}");
                assert_eq!(index_of(&s, &mut phone, &["a"]).await, 2, "{kind:?}");
            }
            assert_eq!(kept(&phone).await, (Some(b64(&root)), pages_there(&s)));
        }
    }
}

/// Another app replaced the index and removed the one before it, and this app hasn't heard of it:
/// it reads the history record again and goes on with the index named there.
#[tokio::test]
async fn test_history_index_replaced_meanwhile_is_read_from_the_record_now() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let (first, earlier) = name_index_with_a(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[first, second]);
    name_root(&mut phone, root).await;
    spoil(&s, StoredKind::Root, &earlier, None);
    // The earlier root, then the one named now and its page.
    assert_eq!(background(&s, &mut tablet).await, 3);
    assert_eq!(kept(&tablet).await.0, Some(b64(&root)));
}

/// What was read at a Homeserver the user has left says nothing, and one that doesn't answer ends
/// the run.
#[tokio::test]
async fn test_history_index_is_read_at_the_current_homeserver_only() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let (_, root) = name_index_with_a(&s, &mut phone).await;
    s.w.homeserver.set_left(true);
    assert_eq!(background(&s, &mut phone).await, 1);
    s.w.homeserver.set_left(false);
    s.w.homeserver.set_down(true);
    assert_eq!(background(&s, &mut phone).await, 1);
    s.w.homeserver.set_down(false);
    assert_eq!(kept(&phone).await, (None, vec![]));
    assert_eq!(background(&s, &mut phone).await, 2);
    assert_eq!(kept(&phone).await.0, Some(b64(&root)));
}

/// An app that holds a scope reads the histories of its sub-scopes, also where no app's
/// certificate names the sub-scope. Without access to their folder it goes past each of them.
#[tokio::test]
async fn test_history_of_a_sub_scope_is_read_under_its_parent() {
    for only_sub_scopes in [false, true] {
        Box::pin(read_under_the_parent(only_sub_scopes)).await;
    }
}

async fn read_under_the_parent(only_sub_scopes: bool) {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let s = with_history();
    s.protocol.only_sub_histories.store(only_sub_scopes, SeqCst);
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories.clone()]);
    let mut phone = joined(&s, "phone").await;
    let mut names = Vec::new();
    for sub in ["shop", "stall"] {
        let policy = items.sub_scope(sub).unwrap().policy;
        let file = ListedFile::new([1; 32], &[[2; 32]]).unwrap();
        let update = Index::with_files(None, [&file], None).unwrap().unwrap();
        let put = |kind, json: Vec<u8>| put_stored_of(&s, &phone, &policy, kind, &json);
        let page = put(StoredKind::Page, update.pages[0].to_json().unwrap());
        let root = update.root(&[page]).unwrap();
        let root = put(StoredKind::Root, root.to_json().unwrap());
        let record = RecordTarget::new(histories.sub_scope(sub).unwrap(), b"");
        let named = HistoryPointer::new(root).to_json().unwrap();
        phone.put_record(&record, &named, vec![]).await.unwrap();
        names.push(root);
    }
    let refuses = Refuses {
        homeserver: &s.w.homeserver,
        writes: false,
    };
    let mut run = HistoryRun::reading();
    assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 2);
    assert_eq!(background(&s, &mut phone).await, 0);
    let mut phone = restarted(&s, phone).await;
    assert_eq!(background(&s, &mut phone).await, 4);
    assert_eq!(background(&s, &mut phone).await, 0);
    let rows = phone.reader().scan_raw("hist/").await.unwrap();
    assert_eq!(rows.len(), names.len());
}

/// The histories of two sub-scopes, each with a history record of the phone's and as many indexes
/// as `roots`, of which the record names the last. What to ask for in each: a record in its first
/// file.
async fn two_histories(s: &Setup, roots: u8) -> (App, [Wanted; 2]) {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories.clone()]);
    let mut phone = joined(s, "phone").await;
    for sub in ["shop", "stall"] {
        let policy = items.sub_scope(sub).unwrap().policy;
        let mut named = [0; 32];
        for number in 1..=roots {
            let file = ListedFile::new([number; 32], &[[number; 32]]).unwrap();
            let update = Index::with_files(None, [&file], None).unwrap().unwrap();
            let put = |kind, json: Vec<u8>| put_stored_of(s, &phone, &policy, kind, &json);
            let page = put(StoredKind::Page, update.pages[0].to_json().unwrap());
            let root = update.root(&[page]).unwrap();
            named = put(StoredKind::Root, root.to_json().unwrap());
        }
        let record = RecordTarget::new(histories.sub_scope(sub).unwrap(), b"");
        let named = HistoryPointer::new(named).to_json().unwrap();
        phone.put_record(&record, &named, vec![]).await.unwrap();
    }
    let asked = ["shop", "stall"].map(|sub| Wanted {
        collection: items.name.clone(),
        policy: items.sub_scope(sub).unwrap().policy,
        key: [1; 32],
        dated_ms: 0,
    });
    (phone, asked)
}

/// How many of `asked` the index on the device lists.
async fn listed_of(app: &App, asked: &[Wanted]) -> usize {
    let mut listed = 0;
    for record in asked {
        let Wanted {
            collection,
            policy,
            key,
            dated_ms,
        } = record;
        let moved = app.moved(collection, policy, key, *dated_ms).await.unwrap();
        listed += usize::from(moved == Moved::Listed(vec![*key]));
    }
    listed
}

/// What goes wrong with one history leaves that one as it is: the run goes on with the next, says
/// what it was once nothing is left, and a later run goes on with the first. The write fails here,
/// of an index that is there or of one the app has just joined.
#[tokio::test]
async fn test_history_run_goes_on_past_a_history_that_fails() {
    for roots in [1, 2] {
        let s = with_history();
        let (mut phone, asked) = two_histories(&s, roots).await;
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        s.w.dispatch.fail_next(Fault::Error {
            path: "ops".into(),
            code: ErrorCode::TooLarge,
            current: json!(null),
        });
        let mut run = HistoryRun::reading();
        let (_, error) = failed_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
        assert_eq!(error.code(), Some(ErrorCode::TooLarge));
        assert_eq!(listed_of(&phone, &asked).await, 1);
        background(&s, &mut phone).await;
        assert_eq!(listed_of(&phone, &asked).await, 2);
    }
}

/// A store that fails ends the run at once, with what it was for the other histories.
#[tokio::test]
async fn test_history_run_ends_where_the_store_fails() {
    let s = with_history();
    let (mut phone, asked) = two_histories(&s, 1).await;
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    phone.set_store(StoreHandle::inline(store.clone()));
    store.fail_put_once(b"hist/");
    let mut run = HistoryRun::reading();
    let homeserver = s.w.homeserver.as_ref();
    let mut tasks = 0;
    let error = loop {
        match phone.next_history_task(&mut run).await {
            Ok(task) => {
                tasks += 1;
                let answer = task.unwrap().run(homeserver).await;
                phone.finish_history_task(&mut run, answer).await.unwrap();
            }
            Err(error) => break error,
        }
    };
    assert!(matches!(error, AppError::Store(_)));
    // The first one's root and page.
    assert_eq!(tasks, 2);
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());
    background(&s, &mut phone).await;
    assert_eq!(listed_of(&phone, &asked).await, 2);
}

/// The history record has the scopes of the records that move, in a collection of their protocol:
/// their files are sealed for its readers.
#[tokio::test]
async fn test_history_refuses_a_record_of_other_scopes_or_no_collection() {
    let policy = |read: &str, write: &str| Policy::new(read, &[write]).permanent(None);
    let named = |policy| vec![Collection::new("sample.history", policy)];
    for collections in [
        named(policy("sample-b", "sample-a")),
        named(policy("sample-a", "sample-b")),
        named(Policy::new("sample-a", &["sample-a"])),
        vec![],
    ] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let registered = [vec![items()], collections.clone()].concat();
        *s.protocol.collections.lock().unwrap() = Some(registered);
        let refused = phone.next_history_task(&mut HistoryRun::reading()).await;
        assert!(
            matches!(refused, Err(AppError::Refused(Refusal::Usage(_)))),
            "{collections:?}"
        );
        let (Collection { name, policy, .. }, key) = (items(), [1; 32]);
        let refused = phone.moved(&name, &policy, &key, 0).await;
        assert!(
            matches!(refused, Err(AppError::Refused(Refusal::Usage(_)))),
            "{collections:?}: {refused:?}"
        );
    }
}

/// A collection that can hold history records has no history, in itself or in another collection:
/// it is refused where registering couldn't tell.
#[tokio::test]
async fn test_history_refuses_one_for_a_collection_that_can_hold_history_records() {
    let policy = Policy::new("sample-a", &["sample-a"]).permanent(None);
    let own = Collection::new("sample.items", policy);
    for record in [own.clone(), history().collection] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let collections = vec![items(), own.clone(), history().collection];
        *s.protocol.collections.lock().unwrap() = Some(collections);
        *s.protocol.history_record.lock().unwrap() = Some(record.clone());
        let Collection { name, policy, .. } = items();
        let refused = phone.moved(&name, &policy, &[1; 32], 0).await;
        assert!(
            matches!(refused, Err(AppError::Refused(Refusal::Usage(_)))),
            "{record:?}"
        );
        let refused = phone.next_history_task(&mut HistoryRun::reading()).await;
        assert!(
            matches!(refused, Err(AppError::Refused(Refusal::Usage(_)))),
            "{record:?}"
        );
    }
}

/// A collection that can hold history records has no history itself, or a listing could read them
/// before the records they tell of. A protocol that gives it one is refused where it is
/// registered, also where it does so for sub-scopes only.
#[test]
fn test_history_of_a_collection_that_can_hold_history_records_is_refused() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-a"]);
    let own = Collection::new("sample.items", policy.clone().permanent(None));
    for only_sub_scopes in [false, true] {
        s.protocol.only_sub_histories.store(only_sub_scopes, SeqCst);
        let items = match only_sub_scopes {
            true => Collection::with_sub_scopes("sample.items", policy.clone()),
            false => items(),
        };
        let register = |collections: &[&Collection]| {
            let collections = collections.iter().copied().cloned().collect();
            *s.protocol.collections.lock().unwrap() = Some(collections);
            ProtocolSet::new(vec![s.protocol.clone()])
        };
        assert!(register(&[&history().collection, &items]).is_ok());
        for refused in [[&items, &own], [&own, &items]] {
            let refused = register(&refused);
            assert!(
                matches!(refused, Err(AppError::Refused(Refusal::Usage(_)))),
                "only sub-scopes: {only_sub_scopes}"
            );
        }
    }
}

/// The collection of the history records is known where a protocol has histories of sub-scopes
/// only: a listing reads it last.
#[tokio::test]
async fn test_history_collections_are_known_for_sub_scopes_only() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let s = with_history();
    s.protocol.only_sub_histories.store(true, SeqCst);
    *s.protocol.collections.lock().unwrap() = Some(vec![histories, items]);
    let phone = joined(&s, "phone").await;
    let known = phone.protocols.history_collections();
    assert_eq!(known.into_iter().collect::<Vec<_>>(), ["sample.history"]);
}

/// After a provider loss a kept batch goes that writes a history record, whose root was made before
/// the indexes are joined, also one of a sub-scope. One that writes another record that is
/// permanent in every generation is signed again, as any other.
#[tokio::test]
async fn test_history_loss_drops_a_kept_history_record_alone() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.clone().permanent(None));
    let closed = Collection::new("sample.closed", fixed.permanent(None));
    let whole = RecordTarget::new(histories.clone(), b"");
    let shop = RecordTarget::new(histories.sub_scope("shop").unwrap(), b"");
    let other = RecordTarget::new(closed.clone(), b"n");
    for (target, stays) in [(whole, false), (shop, false), (other, true)] {
        let s = with_history();
        *s.protocol.collections.lock().unwrap() =
            Some(vec![items.clone(), histories.clone(), closed.clone()]);
        let mut phone = joined(&s, "phone").await;
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
        let pointer = HistoryPointer::new([1; 32]).to_json().unwrap();
        let kept = phone.put_record(&target, &pointer, vec![]).await;
        assert!(kept.unwrap_err().kept_batch().is_some());
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        phone.receive(None).await.unwrap();
        assert!(phone.kept_batches().await.unwrap().is_empty());
        let key = phone.record_key(&target).unwrap();
        let there = s.w.dispatch.record(&key).is_some();
        let name = &target.collection.name;
        assert_eq!(
            there, stays,
            "{name} {}",
            target.collection.policy.read_scope
        );
    }
}

#[tokio::test]
async fn test_history_has_one_run_at_a_time() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let (file, root) = name_index_with_a(&s, &mut phone).await;
    let mut first = HistoryRun::reading();
    let task: HistoryTask = phone.next_history_task(&mut first).await.unwrap().unwrap();
    // Neither the run itself, whose answer isn't in, nor another one goes on.
    assert!(phone.next_history_task(&mut first).await.unwrap().is_none());
    assert_eq!(background(&s, &mut phone).await, 0);
    let answer = task.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut first, answer).await.unwrap();
    assert_eq!(
        finish_at(s.w.homeserver.as_ref(), &mut phone, &mut first).await,
        1
    );
    assert_eq!(kept(&phone).await.0, Some(b64(&root)));
    // A run that ended leaves the way free, and so does one dropped with its task out.
    let other = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[file, other]);
    name_root(&mut phone, root).await;
    let mut dropped = HistoryRun::reading();
    let task = phone.next_history_task(&mut dropped).await.unwrap();
    assert!(task.is_some());
    drop((task, dropped));
    assert_eq!(background(&s, &mut phone).await, 2);
    assert_eq!(kept(&phone).await.0, Some(b64(&root)));
}

/// A task held by the host cannot keep a dropped run alive. Its late answer
/// cannot take the place of the replacement run's answer for the same root.
#[tokio::test]
async fn test_history_late_answer_after_dropping_a_run() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let (_, root) = name_index_with_a(&s, &mut phone).await;
    let mut first = HistoryRun::reading();
    let stale = phone.next_history_task(&mut first).await.unwrap().unwrap();
    drop(first);

    let mut next = HistoryRun::reading();
    let task = phone.next_history_task(&mut next).await.unwrap().unwrap();
    let late = stale.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut next, late).await.unwrap();
    assert!(phone.next_history_task(&mut next).await.unwrap().is_none());
    assert_eq!(background(&s, &mut phone).await, 0);

    let answer = task.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut next, answer).await.unwrap();
    assert_eq!(finish(&s, &mut phone, &mut next).await, 1);
    assert_eq!(kept(&phone).await.0, Some(b64(&root)));
}

/// An answer goes to the run and the app it was asked for, and changes nothing elsewhere.
#[tokio::test]
async fn test_history_answer_to_another_run_changes_nothing() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    name_index_with_a(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    let homeserver = s.w.homeserver.as_ref();
    let mut run = HistoryRun::reading();
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let answer = task.run(homeserver).await;
    tablet.finish_history_task(&mut run, answer).await.unwrap();
    assert_eq!(background(&s, &mut tablet).await, 2);
    // The run still waits for its answer.
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());
    assert_eq!(background(&s, &mut phone).await, 0);
    drop(run);
    assert_eq!(background(&s, &mut phone).await, 2);
}

/// Several runs for somebody who waits may read one history at a time. Each takes its own answers
/// alone, and goes on with the app that began it.
#[tokio::test]
async fn test_history_answer_to_another_run_for_the_same_history_changes_nothing() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let (file, _) = name_index_with_a(&s, &mut phone).await;
    tablet.receive(None).await.unwrap();
    let asked = [wanted(&s, &phone, "a")];
    let [mut run, mut other, mut third] = [(); 3].map(|()| HistoryRun::index_of(&asked));
    let own = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let foreign = phone.next_history_task(&mut other).await.unwrap().unwrap();
    // The other run is refused, which says nothing of this one.
    let refuses = Refuses {
        homeserver: &s.w.homeserver,
        writes: false,
    };
    let answer = foreign.run(&refuses).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());
    let homeserver = s.w.homeserver.as_ref();
    let answer = own.run(homeserver).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    assert_eq!(finish_at(homeserver, &mut phone, &mut run).await, 1);
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);

    let task = tablet.next_history_task(&mut third).await.unwrap().unwrap();
    let answer = task.run(homeserver).await;
    phone.finish_history_task(&mut third, answer).await.unwrap();
    // It still waits for its answer, and has no next task.
    let next = tablet.next_history_task(&mut third).await.unwrap();
    assert!(next.is_none());
    assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
    assert_eq!(background(&s, &mut tablet).await, 2);
}

/// An answer about another history changes nothing either: the run still waits for its own.
#[tokio::test]
async fn test_history_answer_about_another_history_changes_nothing() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let s = with_history();
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories.clone()]);
    let mut phone = joined(&s, "phone").await;
    let members = ["shop", "stall"].map(|sub| items.sub_scope(sub).unwrap());
    for sub in ["shop", "stall"] {
        let record = RecordTarget::new(histories.sub_scope(sub).unwrap(), b"");
        let named = HistoryPointer::new([1; 32]).to_json().unwrap();
        phone.put_record(&record, &named, vec![]).await.unwrap();
    }
    let [mut run, mut other] = members.each_ref().map(|member| {
        HistoryRun::index_of(&[Wanted {
            collection: member.name.clone(),
            policy: member.policy.clone(),
            key: [2; 32],
            dated_ms: 0,
        }])
    });
    let homeserver = s.w.homeserver.as_ref();
    let own = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let foreign = phone.next_history_task(&mut other).await.unwrap();
    let answer = foreign.unwrap().run(homeserver).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());
    let answer = own.run(homeserver).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());
    for (member, now) in members.iter().zip([MOVED_LOST, MOVED_LATER]) {
        let answer = phone.moved(&member.name, &member.policy, &[2; 32], 0).await;
        assert_eq!(answer.unwrap(), now);
    }
}

/// A restore in place takes the shared records back, and not what the device knows of the files:
/// no later index has to name one that this app opened before.
#[tokio::test]
async fn test_history_index_stays_over_a_restore_in_place() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let backup = phone.backup().await.unwrap();
    let files = ["a", "b"].map(|natural| put_file(&s, &phone, &[(natural, &["1"])]));
    for file in &files {
        let root = put_index(&s, &phone, std::slice::from_ref(file));
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
    }
    let before = kept(&phone).await;
    assert_eq!(before.1.len(), 2);
    drop(phone);
    let config = World::config();
    let restored = App::restore(s.env(), s.protocol.clone(), config, &backup).await;
    let mut phone = restored.unwrap();
    assert_eq!(kept(&phone).await, before);
    phone.receive(None).await.unwrap();
    assert_eq!(background(&s, &mut phone).await, 0);
    for (natural, file) in ["a", "b"].iter().zip(&files) {
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, natural).await, listed);
    }
}

/// A restore in place may take the history record back too, and the Dispatch may have lost it. What
/// the device has read of an index still says that records moved, also where the app found none
/// after an earlier provider loss. The app names the index that the Homeserver has again.
#[tokio::test]
async fn test_history_index_on_the_device_says_that_records_moved() {
    for lost in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        if lost {
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
            background(&s, &mut phone).await;
        }
        assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
        let (file, _) = name_index_with_a(&s, &mut phone).await;
        background(&s, &mut phone).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed);
        let key = phone.record_key(&history()).unwrap();
        s.w.dispatch.drop_record(&key).unwrap();
        let mut tx = phone.tx().unwrap();
        tx.delete(&record_key_of(&key)).unwrap();
        phone.commit(tx).await.unwrap();
        for natural in ["a", "b"] {
            assert_eq!(moved(&s, &phone, natural).await, MOVED_LATER);
        }
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "a").await, listed);
        assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
        assert!(s.w.dispatch.record(&key).is_some());
    }
}

/// Leaving forgets what this instance learned ahead of the feed. A task
/// already answered still belongs to its run and meets the refusal for an
/// app that left (Dispatch spec 12.3).
#[tokio::test]
async fn test_history_leave_with_an_answer_outstanding() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    name_index_with_a(&s, &mut phone).await;
    let mut run = HistoryRun::reading();
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let answer = task.run(s.w.homeserver.as_ref()).await;
    let absent = s.target("b");
    let key = phone.record_key(&absent).unwrap();
    assert!(phone.read_record(&absent).await.unwrap().is_none());
    assert!(phone.history_view().key_found_absent(&key).is_some());

    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert_eq!(phone.history_view().key_found_absent(&key), None);
    assert_eq!(
        phone.finish_history_task(&mut run, answer).await,
        Err(AppError::Refused(Refusal::Left))
    );
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());
    assert_eq!(kept(&phone).await, (None, vec![]));
}

#[tokio::test]
async fn test_history_rows_go_when_the_app_leaves() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    name_index_with_a(&s, &mut phone).await;
    background(&s, &mut phone).await;
    assert!(kept(&phone).await.0.is_some());
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    let began = phone.look_up(&[wanted(&s, &phone, "b")]).await.unwrap();
    phone
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert_eq!(kept(&phone).await, (None, vec![]));
    // An app without its keys knows of no history, which isn't that there is none.
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST);
    let read = began.read(s.w.homeserver.as_ref()).await;
    assert_eq!(phone.finish_look_up(read).await.unwrap(), [FOUND_LOST]);
}

/// Runner observations and recorded absences stay intact if key destruction fails during leave,
/// and clear once key destruction succeeds while preserving the active run lease.
#[tokio::test]
async fn test_history_runner_forget_on_leave_keeps_state_on_failed_destroy_and_clears_on_ok() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let me = phone.app_id();
    name_index_with_a(&s, &mut phone).await;

    let mut run = HistoryRun::reading();
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let answer = task.run(s.w.homeserver.as_ref()).await;
    let absent = s.target("b");
    let key = phone.record_key(&absent).unwrap();
    assert!(phone.read_record(&absent).await.unwrap().is_none());
    let history_key = phone.record_key(&history()).unwrap();
    phone
        .history_runner
        .seed_observations_for_test(history(), history_key);
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));
    assert!(phone.history_view().key_found_absent(&key).is_some());

    assert_eq!(
        phone.leave(LeaveMode::TwoStep).await.unwrap(),
        LeaveReport::AwaitingRemoval
    );
    s.w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
    assert!(matches!(
        phone.finish_leave().await.unwrap(),
        LeaveReport::Removed { .. }
    ));
    s.w.clock.advance_ms(11 * 60_000);
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));

    let faulty = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    faulty.fail_put_once(b"leave");
    phone.set_store(StoreHandle::inline(faulty));
    assert_eq!(
        phone.finish_leave().await.unwrap_err(),
        AppError::Store(StoreError::Unavailable)
    );
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));
    assert!(phone.history_view().key_found_absent(&key).is_some());

    assert_eq!(phone.finish_leave().await.unwrap(), LeaveReport::Done);
    assert_eq!(phone.history_runner.observation_counts(), (0, 0));
    assert_eq!(phone.history_view().key_found_absent(&key), None);
    assert_eq!(
        phone.finish_history_task(&mut run, answer).await,
        Err(AppError::Refused(Refusal::Left))
    );
}

/// Reloading local state mid-run preserves the active runner lease and finishes index sync cleanly.
#[tokio::test]
async fn test_history_run_reloads_after_armed_reload_mid_run() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let (_, root) = name_index_with_a(&s, &mut phone).await;

    let mut run = HistoryRun::reading();
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    phone.request_reload();
    assert!(phone.needs_reload());

    let answer = task.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    assert!(!phone.needs_reload());

    phone.request_reload();
    assert!(phone.needs_reload());
    assert_eq!(finish(&s, &mut phone, &mut run).await, 1);
    assert!(!phone.needs_reload());
    assert_eq!(kept(&phone).await.0, Some(b64(&root)));
}

/// Immediate leave clears runner observations and absences while keeping any active lease,
/// restart starts with fresh runner state, and dropping a run mid-flight frees its lease.
#[tokio::test]
async fn test_history_runner_immediate_leave_restart_and_mid_run_cancellation() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let me = phone.app_id();
    name_index_with_a(&s, &mut phone).await;

    let absent = s.target("b");
    let absent_key = phone.record_key(&absent).unwrap();
    let history_key = phone.record_key(&history()).unwrap();
    assert!(phone.read_record(&absent).await.unwrap().is_none());
    phone
        .history_runner
        .seed_observations_for_test(history(), history_key);
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));
    assert!(phone.history_view().key_found_absent(&absent_key).is_some());

    // Restart (`App::load`) starts with empty in-memory runner observations and absences.
    let mut phone = restarted(&s, phone).await;
    assert_eq!(phone.history_runner.observation_counts(), (0, 0));
    assert_eq!(phone.history_view().key_found_absent(&absent_key), None);

    // Dropping an active run while its task is outstanding releases the weak lease immediately;
    // the stale task's late answer is ignored by the replacement run.
    let mut cancelled = HistoryRun::reading();
    let stale_task = phone
        .next_history_task(&mut cancelled)
        .await
        .unwrap()
        .unwrap();
    drop(cancelled);

    let mut run = HistoryRun::reading();
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let stale_answer = stale_task.run(s.w.homeserver.as_ref()).await;
    phone
        .finish_history_task(&mut run, stale_answer)
        .await
        .unwrap();
    assert!(phone.next_history_task(&mut run).await.unwrap().is_none());

    // Seed observations and absence, then execute immediate `App::leave`.
    assert!(phone.read_record(&absent).await.unwrap().is_none());
    phone
        .history_runner
        .seed_observations_for_test(history(), history_key);
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));
    assert!(phone.history_view().key_found_absent(&absent_key).is_some());

    let answer = task.run(s.w.homeserver.as_ref()).await;
    assert_eq!(
        phone
            .leave(LeaveMode::Immediate(UserConfirmed::new()))
            .await
            .unwrap(),
        LeaveReport::Done
    );
    assert_eq!(phone.history_runner.observation_counts(), (0, 0));
    assert_eq!(phone.history_view().key_found_absent(&absent_key), None);
    assert_eq!(
        phone.finish_history_task(&mut run, answer).await,
        Err(AppError::Refused(Refusal::Left))
    );

    drop(phone);
    let reloaded = App::load(s.env(), s.protocol.clone(), World::config(), me).await;
    assert_eq!(reloaded.err(), Some(AppError::Refused(Refusal::Left)));
}

/// Dropping an in-flight `next_history_task` future mid-store-read leaves the run lease active
/// until `App::leave` destroys keys and clears runner observations and absences.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_history_runner_cancelled_next_task_mid_run_then_immediate_leave() {
    let s = with_history();
    let store = Arc::new(crate::app::tests::undecided::Asked::default());
    let mut phone = interrupted::joined_on(&s, "phone", &store).await;
    phone.receive(None).await.unwrap();
    name_index_with_a(&s, &mut phone).await;

    let absent = s.target("b");
    let absent_key = phone.record_key(&absent).unwrap();
    assert!(phone.read_record(&absent).await.unwrap().is_none());
    let history_key = phone.record_key(&history()).unwrap();
    phone
        .history_runner
        .seed_observations_for_test(history(), history_key);
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));

    let mut run = HistoryRun::reading();
    store
        .drop_at(record_key_of(&history_key), 0, async {
            phone.next_history_task(&mut run).await.map(|t| t.is_some())
        })
        .await;
    assert_eq!(phone.history_runner.observation_counts(), (1, 1));
    assert!(phone.history_view().key_found_absent(&absent_key).is_some());
    assert_eq!(background(&s, &mut phone).await, 0);

    assert_eq!(
        phone
            .leave(LeaveMode::Immediate(UserConfirmed::new()))
            .await
            .unwrap(),
        LeaveReport::Done
    );
    assert_eq!(phone.history_runner.observation_counts(), (0, 0));
    assert_eq!(phone.history_view().key_found_absent(&absent_key), None);
    assert_eq!(
        phone.next_history_task(&mut run).await.err(),
        Some(AppError::Refused(Refusal::Left))
    );
}
