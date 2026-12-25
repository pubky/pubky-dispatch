//! The restore of an app from what its own store holds, once that store went back to an
//! earlier state (Dispatch spec 12.4).

use std::sync::Arc;

use super::flows::received;
use super::*;
use crate::app::{AppError, LocalWrite};
use crate::store::{Fault as StoreFault, FaultStore, WriteBatch};

pub(super) type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// What `store` holds of `app`.
pub(super) fn entries(store: &MemoryStore, app: &[u8; 16]) -> Entries {
    let ns = crate::store::client_namespace(app);
    store.scan(&ns, b"", None, u32::MAX).unwrap()
}

/// A store that holds `entries` of `app`: an earlier state put back.
pub(super) fn put_back(entries: &Entries, app: &[u8; 16]) -> Arc<MemoryStore> {
    let store = MemoryStore::new();
    let ns = crate::store::client_namespace(app);
    let mut batch = WriteBatch::new();
    for (key, value) in entries {
        batch.put(&ns, key.clone(), value.clone()).unwrap();
    }
    store.commit(batch).unwrap();
    Arc::new(store)
}

/// Alice's wallet with a part of its protocol's state, that state of its store, and what it
/// did since: a note read, a key rotated and the protocol's part changed.
async fn went_on(w: &World) -> (App, Entries) {
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    journal(&mut app, b"then").await;
    w.note(me, "one");
    app.receive_known(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let then = entries(&w.store, &me);
    journal(&mut app, b"since").await;
    w.note(me, "two");
    assert!(app.rotate().await.unwrap());
    app.receive_known(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert_eq!(w.dispatch.app(&me).receive_n, Some(1));
    (app, then)
}

async fn journal(app: &mut App, value: &[u8]) {
    let write = LocalWrite::Put {
        key: b"journal".to_vec(),
        value: value.to_vec(),
    };
    app.protocol_commit("sample", &[write]).await.unwrap();
}

async fn load_on(w: &World, store: Arc<dyn StateStore>, app: [u8; 16]) -> App {
    App::load(w.env_on(store), w.protocol.clone(), World::config(), app)
        .await
        .unwrap()
}

async fn restore_on(w: &World, store: Arc<dyn StateStore>, app: [u8; 16]) -> Result<App, AppError> {
    App::restore_from_store(w.env_on(store), w.protocol.clone(), World::config(), app).await
}

/// The app restored from its store goes on as the same app: its protocol's part is the one
/// of that state, it reads what came since, and never pauses.
async fn goes_on(w: &World, app: &mut App) {
    assert_eq!(app.pause(), None);
    assert!(app.reconcile_mode());
    assert_eq!(
        app.protocol_get("sample", b"journal").await.unwrap(),
        Some(b"then".to_vec())
    );
    let (note, _) = w.note(app.app_id(), "three");
    app.receive_known(None).await.unwrap();
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    assert_eq!(taken(app), vec![1]);
    assert!(app.end_reconcile_for("sample").await.unwrap());
    // Sealed to the key the store no longer held: its sender is asked for it again. The next
    // one is sealed to the restored app's own.
    assert!(app.cursor().seq >= note);
    let (note, _) = w.note(app.app_id(), "four");
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events, note));
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_restore_from_store_goes_on_as_the_same_app() {
    let w = World::new();
    let (app, then) = went_on(&w).await;
    let me = app.app_id();
    drop(app);
    let mut app = restore_on(&w, put_back(&then, &me), me).await.unwrap();
    assert_eq!(app.app_id(), me);
    goes_on(&w, &mut app).await;
}

#[tokio::test]
async fn test_restore_from_store_ends_a_pause_the_store_holds() {
    // The host loaded the older store first, so the app paused on its own later work.
    let w = World::new();
    let (app, then) = went_on(&w).await;
    let me = app.app_id();
    drop(app);
    let store = put_back(&then, &me);
    let mut paused = load_on(&w, store.clone(), me).await;
    assert!(paused.receive_known(None).await.unwrap().stopped);
    drop(paused);
    assert!(load_on(&w, store.clone(), me).await.pause().is_some());
    let mut app = restore_on(&w, store, me).await.unwrap();
    // The pause's own notice went with it: the restored app tells what it took itself.
    assert!(elsewhere(&app.take_events()).is_empty());
    goes_on(&w, &mut app).await;
}

#[tokio::test]
async fn test_restore_from_store_stopped_before_its_commit_changes_nothing() {
    let w = World::new();
    let (app, then) = went_on(&w).await;
    let me = app.app_id();
    drop(app);
    // Every commit but the restore's last is the load's or the backup's own.
    let counted = Arc::new(FaultStore::new(put_back(&then, &me), StoreFault::None));
    drop(restore_on(&w, counted.clone(), me).await.unwrap());
    let store = put_back(&then, &me);
    let stopped = FaultStore::new(store.clone(), StoreFault::StopBefore(counted.commits()));
    assert!(restore_on(&w, Arc::new(stopped), me).await.is_err());
    // The state is still the one from before, no part of a restore in it.
    let app = load_on(&w, store.clone(), me).await;
    assert!(!app.reconcile_mode());
    assert_eq!(app.receive_key_numbers(), vec![0]);
    drop(app);
    let mut app = restore_on(&w, store, me).await.unwrap();
    goes_on(&w, &mut app).await;
}
