//! The same backup restored again into the store it was restored into (Dispatch spec 12.4).

use std::sync::Arc;

use super::shared_flows::items;
use super::*;
use crate::StoreError;
use crate::app::state::{LeaveState, encode, key};
use crate::app::{
    Alarm, AppBackup, AppError, AppEvent, HeldCursor, OutgoingMessage, RecordTarget, provider,
};
use crate::store::{Fault as StoreFault, FaultStore, KeyValue, WriteBatch, client_namespace};
use crate::testing::Fault;

/// The wallet backed up with its feed read to the end and its cursor at the service, then
/// closed.
async fn backed_up(w: &World) -> ([u8; 16], AppBackup) {
    w.protocol.collections.lock().unwrap().push(items());
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "before the backup");
    app.receive_known(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    (me, app.backup_layered().await.unwrap())
}

async fn restore_on(
    w: &World,
    store: Arc<dyn StateStore>,
    backup: &AppBackup,
) -> Result<App, AppError> {
    App::restore(w.env_on(store), w.protocol.clone(), World::config(), backup).await
}

/// `backup` restored in place, as the host finds it: read from its bytes.
async fn restore(w: &World, backup: &AppBackup) -> App {
    let backup = AppBackup::from_bytes(&backup.to_bytes().unwrap()).unwrap();
    restore_on(w, Arc::clone(&w.store) as Arc<dyn StateStore>, &backup)
        .await
        .unwrap()
}

/// The restored app's first read, once its newest `identity.json` is confirmed.
async fn first_read(app: &mut App) -> Vec<AppEvent> {
    app.refresh_identity().await.unwrap();
    app.receive_known(None).await.unwrap().events
}

/// Everything the store holds of the app.
fn rows(w: &World, me: &[u8; 16]) -> Vec<KeyValue> {
    w.store
        .scan(&client_namespace(me), b"", None, u32::MAX)
        .unwrap()
}

/// Put `value` at `key` in the app's namespace, whatever it is.
fn put_row(w: &World, me: &[u8; 16], key: &str, value: &[u8]) {
    let mut batch = WriteBatch::new();
    batch
        .put(
            &client_namespace(me),
            key.as_bytes().to_vec(),
            value.to_vec(),
        )
        .unwrap();
    w.store.commit(batch).unwrap();
}

/// The app is the one restore's: it holds that restore's key and no later one, which is the
/// one registered, it reads what is sealed to it, and it met no other copy.
async fn goes_on(w: &World, app: &mut App, sealed: u64) {
    let events = first_read(app).await;
    assert!(received(&events, sealed), "{events:?}");
    assert!(elsewhere(&events).is_empty(), "{events:?}");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::HeldCursorAhead { .. })),
        "{events:?}"
    );
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(1));
    assert!(taken(app).is_empty());
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_restore_again_goes_on_with_the_first_restore() {
    // The host stopped before it noted that the restore was done, and restores again. Nobody
    // else acted, so the restore is as clean as it was.
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    let mut first = restore(&w, &backup).await;
    assert!(!first.already_restored());
    first_read(&mut first).await;
    assert_eq!(first.restore_held_cursor(), Some(HeldCursor::Clean));
    assert_eq!(w.dispatch.app(&me).receive_n, Some(1));
    drop(first);
    let (sealed, _) = w.note(me, "sealed to the first restore's key");
    let mut again = restore(&w, &backup).await;
    assert!(again.already_restored());
    assert!(again.reconcile_mode());
    goes_on(&w, &mut again, sealed).await;
    assert_eq!(again.restore_held_cursor(), Some(HeldCursor::Clean));
    assert!(again.end_reconcile_for("sample").await.unwrap());
}

#[tokio::test]
async fn test_restore_again_keeps_what_the_app_did_since() {
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    let mut first = restore(&w, &backup).await;
    first_read(&mut first).await;
    assert!(first.end_reconcile_for("sample").await.unwrap());
    // It received a message, wrote a record and queued a message since.
    w.note(me, "since the restore");
    first.receive_known(None).await.unwrap();
    let target = RecordTarget::new(items(), b"since");
    first.put_record(&target, b"{}", vec![]).await.unwrap();
    let body = json!({ "text": "hello" }).as_object().unwrap().clone();
    first
        .queue(OutgoingMessage::new(w.bob.public(), "sample.note", body))
        .await
        .unwrap();
    first.flush_cursor().await.unwrap();
    drop(first);
    let held = rows(&w, &me);
    let handed = w.protocol.received.lock().unwrap().len();
    let (sealed, _) = w.note(me, "sealed to the first restore's key");
    let mut again = restore(&w, &backup).await;
    // Not one row was written: no part of the backup, the protocol's included, is back.
    assert!(again.already_restored());
    assert_eq!(rows(&w, &me), held);
    assert!(!again.reconcile_mode());
    assert!(
        again
            .restore_held_messages("sample")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(again.queued_messages("sample").await.unwrap().len(), 1);
    goes_on(&w, &mut again, sealed).await;
    assert_eq!(w.protocol.received.lock().unwrap().len(), handed + 1);
}

#[tokio::test]
async fn test_restore_again_of_another_backup_restores_it() {
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    let mut app = restore(&w, &backup).await;
    first_read(&mut app).await;
    let later = app.backup_layered().await.unwrap();
    drop(app);
    let mut app = restore(&w, &later).await;
    assert!(!app.already_restored());
    first_read(&mut app).await;
    assert_eq!(w.dispatch.app(&me).receive_n, Some(2));
    drop(app);
    // Only the last one restored is in the store: the first is another backup now.
    let app = restore(&w, &backup).await;
    assert!(!app.already_restored());
    assert_eq!(app.receive_key_numbers(), backup_keys(&backup));
    drop(app);
    assert!(restore(&w, &backup).await.already_restored());
    // The store's own state restored in place is no backup the host holds.
    let app = App::restore_from_store(w.env(), w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    assert!(!app.already_restored());
    drop(app);
    assert!(!restore(&w, &backup).await.already_restored());
}

/// The numbers of the receive keys a backup holds.
fn backup_keys(backup: &AppBackup) -> Vec<u64> {
    backup.receive_keys.iter().map(|held| held.key.n).collect()
}

#[tokio::test]
async fn test_restore_again_of_a_paused_app_takes_it_back() {
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    let mut app = restore(&w, &backup).await;
    first_read(&mut app).await;
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(2));
    drop(app);
    let mut app = restore(&w, &backup).await;
    assert!(!app.already_restored());
    assert_eq!(app.pause(), None);
    first_read(&mut app).await;
    assert_eq!(app.pause(), None);
    assert_eq!(w.dispatch.app(&me).receive_n, Some(3));
}

#[tokio::test]
async fn test_restore_again_of_a_stopped_app_restores_it() {
    let alarm = Alarm::Rollback {
        reason: "stopped".into(),
    };
    let gone = provider::GoneRecord {
        reason: provider::GoneReason::NotCurrent,
        at_ms: 1,
    };
    for (stopped, row) in [
        (key::ALARM, encode(&alarm).unwrap()),
        (key::LEAVE, encode(&LeaveState::default()).unwrap()),
        (provider::keys::GONE, encode(&gone).unwrap()),
    ] {
        let w = World::new();
        let (me, backup) = backed_up(&w).await;
        first_read(&mut restore(&w, &backup).await).await;
        put_row(&w, &me, stopped, &row);
        // The store opens: it is the stop alone that restores the app.
        let loaded = App::load(w.env(), w.protocol.clone(), World::config(), me).await;
        assert!(!loaded.unwrap().already_restored(), "{stopped}");
        let app = restore(&w, &backup).await;
        assert!(!app.already_restored(), "{stopped}");
        assert!(app.reconcile_mode(), "{stopped}");
        assert_eq!(app.alarm(), None);
        assert!(!rows(&w, &me).iter().any(|(k, _)| k == stopped.as_bytes()));
    }
}

#[tokio::test]
async fn test_restore_again_repairs_a_damaged_store() {
    // One row a load reads and doesn't open with, and three it leaves to the reads after it:
    // a value that doesn't read, one of another schema version, and an owed call that reads
    // but isn't whole.
    let owed = key::owed(1, 1);
    let not_whole = encode(&"no call").unwrap();
    for (row, value) in [
        (key::ROTATION, b"not a value".as_slice()),
        (owed.as_str(), b"not a value".as_slice()),
        ("feed_at", br#"{"v":2,"d":1}"#.as_slice()),
        (owed.as_str(), not_whole.as_slice()),
    ] {
        let w = World::new();
        let (me, backup) = backed_up(&w).await;
        first_read(&mut restore(&w, &backup).await).await;
        put_row(&w, &me, row, value);
        let mut app = restore(&w, &backup).await;
        assert!(!app.already_restored(), "{row}");
        assert!(
            !rows(&w, &me).iter().any(|(_, held)| held == value),
            "{row}"
        );
        first_read(&mut app).await;
        assert_eq!(w.dispatch.app(&me).receive_n, Some(2), "{row}");
    }
}

#[tokio::test]
async fn test_restore_again_repairs_a_call_owed_to_a_protocol_not_registered() {
    // The store holds a call for a protocol this app doesn't register, beside the one it does.
    // Every read refuses such a store, and a load doesn't look: the restore repairs it.
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    let mut app = restore(&w, &backup).await;
    first_read(&mut app).await;
    let now = w.clock.now_ms();
    w.dispatch.push_missed(1, now - 3_600_000, now);
    *w.protocol.failing.lock().unwrap() = 1;
    app.receive(None).await.unwrap();
    let owed = app.reader().scan_raw(key::OWED_PREFIX).await.unwrap();
    let [(rest, held)] = owed.as_slice() else {
        panic!("{} owed calls", owed.len());
    };
    let mut call: serde_json::Value = serde_json::from_slice(held).unwrap();
    call["d"]["to"].as_array_mut().unwrap().push("gone".into());
    drop(app);
    put_row(
        &w,
        &me,
        &format!("{}{rest}", key::OWED_PREFIX),
        &serde_json::to_vec(&call).unwrap(),
    );
    let mut app = restore(&w, &backup).await;
    assert!(!app.already_restored());
    first_read(&mut app).await;
    for (_, owed) in crate::app::feed::owed_calls_in(&app.reader(), &app.protocols)
        .await
        .unwrap()
    {
        assert!(!owed.to.contains(&"gone".to_string()), "{:?}", owed.to);
    }
}

#[tokio::test]
async fn test_restore_again_over_a_store_that_cant_be_read_changes_nothing() {
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    first_read(&mut restore(&w, &backup).await).await;
    let held = rows(&w, &me);
    // A scan of the check, and one only the load makes.
    for scan in [b"".as_slice(), b"rk/".as_slice()] {
        let store = Arc::new(FaultStore::new(
            Arc::clone(&w.store) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        store.fail_scan(scan, 0);
        let failed = restore_on(&w, Arc::clone(&store) as Arc<dyn StateStore>, &backup).await;
        assert!(
            matches!(failed, Err(AppError::Store(StoreError::Unavailable))),
            "{:?}",
            failed.map(|_| ())
        );
        assert_eq!(rows(&w, &me), held);
        let again = restore_on(&w, store, &backup).await.unwrap();
        assert!(again.already_restored());
    }
}

#[tokio::test]
async fn test_restore_again_after_a_stop_at_its_commit() {
    // The process stops right before the restore's one commit, right after it, or never
    // learns whether it was applied: either nothing of the restore is there, or all of it.
    for (fault, installed) in [
        (StoreFault::StopBefore(1), false),
        (StoreFault::StopAfter(1), true),
        (StoreFault::FailAfter(1), true),
    ] {
        let w = World::new();
        let (me, backup) = backed_up(&w).await;
        let before = rows(&w, &me);
        let store = FaultStore::new(Arc::clone(&w.store) as Arc<dyn StateStore>, fault);
        assert!(restore_on(&w, Arc::new(store), &backup).await.is_err());
        assert_eq!(rows(&w, &me) == before, !installed, "{fault:?}");
        let left = rows(&w, &me);
        let mut app = restore(&w, &backup).await;
        assert_eq!(app.already_restored(), installed, "{fault:?}");
        assert_eq!(rows(&w, &me) == left, installed, "{fault:?}");
        // The restore has yet to read: it registers its one key then, and is clean.
        assert!(app.reconcile_mode());
        first_read(&mut app).await;
        assert_eq!(app.restore_held_cursor(), Some(HeldCursor::Clean));
        let (sealed, _) = w.note(me, "sealed to the restore's key");
        goes_on(&w, &mut app, sealed).await;
    }
}

#[tokio::test]
async fn test_restore_again_after_a_read_cut_off_registers_one_key() {
    // The first restore's registration reached the service and its answer was lost.
    let w = World::new();
    let (me, backup) = backed_up(&w).await;
    let mut first = restore(&w, &backup).await;
    first.refresh_identity().await.unwrap();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(first.receive_known(None).await.is_err());
    drop(first);
    let (sealed, _) = w.note(me, "sealed to the first restore's key");
    let mut again = restore(&w, &backup).await;
    assert!(again.already_restored());
    goes_on(&w, &mut again, sealed).await;
    assert_eq!(again.restore_held_cursor(), Some(HeldCursor::Clean));
}
