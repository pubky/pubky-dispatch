//! The pause of a copy of the app another copy took over from (Dispatch spec 3.6).

use std::sync::Arc;

use pubky_dispatch_core::keys::ReceiveKey;

use super::shared_flows::{items, value};
use super::*;
use crate::app::{
    AppBackup, AppError, AppEvent, Delivery, LeaveMode, OutgoingMessage, RecordTarget, Refusal,
    UserConfirmed, Woken,
};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;
use crate::transport::{MockTransport, TransportError};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn assert_paused<T: std::fmt::Debug>(result: Result<T, AppError>) {
    match result {
        Err(error) => assert_eq!(
            *error.unkept(),
            AppError::Refused(Refusal::Paused),
            "{error:?}"
        ),
        Ok(done) => panic!("{done:?}"),
    }
}

/// Alice's wallet on the world's store, talking through `transport`, with the sample
/// collection registered, its feed read to the end.
async fn join_through(w: &World, transport: Arc<MockTransport>) -> App {
    w.protocol.collections.lock().unwrap().push(items());
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let env = w
        .signer
        .env_with(Arc::clone(&w.store) as Arc<dyn StateStore>, transport);
    let mut app = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    app
}

/// `app` loaded from the world's store, talking through `transport`.
async fn load_through(w: &World, app: [u8; 16], transport: Arc<MockTransport>) -> App {
    let env = w
        .signer
        .env_with(Arc::clone(&w.store) as Arc<dyn StateStore>, transport);
    App::load(env, w.protocol.clone(), World::config(), app)
        .await
        .unwrap()
}

/// `backup` restored on a store of its own, as on another device.
async fn restore_elsewhere(w: &World, backup: &AppBackup) -> App {
    App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        backup,
    )
    .await
    .unwrap()
}

/// The requests of `transport` with this method whose path and query contain `path`.
fn requests(transport: &MockTransport, method: &str, path: &str) -> usize {
    transport
        .requests()
        .iter()
        .filter(|request| request.method == method && request.path_and_query.contains(path))
        .count()
}

/// Every request of `transport` that changes something.
fn writes(transport: &MockTransport) -> usize {
    transport
        .requests()
        .iter()
        .filter(|request| request.method != "GET")
        .count()
}

fn note_to_bob(w: &World) -> OutgoingMessage {
    let body = json!({ "text": "hello" }).as_object().unwrap().clone();
    OutgoingMessage::new(w.bob.public(), "sample.note", body)
}

fn target() -> RecordTarget {
    RecordTarget::new(items(), b"key")
}

/// The wallet left behind and closed: it read its feed to the end, and another copy of it
/// registered key 1 since.
async fn left_behind(w: &World) -> [u8; 16] {
    let app = join_through(w, w.dispatch.transport()).await;
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    app.app_id()
}

#[tokio::test]
async fn test_pause_on_a_registration_in_the_feed() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let (before, _) = w.note(me, "before");
    let at_ms = w.clock.now_ms();
    let seq = other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    let (after, _) = w.note(me, "after");
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    // Told once, with the time to distrust the app from if it wasn't the user.
    assert_eq!(elsewhere(&report.events), vec![(1, Some(at_ms))]);
    let pause = app.pause().unwrap();
    assert_eq!((pause.n, pause.seen_at_ms), (1, w.clock.now_ms()));
    // What came before it was processed, and nothing from it on.
    assert!(super::flows::received(&report.events, before));
    assert!(!super::flows::received(&report.events, after));
    assert_eq!(app.cursor().seq, seq - 1);
    // The other copy goes on under the same App ID: no alarm, and no leave.
    assert!(app.alarm().is_none());
    assert!(!w.dispatch.app(&me).departed);
    drop(app);
    let mut loaded = w.load(me).await;
    assert_eq!(loaded.pause(), Some(pause));
    let told = loaded.unacknowledged_events().await.unwrap();
    assert_eq!(elsewhere(&told), vec![(1, Some(at_ms))]);
}

#[tokio::test]
async fn test_pause_on_a_conflict_of_its_own_rotation() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert_paused(app.rotate().await);
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    // Without the feed item, no time is known.
    assert_eq!(elsewhere(&app.take_events()), vec![(1, None)]);
    assert_eq!(app.receive_key_numbers(), vec![0]);
    assert!(app.alarm().is_none());
    assert!(!w.dispatch.app(&app.app_id()).departed);
}

#[tokio::test]
async fn test_pause_refuses_every_remote_call_and_keeps_local_reads() {
    let w = World::new();
    let transport = w.dispatch.transport();
    let mut app = join_through(&w, Arc::clone(&transport)).await;
    let queued = app.queue(note_to_bob(&w)).await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert_paused(app.rotate().await);
    let pause = app.pause().unwrap();
    let sent = transport.requests().len();
    assert_paused(app.receive(None).await);
    assert_paused(app.put_record(&target(), &value(&["a"]), vec![]).await);
    assert_paused(app.read_record(&target()).await);
    assert_paused(app.read_claim(&[7; 32]).await);
    assert_paused(app.flush_cursor().await);
    assert_paused(app.rotate().await);
    assert_paused(app.refresh_identity().await);
    assert_paused(app.flush_outbox().await);
    assert_paused(app.flush_message(&queued).await);
    assert_paused(app.ask_to_connect(&w.bob.public()).await);
    assert_paused(app.unregister_push().await);
    assert_paused(app.check_for_move().await);
    assert_paused(app.peek().await);
    assert_paused(app.begin_display_read().await);
    assert_paused(app.leave(LeaveMode::TwoStep).await);
    assert_paused(app.leave(LeaveMode::Immediate(UserConfirmed::new())).await);
    assert_paused(app.backup().await);
    assert_paused(app.backup_layered().await);
    assert_paused(app.end_reconcile(UserConfirmed::new()).await);
    assert_paused(app.end_reconcile_for("sample").await);
    assert_eq!(app.may_attempt(false), Err(Refusal::Paused));
    assert_eq!(app.may_attempt(true), Err(Refusal::Paused));
    assert_eq!(app.feed_wait(0).wait().await, Woken::ReadLater);
    // Not one request went out, reads included.
    assert_eq!(transport.requests().len(), sent);
    // What the app holds stays readable.
    assert_eq!(app.pause(), Some(pause));
    assert_eq!(app.queued_messages("sample").await.unwrap().len(), 1);
    assert!(
        app.protocol_get("sample", b"nothing")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_pause_is_read_after_a_load_with_no_request() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    app.receive(None).await.unwrap();
    let pause = app.pause();
    assert!(pause.is_some());
    drop(app);
    let offline = Arc::new(MockTransport::with_handler(|_| {
        Err(TransportError::Connect("offline".into()))
    }));
    let mut loaded = load_through(&w, me, Arc::clone(&offline)).await;
    assert_eq!(loaded.pause(), pause);
    assert_paused(loaded.receive(None).await);
    assert!(offline.requests().is_empty());
}

#[tokio::test]
async fn test_pause_ends_only_with_a_restore() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    let (note, _) = w.note(me, "for the copy that goes on");
    app.receive(None).await.unwrap();
    let pause = app.pause();
    assert!(pause.is_some());
    // Neither an acknowledgement nor a load does.
    let events = app.unacknowledged_events().await.unwrap();
    for event in &events {
        if let AppEvent::RegisteredElsewhere { id, .. } = event {
            app.ack_events(*id).await.unwrap();
        }
    }
    drop(app);
    let loaded = w.load(me).await;
    assert_eq!(loaded.pause(), pause);
    drop(loaded);
    // A restore in place does, in its one commit, and this copy takes over in turn: it
    // registers above the other one's key and reads on.
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert_eq!(restored.pause(), None);
    let report = restored.receive(None).await.unwrap();
    assert_eq!(restored.pause(), None);
    assert!(matches!(elsewhere(&report.events)[..], [(1, Some(_))]));
    assert_eq!(w.dispatch.app(&me).receive_n, Some(2));
    assert!(restored.cursor().seq >= note);
    drop(restored);
    assert_eq!(w.load(me).await.pause(), None);
}

#[tokio::test]
async fn test_pause_before_the_first_write_after_a_load() {
    let w = World::new();
    let me = left_behind(&w).await;
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    let applied = w.dispatch.applied().len();
    assert_paused(loaded.put_record(&target(), &value(&["a"]), vec![]).await);
    assert_eq!(loaded.pause().map(|pause| pause.n), Some(1));
    assert_eq!(elsewhere(&loaded.take_events()), vec![(1, None)]);
    assert_eq!(writes(&transport), 0);
    assert_eq!(w.dispatch.applied().len(), applied);
    // The batch it kept was never sent, and says so.
    let kept = loaded.kept_batches().await.unwrap();
    assert!(!kept.is_empty());
    assert!(kept.iter().all(|(_, batch)| batch.kept_ms.is_none()));
    // Nor does any later write go.
    assert_paused(loaded.leave(LeaveMode::TwoStep).await);
    assert_eq!(writes(&transport), 0);
}

#[tokio::test]
async fn test_pause_before_a_message_is_sent_after_a_load() {
    let w = World::new();
    let me = left_behind(&w).await;
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    assert_paused(loaded.send(note_to_bob(&w)).await);
    assert!(loaded.pause().is_some());
    assert_eq!(writes(&transport), 0);
    assert_eq!(loaded.queued_messages("sample").await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_pause_check_that_fails_keeps_the_message_queued() {
    // The message is in the outbox before the look: a host told of an error would send it
    // twice.
    let w = World::new();
    let app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    drop(app);
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "directory".into(),
        after: 0,
    });
    let (id, delivery) = loaded.send(note_to_bob(&w)).await.unwrap();
    assert!(
        matches!(
            delivery,
            Delivery::Queued {
                last_error: Some(_),
                ..
            }
        ),
        "{delivery:?}"
    );
    assert_eq!(loaded.pause(), None);
    assert_eq!(writes(&transport), 0);
    let queued = loaded.queued_messages("sample").await.unwrap();
    assert_eq!(queued.len(), 1);
    assert!(loaded.delivery(&id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_pause_before_a_leave_after_a_load() {
    let w = World::new();
    let me = left_behind(&w).await;
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    assert_paused(
        loaded
            .leave(LeaveMode::Immediate(UserConfirmed::new()))
            .await,
    );
    assert!(loaded.pause().is_some());
    // The App ID is the other copy's too.
    assert!(!w.dispatch.app(&me).departed);
}

#[tokio::test]
async fn test_pause_before_a_kept_batch_goes_at_a_read_after_a_load() {
    let w = World::new();
    let mut app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    w.dispatch.fail_next(Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    });
    assert!(
        app.put_record(&target(), &value(&["a"]), vec![])
            .await
            .is_err()
    );
    let cert = app.cert().clone();
    drop(app);
    other_copy_registers(&w.dispatch, &cert, 1);
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    let applied = w.dispatch.applied().len();
    let report = loaded.receive(None).await.unwrap();
    assert!(report.stopped);
    assert_eq!(elsewhere(&report.events).len(), 1);
    assert_eq!(loaded.pause().map(|pause| pause.n), Some(1));
    assert_eq!(writes(&transport), 0);
    assert_eq!(w.dispatch.applied().len(), applied);
}

#[tokio::test]
async fn test_pause_before_a_backup_after_a_load() {
    let w = World::new();
    let me = left_behind(&w).await;
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    assert_paused(loaded.backup().await);
    assert!(loaded.pause().is_some());
    drop(loaded);
    let w = World::new();
    let me = left_behind(&w).await;
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    assert_paused(loaded.backup_layered().await);
    assert!(loaded.pause().is_some());
}

#[tokio::test]
async fn test_pause_check_reads_the_own_entry_once_after_a_load() {
    let w = World::new();
    let app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    drop(app);
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    loaded.backup().await.unwrap();
    let read = requests(&transport, "GET", "directory");
    assert_eq!(read, 1);
    loaded.backup_layered().await.unwrap();
    loaded
        .put_record(&target(), &value(&["a"]), vec![])
        .await
        .unwrap();
    loaded.backup().await.unwrap();
    assert_eq!(requests(&transport, "GET", "directory"), read);
    assert_eq!(loaded.pause(), None);
    assert!(elsewhere(&loaded.take_events()).is_empty());
}

#[tokio::test]
async fn test_pause_check_that_fails_holds_the_write_until_it_is_read() {
    let w = World::new();
    let app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    drop(app);
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "directory".into(),
        after: 0,
    });
    assert!(loaded.backup().await.is_err());
    assert_eq!(loaded.pause(), None);
    assert_eq!(writes(&transport), 0);
    loaded.backup().await.unwrap();
}

#[tokio::test]
async fn test_pause_check_takes_a_rotation_whose_answer_was_lost_for_its_own() {
    // The registration applied and its answer lost: after a load the entry shows a key this
    // copy made and hasn't noted as registered.
    let w = World::new();
    let mut app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.rotate().await.is_err());
    drop(app);
    assert_eq!(w.dispatch.app(&me).receive_n, Some(1));
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    loaded.backup().await.unwrap();
    assert_eq!(loaded.pause(), None);
    loaded.receive(None).await.unwrap();
    assert_eq!(loaded.pause(), None);
    assert_eq!(loaded.receive_key_numbers().last(), Some(&1));
}

#[tokio::test]
async fn test_pause_check_lets_writes_go_over_an_entry_that_does_not_verify() {
    // An entry that doesn't verify shows no key: the write goes, and the feed still gives
    // the sign.
    let w = World::new();
    let me = left_behind(&w).await;
    {
        let mut inner = w.dispatch.lock();
        let held = inner.apps.get_mut(&me).unwrap();
        held.receive_key = held.record.clone();
    }
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    loaded
        .put_record(&target(), &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(loaded.pause(), None);
    assert!(loaded.receive(None).await.unwrap().stopped);
    assert_eq!(loaded.pause().map(|pause| pause.n), Some(1));
}

#[tokio::test]
async fn test_pause_check_waits_for_an_unfinished_join() {
    // The service holds nothing of the app before its first registration is answered: the
    // batch goes again with no look at an entry.
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let me = app_keys("wallet").app_id_bytes();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(
        App::join(w.env(), w.protocol.clone(), World::config(), request)
            .await
            .is_err()
    );
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    loaded.receive(None).await.unwrap();
    let first = transport
        .requests()
        .iter()
        .position(|request| request.path_and_query.contains("directory"));
    let joined = transport
        .requests()
        .iter()
        .position(|request| request.method == "POST")
        .unwrap();
    assert!(first.is_none_or(|first| first > joined));
    assert_eq!(loaded.pause(), None);
    loaded.backup().await.unwrap();
}

#[tokio::test]
async fn test_pause_check_leaves_the_backup_of_a_removed_app() {
    let w = World::new();
    let app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    drop(app);
    w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != me);
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
    let mut loaded = w.load(me).await;
    assert!(loaded.receive(None).await.unwrap().stopped);
    loaded.backup().await.unwrap();
    loaded.backup_layered().await.unwrap();
    assert_eq!(loaded.pause(), None);
}

#[tokio::test]
async fn test_pause_not_set_by_another_session_of_the_same_store() {
    // One session stays in memory while another of the same store rotates: the key is in the
    // store they share, so the first one reads it again, and no copy is left behind.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    let mut other = w.load(me).await;
    assert!(other.rotate().await.unwrap());
    drop(other);
    let refused = app.receive(None).await;
    assert!(
        matches!(refused, Err(AppError::Refused(Refusal::NotNow(_)))),
        "{refused:?}"
    );
    app.receive(None).await.unwrap();
    assert_eq!(app.pause(), None);
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
}

#[tokio::test]
async fn test_pause_not_set_by_an_earlier_key_in_the_directory() {
    // A service that recovered the account holds an earlier registration for a while: one
    // below the app's own newest isn't a sign, and one above it is.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        assert!(app.rotate().await.unwrap());
    }
    let shown = |app: &App, n: u64| {
        let key = ReceiveKey::from_secret(n, [48; 32]);
        ReceiveKeyRecord::sign(
            &app_keys("wallet"),
            app.cert(),
            ReceiveKeyBody::new(app.cert(), &key),
        )
        .unwrap()
    };
    let earlier = shown(&app, 1);
    app.judge_directory_key(&earlier).await.unwrap();
    assert_eq!(app.pause(), None);
    let later = shown(&app, 3);
    assert_paused(app.judge_directory_key(&later).await);
    assert_eq!(app.pause().map(|pause| pause.n), Some(3));
}

#[tokio::test]
async fn test_pause_whose_save_fails_is_set_at_the_next_read() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    drop(app);
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let mut app = App::load(
        w.env_on(store.clone()),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    store.fail_put_once(crate::app::state::key::PAUSE.as_bytes());
    let failed = app.receive(None).await;
    assert!(matches!(failed, Err(AppError::Store(_))), "{failed:?}");
    assert_eq!(app.pause(), None);
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    assert_eq!(elsewhere(&report.events).len(), 1);
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
}

/// The ordinary restore on a second device: the old copy backs up and reads on, the new one
/// restores that backup on its own store, reads, and rotates once it is due.
async fn two_copies(w: &World) -> (App, App) {
    let mut old = w.join("wallet").await;
    let me = old.app_id();
    w.note(me, "one");
    old.receive(None).await.unwrap();
    old.flush_cursor().await.unwrap();
    let backup = old.backup().await.unwrap();
    w.note(me, "two");
    old.receive(None).await.unwrap();
    old.flush_cursor().await.unwrap();
    let mut new = restore_elsewhere(w, &backup).await;
    new.refresh_identity().await.unwrap();
    new.receive(None).await.unwrap();
    assert_eq!(new.pause(), None);
    let keys = new.receive_key_numbers().len();
    w.clock.advance_ms(DAY_MS + 1);
    new.receive(None).await.unwrap();
    assert!(new.receive_key_numbers().len() > keys, "it rotated");
    (old, new)
}

#[tokio::test]
async fn test_pause_of_the_old_copy_that_reads_on() {
    let w = World::new();
    let (mut old, mut new) = two_copies(&w).await;
    assert!(old.receive(None).await.unwrap().stopped);
    assert_eq!(old.pause().map(|pause| pause.n), Some(1));
    // The new copy goes on.
    let (note, _) = w.note(new.app_id(), "three");
    let report = new.receive(None).await.unwrap();
    assert!(super::flows::received(&report.events, note));
    assert_eq!(new.pause(), None);
}

#[tokio::test]
async fn test_pause_of_the_old_copy_that_is_loaded_and_writes() {
    let w = World::new();
    let (old, new) = two_copies(&w).await;
    let me = old.app_id();
    drop(old);
    let mut old = w.load(me).await;
    assert_paused(old.backup().await);
    assert_eq!(old.pause().map(|pause| pause.n), Some(1));
    assert_eq!(new.pause(), None);
}
