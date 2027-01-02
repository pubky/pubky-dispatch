//! The pause of a copy of the app another copy took over from (Dispatch spec 3.6).

use std::sync::Arc;

use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{BATCH_PROOFS_MS, KeyBundlePut};
use pubky_dispatch_core::records::{CLOCK_TOLERANCE_MS, RenewedCert, seal_bundle_parts};

use super::providers::{NEXT, Router, declare_loss};
use super::shared_flows::{items, value};
use super::*;
use crate::app::{
    AppBackup, AppError, AppEvent, Delivery, Evidence, HeldCursor, LeaveMode, LeaveReport,
    OutgoingMessage, ProviderStatus, RecordTarget, RecoveryStep, Refusal, UserConfirmed, Woken,
};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;
use crate::transport::{MockTransport, TransportError};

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
    app.receive_known(None).await.unwrap();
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
pub(super) async fn restore_elsewhere(w: &World, backup: &AppBackup) -> App {
    App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        backup,
    )
    .await
    .unwrap()
}

async fn restore_through_router(w: &World, router: &Router, backup: &AppBackup) -> App {
    App::restore(
        router.env(w, Arc::new(MemoryStore::new())),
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

/// Another copy's key `n` of the wallet, as a service names it.
pub(super) fn other_key(app: &App, n: u64) -> ReceiveKeyRecord {
    let key = ReceiveKey::from_secret(n, [48; 32]);
    ReceiveKeyRecord::sign(
        &app_keys("wallet"),
        app.cert(),
        ReceiveKeyBody::new(app.cert(), &key),
    )
    .unwrap()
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
    assert!(received(&report.events, before));
    assert!(!received(&report.events, after));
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
    assert_paused(app.backup().await);
    assert_paused(app.backup_layered().await);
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
    // A receive key record that doesn't verify shows no key: the write goes, and the feed
    // still gives the sign.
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
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    assert!(loaded.receive(None).await.unwrap().stopped);
    drop(loaded);
    // Its entry is gone with it: nothing is read before its backup.
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    loaded.backup().await.unwrap();
    loaded.backup_layered().await.unwrap();
    assert_eq!(requests(&transport, "GET", "directory"), 0);
    assert_eq!(loaded.pause(), None);
}

#[tokio::test]
async fn test_pause_check_lets_a_backup_go_with_an_expired_certificate() {
    // The service shows an app whose certificate has expired no directory: there is nothing
    // to compare, so its backup isn't held up, and a write gets the service's own answer.
    let w = World::new();
    let app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    let expires = app.cert().expires_at();
    drop(app);
    w.clock.set_ms(expires + 1);
    let mut loaded = load_through(&w, me, w.dispatch.transport()).await;
    loaded.backup().await.unwrap();
    loaded.backup_layered().await.unwrap();
    let refused = loaded.rotate().await.unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::CertExpired), "{refused:?}");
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
    let earlier = other_key(&app, 1);
    app.judge_directory_key(&earlier).await.unwrap();
    assert_eq!(app.pause(), None);
    let later = other_key(&app, 3);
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
/// restores that backup on its own store and reads.
async fn two_copies(w: &World) -> (App, App) {
    let mut old = w.join("wallet").await;
    let me = old.app_id();
    w.note(me, "one");
    old.receive_known(None).await.unwrap();
    old.flush_cursor().await.unwrap();
    let backup = old.backup().await.unwrap();
    w.note(me, "two");
    old.receive_known(None).await.unwrap();
    old.flush_cursor().await.unwrap();
    let mut new = restore_elsewhere(w, &backup).await;
    new.refresh_identity().await.unwrap();
    new.receive_known(None).await.unwrap();
    assert_eq!(new.pause(), None);
    assert_eq!(new.receive_key_numbers().last(), Some(&1));
    (old, new)
}

#[tokio::test]
async fn test_pause_of_the_old_copy_that_reads_on() {
    let w = World::new();
    let (mut old, mut new) = two_copies(&w).await;
    assert!(old.receive_known(None).await.unwrap().stopped);
    assert_eq!(old.pause().map(|pause| pause.n), Some(1));
    // The new copy goes on.
    let (note, _) = w.note(new.app_id(), "three");
    let report = new.receive_known(None).await.unwrap();
    assert!(received(&report.events, note));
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

/// The wallet of a world reached through `router`, its own key 2 registered.
async fn rotated_twice(w: &World, router: &Router) -> App {
    let mut app = providers::join(w, router).await;
    for n in 1..=2 {
        w.clock.advance_ms(1_000);
        assert!(app.rotate().await.unwrap());
        app.receive_known(None).await.unwrap();
        assert_eq!(app.receive_key_numbers().last(), Some(&n));
    }
    app
}

/// `app` loaded from the world's store, reached through `router`.
async fn load_at(w: &World, router: &Router, app: [u8; 16]) -> App {
    App::load(
        router.env(w, Arc::clone(&w.store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        app,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn test_pause_before_the_first_write_after_a_provider_loss() {
    // The next service holds no registration of the lost one, so the copy that registers
    // first there goes on, whatever the number of its key (Dispatch spec 12.6): the other
    // one pauses at its first write, in memory or loaded since.
    for load in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = rotated_twice(&w, &router).await;
        let me = app.app_id();
        let next = declare_loss(&w, &router);
        router.remove(NEXT);
        app.refresh_identity().await.unwrap();
        assert!(app.receive(None).await.is_err());
        assert_eq!(app.pause(), None);
        next.app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: app.record().clone(),
            },
        )
        .unwrap();
        other_copy_registers(&next, &app.cert().clone(), 1);
        router.add(NEXT, &next);
        if load {
            drop(app);
            app = load_at(&w, &router, me).await;
        }
        let applied = next.applied().len();
        assert_paused(app.backup().await);
        assert_eq!(app.pause().map(|pause| pause.n), Some(1), "load {load}");
        assert_eq!(next.applied().len(), applied);
    }
}

#[tokio::test]
async fn test_pause_at_a_move_with_a_rotation_unanswered() {
    // A rotation neither service answered isn't a key the app registered: another copy's
    // under the same number at the next service took its place, whether the
    // re-registration there or the look after a load meets it.
    for load in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = providers::join(&w, &router).await;
        let me = app.app_id();
        w.dispatch.fail_next(Fault::Unreachable {
            path: "ops".into(),
            after: 0,
        });
        assert!(app.rotate().await.is_err());
        let n_key = providers::next_key();
        w.dispatch
            .freeze(&providers::freeze_for(&w, &n_key, 2))
            .unwrap();
        let next = w.dispatch.import_into(n_key.to_bytes());
        router.add(NEXT, &next);
        app.receive(None).await.unwrap();
        let inbox = Inbox::new(NEXT, n_key.verifying_key().to_bytes());
        providers::publish_at(&w, &next, inbox, 2, None);
        // The app follows, and its first write at the next service doesn't get there.
        next.fail_next(Fault::Unreachable {
            path: "ops".into(),
            after: 0,
        });
        assert!(app.receive(None).await.is_err());
        assert_eq!(app.pause(), None);
        other_copy_registers(&next, &app.cert().clone(), 1);
        let applied = next.applied().len();
        if load {
            drop(app);
            app = load_at(&w, &router, me).await;
            assert_paused(app.backup().await);
        } else {
            assert!(app.receive(None).await.unwrap().stopped);
        }
        assert_eq!(app.pause().map(|pause| pause.n), Some(1), "load {load}");
        assert_eq!(next.applied().len(), applied, "load {load}");
    }
}

#[tokio::test]
async fn test_pause_not_set_by_a_move_while_a_restore_registers_its_key() {
    // The restored app's own key goes unanswered at the old service, and the copy left
    // behind registers under its number at the next one: the restore goes above it.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    assert!(old.rotate().await.unwrap());
    let mut app = restore_through_router(&w, &router, &backup).await;
    app.refresh_identity().await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.receive(None).await.is_err());
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    let n_key = providers::next_key();
    w.dispatch
        .freeze(&providers::freeze_for(&w, &n_key, 2))
        .unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(NEXT, &next);
    let _ = app.receive(None).await;
    let inbox = Inbox::new(NEXT, n_key.verifying_key().to_bytes());
    providers::publish_at(&w, &next, inbox, 2, None);
    next.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.receive(None).await.is_err());
    other_copy_registers(&next, &app.cert().clone(), 2);
    for _ in 0..3 {
        let _ = app.receive(None).await;
        assert_eq!(app.pause(), None);
    }
    assert!(!app.receive(None).await.unwrap().stopped);
    assert_eq!(next.app(&app.app_id()).receive_n, Some(3));
    assert_eq!(app.receive_key_numbers().last(), Some(&3));
    assert_eq!(taken(&app), vec![1, 2]);
}

#[tokio::test]
async fn test_restore_from_before_a_move_registers_its_own_key_at_the_next_service() {
    // Following the move, the restored app delivers the backup's key there: that one isn't
    // the restore's own, which still goes above it before the feed is read.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    let n_key = providers::next_key();
    w.dispatch
        .freeze(&providers::freeze_for(&w, &n_key, 2))
        .unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(NEXT, &next);
    let inbox = Inbox::new(NEXT, n_key.verifying_key().to_bytes());
    providers::publish_at(&w, &next, inbox, 2, None);
    let mut app = restore_through_router(&w, &router, &backup).await;
    app.refresh_identity().await.unwrap();
    for _ in 0..4 {
        let _ = app.receive(None).await;
    }
    assert!(!app.receive(None).await.unwrap().stopped);
    assert_eq!(app.cursor().generation, 2);
    assert!(!app.restore_key_open());
    assert_eq!(next.app(&app.app_id()).receive_n, Some(1));
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_restore_after_a_loss_registers_one_key_at_the_next_service() {
    // The key the loss registers there is the restore's own: no second one follows, and
    // another copy's above it pauses the app.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    let next = declare_loss(&w, &router);
    let mut app = restore_through_router(&w, &router, &backup).await;
    app.refresh_identity().await.unwrap();
    for _ in 0..2 {
        assert!(!app.receive(None).await.unwrap().stopped);
    }
    assert!(!app.restore_key_open());
    assert_eq!(next.app(&app.app_id()).receive_n, Some(1));
    other_copy_registers(&next, &app.cert().clone(), 2);
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(2));
}

#[tokio::test]
async fn test_restore_after_a_loss_registers_above_the_key_another_copy_registered() {
    // The copy the backup came from followed the loss first and registered the number the
    // restored app would take there: the app registers above it, and the other copy pauses.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    let next = declare_loss(&w, &router);
    old.refresh_identity().await.unwrap();
    for _ in 0..2 {
        assert!(!old.receive(None).await.unwrap().stopped);
    }
    let me = old.app_id();
    assert_eq!(next.app(&me).receive_n, Some(1));
    let mut app = restore_through_router(&w, &router, &backup).await;
    app.refresh_identity().await.unwrap();
    for _ in 0..2 {
        assert!(!app.receive(None).await.unwrap().stopped);
    }
    assert_eq!(next.app(&me).receive_n, Some(2));
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    assert!(!app.restore_key_open());
    assert_eq!(app.pause(), None);
    assert!(old.receive(None).await.unwrap().stopped);
    assert_eq!(old.pause().map(|pause| pause.n), Some(2));
}

#[tokio::test]
async fn test_restore_after_a_loss_registers_its_key_before_it_uploads() {
    // Another copy registered first at the next service. The restored app follows the loss:
    // its own key goes above that one before anything is uploaded, and the copy pauses.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    let next = declare_loss(&w, &router);
    old.refresh_identity().await.unwrap();
    old.receive(None).await.unwrap();
    let me = old.app_id();
    assert_eq!(next.app(&me).receive_n, Some(1));
    let mut app = restore_through_router(&w, &router, &backup).await;
    app.refresh_identity().await.unwrap();
    let from = router.log().len();
    app.follow_provider().await.unwrap();
    assert!(!app.restore_key_open());
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    assert_eq!(next.app(&me).receive_n, Some(2));
    let log = router.log().split_off(from);
    let at = |path: &str| -> Vec<usize> {
        let post = format!("POST {NEXT}");
        let to = |line: &String| line.starts_with(&post) && line.contains(path);
        (0..log.len()).filter(|i| to(&log[*i])).collect()
    };
    // Refused with its record, the record alone, then the key.
    let (writes, uploads) = (at("/ops"), at("/recovery/upload"));
    assert!(
        writes.len() >= 3 && uploads.first().is_some_and(|upload| writes[2] < *upload),
        "{log:?}"
    );
    assert_eq!(app.pause(), None);
    assert!(old.receive(None).await.unwrap().stopped);
    assert_eq!(old.pause().map(|pause| pause.n), Some(2));
}

#[tokio::test]
async fn test_restore_after_a_loss_uploads_while_the_service_takes_no_key() {
    let log = loss_while_the_service_takes_no_key(0).await;
    let upload = |line: &String| line.starts_with("POST") && line.contains("/recovery/upload");
    assert!(log.iter().any(upload), "{log:?}");
}

#[tokio::test]
async fn test_restore_after_a_loss_asks_for_its_key_once_for_all_evidence_pages() {
    // Two of the records fill a page. The refused registration goes before the first alone.
    let log = loss_while_the_service_takes_no_key(6).await;
    let posts = |path: &str| -> Vec<usize> {
        let to = |line: &String| line.starts_with("POST") && line.contains(path);
        (0..log.len()).filter(|i| to(&log[*i])).collect()
    };
    let (writes, uploads) = (posts("/ops"), posts("/recovery/upload"));
    let before = |upload: usize| writes.iter().filter(|write| **write < upload).count();
    assert!(uploads.len() >= 3, "{log:?}");
    assert_eq!((before(uploads[0]), before(uploads[2])), (1, 1), "{log:?}");
}

/// As above, but the app's own registration doesn't arrive, and then a renewal removes a
/// scope: the service takes no key before the renewed record, which waits for the upload. The
/// recovery goes on without the key, and the reads after it deliver both. The app keeps
/// `records` large records as evidence. The requests sent since the renewal.
async fn loss_while_the_service_takes_no_key(records: usize) -> Vec<String> {
    let w = World::new();
    w.protocol.collections.lock().unwrap().push(items());
    let router = Router::of(&w);
    let mut old = App::join(
        router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        w.approve(&app_keys("wallet"), &["sample-a", "sample-b"]),
    )
    .await
    .unwrap();
    let backup = old.backup().await.unwrap();
    let large = json!({ "items": [], "pad": "x".repeat(200_000) }).to_string();
    for n in 0..records {
        let target = RecordTarget::new(items(), format!("record {n}").as_bytes());
        old.put_record(&target, large.as_bytes(), vec![])
            .await
            .unwrap();
    }
    let kept = old.shared_evidence().await.unwrap().ops;
    let kept = kept.into_iter().map(|kept| Evidence::Op {
        op: kept.op,
        cert: kept.cert,
        proof: kept.proof,
    });
    let next = declare_loss(&w, &router);
    old.refresh_identity().await.unwrap();
    old.receive(None).await.unwrap();
    let me = old.app_id();
    assert_eq!(next.app(&me).receive_n, Some(1));
    let mut app = restore_through_router(&w, &router, &backup).await;
    app.keep_evidence(kept.collect()).await.unwrap();
    app.refresh_identity().await.unwrap();
    // Refused with its record, the record alone, then the key.
    next.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 2,
    });
    assert!(app.follow_provider().await.is_err());
    let step = app.loss_record().await.unwrap().map(|loss| loss.step);
    assert_eq!(step, Some(RecoveryStep::Upload));

    w.clock.advance_ms(1_000);
    let renewed = removes_a_scope_at(&w, &next, &old);
    assert!(next.app(&me).receive_key.is_none());
    let from = router.log().len();
    for _ in 0..4 {
        w.clock.advance_ms(1_000);
        let _ = app.receive(None).await;
    }
    let log = router.log().split_off(from);
    let step = app.loss_record().await.unwrap().map(|loss| loss.step);
    assert!(matches!(step, None | Some(RecoveryStep::Done)), "{step:?}");
    assert_eq!(app.cert().hash(), renewed.hash());
    assert!(!app.restore_key_open());
    assert_eq!(next.app(&me).receive_n, Some(2));
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    assert_eq!(app.pause(), None);
    assert_eq!(next.lock().shared.records.len(), records);
    log
}

/// The signer renews the certificate of `app` at `next` for `sample-a` alone, lists it, and
/// ends the earlier one (Dispatch wire 3.8 "Reductions").
fn removes_a_scope_at(w: &World, next: &ScriptedDispatch, app: &App) -> AppCert {
    let me = app.app_id();
    let earlier = app.cert().hash();
    let now = w.clock.now_ms();
    let renewed = cert_for(&w.alice, &app_keys("wallet"), now, &["sample-a"]);
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    let epoch = next.identity_doc().unwrap().data_epoch();
    let mut batch = vec![OpKind::CertPut {
        target_app_id: me,
        cert: renewed.signed().clone(),
    }];
    for part in seal_bundle_parts(&w.alice, &renewed, 1, epoch, &has_keys).unwrap() {
        batch.push(OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id: me,
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }));
    }
    next.signer_batch(batch).unwrap();
    for until in [None, Some(now + CLOCK_TOLERANCE_MS)] {
        let listed = w.signer.sign_next(|body| {
            body.apps.retain(|listed| listed.app_id != me);
            body.apps.push(ListedApp {
                app_id: me,
                cert: renewed.hash(),
            });
            body.renewed.retain(|entry| entry.app_id != me);
            body.renewed.push(RenewedCert {
                app_id: me,
                cert: earlier,
                until,
            });
        });
        next.deliver_identity(&listed.unwrap()).unwrap();
    }
    renewed
}

#[tokio::test]
async fn test_restore_key_a_loss_registered_is_stored_after_a_failed_feed_read() {
    // The next service takes the restored app's registration, and answers the feed read that
    // dates the loss with `recovery_required`, which ends the call with no error. The step
    // runs again and stores that the key is registered.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    let me = old.app_id();
    let next = declare_loss(&w, &router);
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let env = router.env(&w, Arc::clone(&store));
    let mut app = App::restore(env, w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    app.refresh_identity().await.unwrap();
    let notice = RecoveryNotice {
        generation: 2,
        reason: NoticeReason::Behind,
        permanent: false,
    };
    next.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    let status = app.follow_provider().await.unwrap();
    assert!(
        matches!(status, ProviderStatus::RecoveryRequired { .. }),
        "{status:?}"
    );
    assert_eq!(next.app(&me).receive_n, Some(1));
    app.follow_provider().await.unwrap();
    drop(app);
    let env = router.env(&w, store);
    let app = App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    assert!(!app.state.restore.as_ref().unwrap().key_open);
    assert!(app.state.receive.keys[&1].registered);
}

#[tokio::test]
async fn test_loss_registration_another_device_was_first_with_still_delivers_the_record() {
    // Both devices take number 1 at the next service. This one's batch doesn't arrive, and the
    // sync puts the key the other registered in the place of its own: the refusal then names
    // a key it holds, but not the one it sent, so its record is still to deliver.
    let w = World::new();
    let router = Router::of(&w);
    let mut device = providers::join(&w, &router).await;
    device.set_multi_device(true).await.unwrap();
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let backup = device.backup().await.unwrap();
    let env = router.env(&w, store);
    let mut other = App::restore(env, w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    w.clock.advance_ms(1_000);
    let mut member = serde_json::Map::new();
    member.insert("v".into(), json!(1));
    device
        .set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    let next = declare_loss(&w, &router);
    next.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    device.refresh_identity().await.unwrap();
    assert!(device.receive(None).await.is_err());
    other.refresh_identity().await.unwrap();
    other.receive(None).await.unwrap();
    let me = device.app_id();
    assert_eq!(next.app(&me).receive_n, Some(1));
    assert_ne!(next.app(&me).record.as_ref(), Some(device.record()));
    device.take_device_keys(other.device_keys()).await.unwrap();
    device.receive(None).await.unwrap();
    assert_eq!(next.app(&me).record.as_ref(), Some(device.record()));
    assert_eq!(next.app(&me).receive_n, Some(1));
    assert_eq!(device.receive_key_numbers().last(), Some(&1));
}

#[tokio::test]
async fn test_restore_key_a_move_registers_is_the_restores_own() {
    // The service left never took the restore's key: the move registers it at the next one.
    // No second key follows, and another copy's above it pauses the app.
    let w = World::new();
    let router = Router::of(&w);
    let mut old = providers::join(&w, &router).await;
    let backup = old.backup().await.unwrap();
    let mut app = restore_through_router(&w, &router, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.receive(None).await.is_err());
    assert_eq!(app.receive_key_numbers(), [0, 1]);
    let n_key = providers::next_key();
    w.dispatch
        .freeze(&providers::freeze_for(&w, &n_key, 2))
        .unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(NEXT, &next);
    let inbox = Inbox::new(NEXT, n_key.verifying_key().to_bytes());
    providers::publish_at(&w, &next, inbox, 2, None);
    app.refresh_identity().await.unwrap();
    for _ in 0..4 {
        let _ = app.receive(None).await;
    }
    assert!(!app.receive(None).await.unwrap().stopped);
    assert_eq!(app.cursor().generation, 2);
    assert!(!app.restore_key_open());
    assert_eq!(next.app(&app.app_id()).receive_n, Some(1));
    other_copy_registers(&next, &app.cert().clone(), 2);
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(2));
}

#[tokio::test]
async fn test_pause_not_set_by_a_registration_a_device_went_above() {
    // Another device of the app took the unknown registration for the restore's own and
    // registered its key above it: the device sync that brings that key covers it, and the
    // host is still told.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    let at_ms = w.clock.now_ms();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert!(app.receive(None).await.unwrap().stopped);
    let mut device = restore_elsewhere(&w, &backup).await;
    device.receive(None).await.unwrap();
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    app.take_device_keys(device.device_keys()).await.unwrap();
    assert_eq!(app.pause(), None);
    assert_eq!(elsewhere(&app.take_events()), vec![(1, Some(at_ms))]);
    let (note, _) = w.note(app.app_id(), "to both");
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events, note));
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_pause_at_a_device_sync_is_told_once() {
    // Another copy registered a key below the one a device of the app registered, and one
    // above it: the sync covers the first and pauses on the second, and one event tells it.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert!(app.receive(None).await.unwrap().stopped);
    let mut device = restore_elsewhere(&w, &backup).await;
    device.receive(None).await.unwrap();
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    let above = other_key(&app, 3).signed().clone();
    w.dispatch
        .app_op(&app_keys("wallet"), OpKind::ReceiveKeyPut { record: above })
        .unwrap();
    // Its own rotation meets the second one, and waits for the sync.
    assert!(!app.rotate().await.unwrap());
    assert_eq!(app.pause(), None);
    assert_paused(app.take_device_keys(device.device_keys()).await);
    assert_eq!(app.pause().map(|pause| pause.n), Some(3));
    let told = elsewhere(&app.take_events());
    assert_eq!(told.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [3]);
}

#[tokio::test]
async fn test_pause_not_set_by_a_restore_cut_off_before_its_key_is_kept() {
    // The store fails as the restore keeps the key it is about to register: after a stop
    // there, the restored app still registers a key of its own, above one the copy left
    // behind made meanwhile.
    let w = World::new();
    let mut old = w.join("wallet").await;
    let backup = old.backup().await.unwrap();
    assert!(old.rotate().await.unwrap());
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        StoreFault::None,
    ));
    let mut app = App::restore(
        w.env_on(store.clone()),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    app.refresh_identity().await.unwrap();
    store.fail_put_once(crate::app::state::key::receive_key(2).as_bytes());
    let failed = app.receive(None).await;
    assert!(matches!(failed, Err(AppError::Store(_))), "{failed:?}");
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    for _ in 0..2 {
        app.receive(None).await.unwrap();
        assert_eq!(app.pause(), None);
    }
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(3));
    assert_eq!(app.receive_key_numbers().last(), Some(&3));
}

#[tokio::test]
async fn test_restore_key_shown_as_current_counts_as_registered() {
    // The backup holds a rotation whose answer was lost, and the directory shows its key
    // current: the app made it and the service holds it, and the restore registers its own
    // above it.
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.rotate().await.is_err());
    let backup = app.backup().await.unwrap();
    let mut restored = restore_elsewhere(&w, &backup).await;
    assert!(!restored.state.receive.keys[&1].registered);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    assert!(restored.receive(None).await.is_err());
    assert!(restored.state.receive.keys[&1].registered);
    assert!(restored.state.restore.as_ref().unwrap().key_current);
    assert!(!restored.restore_key_open());
    assert_eq!(w.dispatch.app(&restored.app_id()).receive_n, Some(2));
}

#[tokio::test]
async fn test_pause_before_a_received_effect_is_kept_after_a_load() {
    let w = World::new();
    let mut app = join_through(&w, w.dispatch.transport()).await;
    let me = app.app_id();
    // An earlier one keeps nothing back.
    w.note(me, "one");
    app.receive(None).await.unwrap();
    let cert = app.cert().clone();
    drop(app);
    let (note, _) = w.note(me, "two");
    other_copy_registers(&w.dispatch, &cert, 1);
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    let report = loaded.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(!received(&report.events, note));
    assert_eq!(loaded.pause().map(|pause| pause.n), Some(1));
    assert_eq!(writes(&transport), 0);
    // The next read would stop at once: nothing to wait for.
    assert_eq!(loaded.feed_wait(0).wait().await, Woken::ReadLater);
    drop(loaded);
    let loaded = load_through(&w, me, transport).await;
    assert!(loaded.state.feed.pending_effect().is_none());
}

#[tokio::test]
async fn test_pause_of_a_read_is_reported_with_a_provider_loss_unfinished() {
    // The recovery still has a step to run after the read: the paused read isn't run again
    // for it, and keeps what it compared.
    let store = Arc::new(MemoryStore::new());
    let lost = moves::lost_world(Arc::clone(&store) as Arc<dyn StateStore>).await;
    let mut app = moves::load_loss(&lost, store as Arc<dyn StateStore>)
        .await
        .unwrap();
    app.refresh_identity().await.unwrap();
    lost.next.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    assert!(app.receive(None).await.is_err());
    assert_eq!(lost.next.app(&app.app_id()).receive_n, Some(1));
    app.check_own_key().await.unwrap();
    other_copy_registers(&lost.next, &app.cert().clone(), 2);
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(2));
    assert_eq!(elsewhere(&report.events).len(), 1);
    assert!(report.held_cursor.is_some());
}

#[tokio::test]
async fn test_pause_in_the_middle_of_a_page_keeps_what_the_read_did_before() {
    // The first effect after a load looks at the app's own entry with the page's earlier
    // items open: what the read told of them is in the store with the pause, whether they
    // came on the same page or on the one before.
    for page_size in [50, 1] {
        let w = World::new();
        let phone = w.join("phone").await;
        let app = w.join("wallet").await;
        let me = app.app_id();
        let cert = app.cert().clone();
        drop(app);
        let (seq, notice) = w
            .dispatch
            .send(
                &w.alice,
                &app_keys("phone"),
                phone.cert(),
                "sample.notice",
                json!({ "text": "no effect" }),
                &[me],
            )
            .unwrap();
        let (note, _) = w.note(me, "with an effect");
        other_copy_registers(&w.dispatch, &cert, 1);
        let mut loaded = w.load(me).await;
        loaded.config.page_size = page_size;
        let report = loaded.receive(None).await.unwrap();
        assert!(report.stopped);
        assert_eq!(elsewhere(&report.events).len(), 1);
        assert!(received(&report.events, seq));
        assert!(!received(&report.events, note));
        assert_eq!(report.cursor.seq, note - 1);
        assert_eq!(loaded.cursor(), report.cursor);
        // What the host reads next is what the store holds.
        assert!(!loaded.needs_reload());
        drop(loaded);
        let stored = w.load(me).await;
        assert_eq!(stored.pause().map(|pause| pause.n), Some(1));
        assert_eq!(stored.cursor(), report.cursor, "pages of {page_size}");
        let local = format!("notes/{}", notice.msg_id);
        assert!(
            stored
                .protocol_get("sample", local.as_bytes())
                .await
                .unwrap()
                .is_some()
        );
    }
}

#[tokio::test]
async fn test_pause_at_a_key_request_in_a_page_keeps_what_the_read_did_before() {
    // The first write after a load asks for the keys a bundle part on the page left short.
    let w = World::new();
    let phone = w.join("phone").await;
    let mut app = w.join("wallet").await;
    // The first read after a join fetches the keys before any page.
    app.receive(None).await.unwrap();
    let me = app.app_id();
    let cert = app.cert().clone();
    drop(app);
    let (seq, _) = w
        .dispatch
        .send(
            &w.alice,
            &app_keys("phone"),
            phone.cert(),
            "sample.notice",
            json!({ "text": "no effect" }),
            &[me],
        )
        .unwrap();
    w.next_doc(|body| body.data_epoch = 3);
    let part = super::flows::store_part(&w, me, &cert, 3, 3);
    other_copy_registers(&w.dispatch, &cert, 1);
    let mut loaded = w.load(me).await;
    let report = loaded.receive(None).await.unwrap();
    assert_eq!(elsewhere(&report.events).len(), 1);
    assert!(received(&report.events, seq));
    assert_eq!(report.cursor.seq, part - 1);
    drop(loaded);
    assert_eq!(w.load(me).await.cursor(), report.cursor);
    assert!(w.dispatch.app(&me).full_requested.is_none());
}

#[tokio::test]
async fn test_pause_before_a_leave_is_tried_again() {
    // The leave never got anywhere, and another copy took over since: trying it again, in
    // the same session or after a load, would take down that copy's app and its record.
    for load in [false, true] {
        let w = World::new();
        let publishing = AppConfig {
            publishes_record: true,
            ..World::config()
        };
        let request = w.approve(&app_keys("wallet"), &["sample-a"]);
        let mut app = App::join(w.env(), w.protocol.clone(), publishing.clone(), request)
            .await
            .unwrap();
        let me = app.app_id();
        app.receive(None).await.unwrap();
        let path = pubky_dispatch_core::records::app_record_path(&me);
        let published = w.homeserver.file(app.identity(), &path);
        assert!(published.is_some());
        w.homeserver.set_down(true);
        assert!(app.leave(LeaveMode::TwoStep).await.is_err());
        w.homeserver.set_down(false);
        other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
        if load {
            drop(app);
            app = App::load(w.env(), w.protocol.clone(), publishing.clone(), me)
                .await
                .unwrap();
        }
        assert_paused(app.leave(LeaveMode::TwoStep).await);
        // The leave is over: the app is paused, and says so.
        assert_paused(app.receive(None).await);
        drop(app);
        let mut app = App::load(w.env(), w.protocol.clone(), publishing, me)
            .await
            .unwrap();
        assert_paused(app.leave(LeaveMode::TwoStep).await);
        assert_eq!(app.may_attempt(false), Err(Refusal::Paused));
        assert!(!w.dispatch.app(&me).departed, "load {load}");
        assert_eq!(w.homeserver.file(app.identity(), &path), published);
    }
}

#[tokio::test]
async fn test_pause_at_a_device_sync_ends_a_leave_not_answered() {
    // The device sync shows the take-over while a leave is still to be sent: the app is
    // paused, not left, in memory and after a load.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.set_multi_device(true).await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause(), None);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "leave".into(),
        after: 0,
    });
    assert!(app.leave(LeaveMode::TwoStep).await.is_err());
    assert_paused(app.take_device_keys(app.device_keys()).await);
    assert_paused(app.receive(None).await);
    drop(app);
    let mut app = w.load(me).await;
    assert_paused(app.receive(None).await);
    assert_paused(app.leave(LeaveMode::TwoStep).await);
    assert!(!w.dispatch.app(&me).departed);
}

#[tokio::test]
async fn test_device_sync_refused_once_the_service_answered_a_leave() {
    // The service answered the leave while a registration still waited for the device sync,
    // which would show the take-over: the leave stays, and is finished.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.set_multi_device(true).await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert!(app.receive(None).await.unwrap().stopped);
    let report = app.leave(LeaveMode::TwoStep).await.unwrap();
    assert_eq!(report, LeaveReport::AwaitingRemoval);
    for load in [false, true] {
        if load {
            drop(app);
            app = w.load(me).await;
        }
        let refused = app.take_device_keys(app.device_keys()).await;
        assert_eq!(
            refused,
            Err(AppError::Refused(Refusal::Left)),
            "load {load}"
        );
        assert_eq!(app.pause(), None);
        let report = app.finish_leave().await.unwrap();
        assert_eq!(report, LeaveReport::AwaitingRemoval);
    }
    let done = app
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert_eq!(done, LeaveReport::Done);
    assert!(app.receive_key_numbers().is_empty());
}

#[tokio::test]
async fn test_pause_keeps_a_leave_the_service_answered() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let above = other_key(&app, 1);
    app.leave(LeaveMode::TwoStep).await.unwrap();
    let tx = app.tx().unwrap();
    assert_paused(app.pause_on(&above, tx).await);
    for load in [false, true] {
        if load {
            drop(app);
            app = w.load(me).await;
        }
        let report = app.finish_leave().await.unwrap();
        assert_eq!(report, LeaveReport::AwaitingRemoval, "load {load}");
    }
}

#[tokio::test]
async fn test_device_sync_refused_on_an_alarm_keeps_the_way_out() {
    // A pause would take the backup away that a stopped app is restored from.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert!(app.receive(None).await.unwrap().stopped);
    app.raise_rollback("sample", "a rule").await.unwrap();
    let refused = app.take_device_keys(app.device_keys()).await;
    assert_eq!(refused, Err(AppError::Refused(Refusal::Stopped)));
    assert_eq!(app.pause(), None);
    let backup = app.backup().await.unwrap();
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert!(restored.alarm().is_none());
    // The sync it was refused is taken now.
    let keys = restored.device_keys();
    restored.take_device_keys(keys).await.unwrap();
    assert!(!restored.receive(None).await.unwrap().stopped);
}

#[tokio::test]
async fn test_restore_whose_number_is_taken_registers_above_it() {
    // The restored device's key 2 doesn't reach the service, and another key takes its number:
    // another copy's, a device's, or a device's that the sync told of already.
    for (by_device, told) in [(false, false), (true, false), (true, true)] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        app.set_multi_device(true).await.unwrap();
        let backup = app.backup().await.unwrap();
        assert!(app.rotate().await.unwrap());
        let mut device = restore_elsewhere(&w, &backup).await;
        // Number 1 is taken, so the second registration is the one that is lost.
        w.dispatch.fail_next(Fault::Unreachable {
            path: "ops".into(),
            after: 1,
        });
        assert!(device.receive(None).await.is_err());
        assert_eq!(device.receive_key_numbers().last(), Some(&2));
        if by_device {
            assert!(app.rotate().await.unwrap());
        } else {
            other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
        }
        if told {
            device.take_device_keys(app.device_keys()).await.unwrap();
        }
        let report = device.receive(None).await.unwrap();
        assert!(!report.stopped && !report.more, "{by_device} {told}");
        assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(3));
        assert!(!device.restore_key_open());
        // The sync that knows of no device that made key 2 takes it as the restore's own.
        device.take_device_keys(app.device_keys()).await.unwrap();
        assert_eq!(device.pause(), None);
        device.end_reconcile_for("sample").await.unwrap();
        // From then on another copy's key pauses it.
        let above = other_key(&app, 4).signed().clone();
        w.dispatch
            .app_op(&app_keys("wallet"), OpKind::ReceiveKeyPut { record: above })
            .unwrap();
        assert!(device.receive(None).await.unwrap().stopped);
        assert_paused(device.take_device_keys(app.device_keys()).await);
    }
}

#[tokio::test]
async fn test_take_device_keys_lost_ack_reload_and_reapply_keeps_single_duty_and_monotonic_id() {
    use crate::error::StoreError;
    use crate::store::StoreHandle;

    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    assert!(app.rotate().await.unwrap());

    let backing: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let mut device = App::restore(
        w.env_on(Arc::clone(&backing)),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(device.receive(None).await.is_err());
    assert_eq!(device.receive_key_numbers().last(), Some(&2));
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    let report = device.receive(None).await.unwrap();
    assert!(!report.stopped && !report.more);
    assert!(device.unacknowledged_events().await.unwrap().is_empty());
    device.take_events();

    // Commit of `take_device_keys` succeeds on disk but returns `StoreError::Unknown`.
    let keys = app.device_keys();
    let fault = Arc::new(FaultStore::new(Arc::clone(&backing), StoreFault::None));
    fault.apply_put_once_as_unknown(crate::app::state::key::DEVICE.as_bytes());
    device.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));
    let err = device.take_device_keys(keys.clone()).await.unwrap_err();
    assert_eq!(err, AppError::Store(StoreError::Unknown));
    assert!(device.take_events().is_empty());

    // Switch back to the healthy backing store, reload via reapply, and verify exactly one
    // `RegisteredElsewhere { n: 2, .. }` duty with `DUTY_NEXT == 2`.
    device.set_store(StoreHandle::inline(Arc::clone(&backing)));
    device.take_device_keys(keys).await.unwrap();
    let unacked = device.unacknowledged_events().await.unwrap();
    let first_ids: Vec<(u64, u64)> = unacked
        .iter()
        .filter_map(|event| match event {
            AppEvent::RegisteredElsewhere { id, n, .. } => Some((id.counter(), *n)),
            _ => None,
        })
        .collect();
    assert_eq!(first_ids, vec![(1, 2)], "{unacked:?}");
    assert_eq!(
        device
            .reader()
            .get::<u64>(crate::app::state::key::DUTY_NEXT)
            .await
            .unwrap(),
        Some(2)
    );

    // A follow-up duty receives distinct monotonic ID counter 2 (never colliding with 1).
    device.end_reconcile_for("sample").await.unwrap();
    let above = other_key(&app, 4).signed().clone();
    w.dispatch
        .app_op(&app_keys("wallet"), OpKind::ReceiveKeyPut { record: above })
        .unwrap();
    assert!(device.receive(None).await.unwrap().stopped);
    assert_paused(device.take_device_keys(app.device_keys()).await);
    let after = device.unacknowledged_events().await.unwrap();
    let all_ids: Vec<(u64, u64)> = after
        .iter()
        .filter_map(|event| match event {
            AppEvent::RegisteredElsewhere { id, n, .. } => Some((id.counter(), *n)),
            _ => None,
        })
        .collect();
    assert_eq!(all_ids, vec![(1, 2), (2, 4)], "{after:?}");
}

/// `app` reads until its feed is at its end: every event told.
async fn read_to_the_end(app: &mut App) -> Vec<AppEvent> {
    let mut events = Vec::new();
    loop {
        let report = app.receive_known(None).await.unwrap();
        events.extend(report.events);
        if !report.more {
            return events;
        }
    }
}

#[tokio::test]
async fn test_restore_keeps_its_unanswered_key_until_the_feed_passes_the_next_one() {
    // The service took the restore's key 1 and its answer was lost: a sender sealed to it
    // before another copy registered key 2. The app comes back once the service dropped the
    // answer (Dispatch wire 6.4 step 5): that the directory shows key 2 doesn't say that key
    // 1 wasn't registered, so it stays until the read passes the registration of key 2.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let mut restored = restore_elsewhere(&w, &backup).await;
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(restored.receive_known(None).await.is_err());
    let (note, _) = w.note(app.app_id(), "to the restore's first key");
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    w.clock.advance_ms(BATCH_PROOFS_MS);
    // This read finds the number taken, and the next one registers above it.
    assert!(restored.receive_known(None).await.is_err());
    let events = read_to_the_end(&mut restored).await;
    assert!(received(&events, note), "{events:?}");
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(3));
    assert_eq!(restored.receive_key_numbers(), [3]);
    assert_eq!(taken(&restored), vec![2]);
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_restore_key_the_directory_shows_is_registered() {
    // The answer to the restore's registration was lost, and the directory shows its key
    // current: it is registered. Another copy's key above it pauses the app as at any time,
    // and what was sealed to the restore's key before is read.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let mut restored = restore_elsewhere(&w, &backup).await;
    // The restore registers before its first read, so the directory isn't read before.
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(restored.rotate().await.is_err());
    assert!(restored.restore_key_open());
    let (note, _) = w.note(app.app_id(), "to the restore's key");
    w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(restored.receive_known(None).await.is_err());
    assert!(!restored.restore_key_open());
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    let mut events = Vec::new();
    for _ in 0..3 {
        if let Ok(report) = restored.receive_known(None).await {
            events.extend(report.events);
        }
    }
    assert!(received(&events, note), "{events:?}");
    assert_eq!(restored.pause().map(|pause| pause.n), Some(2));
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
}

#[tokio::test]
async fn test_pause_keeps_the_unanswered_key_for_the_restore_that_ends_it() {
    // A rotation's answer was lost, a sender sealed to its key, and another copy registered
    // the next one. Refused once the service dropped the answer, the app pauses; the restore
    // of its own store that ends the pause reads what was sealed to the key.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.rotate().await.is_err());
    let (note, _) = w.note(me, "to the unanswered key");
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    w.clock.advance_ms(BATCH_PROOFS_MS);
    assert_paused(app.rotate().await);
    assert_eq!(app.pause().map(|pause| pause.n), Some(2));
    drop(app);
    let mut app = App::restore_from_store(w.env(), w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    let events = read_to_the_end(&mut app).await;
    assert!(received(&events, note), "{events:?}");
    assert_eq!(app.receive_key_numbers(), [3]);
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_device_sync_brings_the_key_registered_under_an_unanswered_number() {
    // The restored device's key 1 never reached the service, and another device registered
    // its own key 1: the sync's key takes its place, and what was sealed to it is read.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut device = restore_elsewhere(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(device.receive_known(None).await.is_err());
    assert_eq!(device.receive_key_numbers().last(), Some(&1));
    assert!(app.rotate().await.unwrap());
    let (note, _) = w.note(app.app_id(), "to the other device's key");
    device.take_device_keys(app.device_keys()).await.unwrap();
    let events = read_to_the_end(&mut device).await;
    assert!(received(&events, note), "{events:?}");
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    assert_eq!(device.receive_key_numbers(), [2]);
}

#[tokio::test]
async fn test_device_sync_answers_a_registration_still_to_send() {
    // The answer to a device's registration was lost, and the sync tells that the service
    // registered its key: nothing is left to send, after a restore as after a rotation.
    for restored in [false, true] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        app.set_multi_device(true).await.unwrap();
        let backup = app.backup().await.unwrap();
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let restore = App::restore(
            w.env_on(Arc::clone(&store)),
            w.protocol.clone(),
            World::config(),
            &backup,
        );
        let mut device = restore.await.unwrap();
        if !restored {
            device.receive(None).await.unwrap();
        }
        w.dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        assert!(device.rotate().await.is_err());
        let own = *device.receive_key_numbers().last().unwrap();
        // The other device takes the key, and then reads its registration.
        app.take_device_keys(device.device_keys()).await.unwrap();
        app.receive(None).await.unwrap();
        assert!(app.state.receive.keys[&own].registered);
        device.take_device_keys(app.device_keys()).await.unwrap();
        for load in [false, true] {
            if load {
                let env = w.env_on(Arc::clone(&store));
                device = App::load(env, w.protocol.clone(), World::config(), app.app_id())
                    .await
                    .unwrap();
            }
            let held = &device.state.receive.keys[&own];
            assert!(
                held.registered && held.pending.is_empty(),
                "{restored} {load}"
            );
            assert!(!device.restore_key_open(), "{restored} {load}");
        }
        device.receive(None).await.unwrap();
        assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(own));
    }
}

#[tokio::test]
async fn test_device_sync_keeps_the_restore_key_still_to_be_answered() {
    // The restored device holds another device's key 1 from a sync before its registration,
    // and the answer to its own key 2 was lost. A sync that tells of key 1's registration
    // says nothing of key 2: it stays, its batch is answered at the next read, and what was
    // sealed to it is read.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut device = restore_elsewhere(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.rotate().await.is_err());
    device.take_device_keys(app.device_keys()).await.unwrap();
    assert!(app.rotate().await.unwrap());
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(device.rotate().await.is_err());
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    let (note, _) = w.note(app.app_id(), "to the restored device's key");

    device.take_device_keys(app.device_keys()).await.unwrap();
    assert!(device.state.receive.keys[&1].registered);
    assert!(!device.state.receive.keys[&2].pending.is_empty());
    assert!(device.restore_key_open());
    let events = read_to_the_end(&mut device).await;
    assert!(received(&events, note), "{events:?}");
    assert!(!device.restore_key_open());
    assert_eq!(device.receive_key_numbers(), [2]);
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
}

#[tokio::test]
async fn test_device_sync_keeps_a_later_key_registered_with_the_unanswered_one() {
    // The answer to the restored device's key 1 was lost, and it holds another device's key 2
    // from a sync before its registration. One sync tells that both are registered: key 2 and
    // its kid stay, in memory and in the store, and what was sealed to it is read.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let env = w.env_on(Arc::clone(&store));
    let restore = App::restore(env, w.protocol.clone(), World::config(), &backup);
    let mut device = restore.await.unwrap();
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(device.rotate().await.is_err());
    app.take_device_keys(device.device_keys()).await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.rotate().await.is_err());
    device.take_device_keys(app.device_keys()).await.unwrap();
    app.receive_known(None).await.unwrap();
    assert!(app.rotate().await.unwrap());
    assert_eq!(app.receive_key_numbers(), [1, 2]);
    let (note, _) = w.note(app.app_id(), "to the other device's key");

    device.take_device_keys(app.device_keys()).await.unwrap();
    let kid = app.state.receive.keys[&2].key.kid;
    for load in [false, true] {
        if load {
            let env = w.env_on(Arc::clone(&store));
            device = App::load(env, w.protocol.clone(), World::config(), app.app_id())
                .await
                .unwrap();
        }
        assert!(device.state.receive.keys.contains_key(&2), "{load}");
        assert_eq!(
            device.state.receive.known_kids.get(&kid),
            Some(&2),
            "{load}"
        );
    }
    let events = read_to_the_end(&mut device).await;
    assert!(received(&events, note), "{events:?}");
}

#[tokio::test]
async fn test_device_sync_lets_go_of_a_key_the_service_refused() {
    // The backup holds key 1, never sent. The restored device's key 2 is refused, and the
    // answer to its key 1 lost; another device's sync tells that the service registered that
    // one. Key 2 never was: it goes, and the next rotation takes its number.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    app.new_key(1).await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut device = restore_elsewhere(&w, &backup).await;
    w.dispatch.fail_next(Fault::LoseAnswerAfter {
        path: "ops".into(),
        after: 1,
    });
    assert!(device.rotate().await.is_err());
    let me = app.app_id();
    assert_eq!(w.dispatch.app(&me).receive_n, Some(1));
    assert_eq!(device.receive_key_numbers(), [0, 1, 2]);
    for _ in 0..2 {
        app.receive(None).await.unwrap();
        app.take_device_keys(device.device_keys()).await.unwrap();
    }
    assert!(app.state.receive.keys[&1].registered);

    device.take_device_keys(app.device_keys()).await.unwrap();
    assert!(!device.restore_key_open());
    assert_eq!(device.receive_key_numbers(), [0, 1]);
    assert!(device.rotate().await.unwrap());
    assert_eq!(w.dispatch.app(&me).receive_n, Some(2));
}

#[tokio::test]
async fn test_restore_key_still_to_be_answered_stays_when_a_lower_one_is_registered() {
    // The directory shows another device's key 1, held from a sync before its registration,
    // while the restored device's own key 2 still waits for its answer: nothing refused key 2.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut device = restore_elsewhere(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.rotate().await.is_err());
    device.take_device_keys(app.device_keys()).await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(device.rotate().await.is_err());
    assert!(app.rotate().await.unwrap());
    w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let result = device.receive(None).await;
    assert!(device.state.receive.keys[&1].registered, "{result:?}");
    assert!(
        !device.state.receive.keys[&2].pending.is_empty(),
        "{result:?}"
    );
    // The next rotation sends it.
    assert!(device.rotate().await.unwrap());
    assert!(device.state.receive.keys[&2].registered);
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
}

#[tokio::test]
async fn test_rotation_whose_number_another_device_took_waits_for_its_key() {
    // A device's rotation never reached the service, and another device registered keys 1 and
    // 2 since. The refusal names key 2, so the device keeps its own key 1 for what may be
    // sealed to it, until the feed shows that number 1 is the other device's: it reads no
    // further then, and what was sealed to the other key 1 is read after the sync.
    let w = World::new();
    let mut device = w.join("wallet").await;
    device.set_multi_device(true).await.unwrap();
    let backup = device.backup().await.unwrap();
    let mut other = restore_elsewhere(&w, &backup).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(device.rotate().await.is_err());
    other.receive(None).await.unwrap();
    let (note, _) = w.note(device.app_id(), "to the other device's key 1");
    assert!(other.rotate().await.unwrap());
    assert!(!device.rotate().await.unwrap());
    let report = device.receive(None).await.unwrap();
    assert!(report.stopped && report.cursor.seq < note, "{report:?}");
    device.take_device_keys(other.device_keys()).await.unwrap();
    let events = read_to_the_end(&mut device).await;
    assert!(received(&events, note), "{events:?}");
    assert_eq!(device.receive_key_numbers(), [2]);
}

#[tokio::test]
async fn test_restore_whose_current_key_a_device_shared_is_not_clean() {
    // The device sync brings the current key before the first read: it isn't the backup's, and
    // the app may lack one between the two.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    assert!(app.rotate().await.unwrap());
    let mut device = restore_elsewhere(&w, &backup).await;
    device.refresh_identity().await.unwrap();
    device.take_device_keys(app.device_keys()).await.unwrap();
    device.receive(None).await.unwrap();
    assert_eq!(device.restore_held_cursor(), Some(HeldCursor::Unknown));
}

#[tokio::test]
async fn test_pause_not_set_by_a_held_key_registered_since_its_sync() {
    // A device shares key 2 before its registration is answered, and again after it: the
    // second sync tells that key 2 covers the registration of key 1.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    let mut device = restore_elsewhere(&w, &backup).await;
    device.refresh_identity().await.unwrap();
    // Number 1 is taken, so the second registration is the one that is lost.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(device.receive(None).await.is_err());
    app.take_device_keys(device.device_keys()).await.unwrap();
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    app.receive(None).await.unwrap();
    device.receive(None).await.unwrap();
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    app.take_device_keys(device.device_keys()).await.unwrap();
    assert_eq!(app.pause(), None);
    assert!(!app.receive(None).await.unwrap().stopped);
}

#[tokio::test]
async fn test_pause_check_is_not_made_after_a_kept_batch_is_marked_as_sent() {
    // The service answers each look before a kept batch with no record of the app: the batch
    // is marked as sent and goes, with no later look that could stop it then.
    let w = World::new();
    let me = left_behind(&w).await;
    let transport = w.dispatch.transport();
    let mut loaded = load_through(&w, me, Arc::clone(&transport)).await;
    // The call's own look, and the one before the mark.
    for _ in 0..2 {
        w.dispatch.fail_next(Fault::Error {
            path: "directory".into(),
            code: ErrorCode::NotCurrent,
            current: json!(null),
        });
    }
    loaded
        .put_record(&target(), &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(requests(&transport, "GET", "directory"), 2);
    assert_eq!(loaded.pause(), None);
}

#[tokio::test]
async fn test_pause_before_evidence_goes_to_the_next_service() {
    // The app stopped before its upload in a move, and another copy took over before the
    // freeze: the look at the old service comes before the upload. Once the old service
    // doesn't answer it, the upload goes on, and the entry at the next one shows it.
    for answers in [true, false] {
        let w = World::new();
        let router = Router::of(&w);
        let app = providers::join(&w, &router).await;
        let me = app.app_id();
        let cert = app.cert().clone();
        drop(app);
        other_copy_registers(&w.dispatch, &cert, 1);
        let n_key = providers::next_key();
        w.dispatch
            .freeze(&providers::freeze_for(&w, &n_key, 2))
            .unwrap();
        let next = w.dispatch.import_into(n_key.to_bytes());
        router.add(NEXT, &next);
        let mut app = load_at(&w, &router, me).await;
        if !answers {
            w.dispatch.fail_next(Fault::Unreachable {
                path: "directory".into(),
                after: 0,
            });
        }
        let _ = app.receive(None).await;
        assert_eq!(app.pause().is_some(), answers);
        assert_eq!(next.uploads().is_empty(), answers, "answers {answers}");
    }
}

#[tokio::test]
async fn test_pause_not_kept_as_a_notice_by_a_restore_in_place() {
    // The host never acknowledged the pause's notice: the restore in place meets the
    // registration again and tells it, once.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    other_copy_registers(&w.dispatch, &app.cert().clone(), 1);
    assert!(app.receive(None).await.unwrap().stopped);
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert!(elsewhere(&restored.unacknowledged_events().await.unwrap()).is_empty());
    restored.receive(None).await.unwrap();
    let events = restored.unacknowledged_events().await.unwrap();
    assert!(
        matches!(elsewhere(&events)[..], [(1, Some(_))]),
        "{events:?}"
    );
}

#[tokio::test]
async fn test_device_sync_refuses_a_record_of_another_key() {
    // A shared key goes with the record that carries it: one with another key's record
    // changes nothing.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    for n in [1, 2] {
        let mut keys = app.device_keys();
        let own = &mut keys.receive_keys[0];
        own.key = ReceiveKey::generate(1).unwrap();
        own.record = other_key(&app, n).signed().clone();
        let refused = app.take_device_keys(keys).await;
        assert!(
            matches!(refused, Err(AppError::InvalidData(_))),
            "{refused:?}"
        );
        assert_eq!(app.receive_key_numbers(), vec![0]);
    }
}

#[tokio::test]
async fn test_pause_not_set_by_a_conflict_that_names_an_earlier_key() {
    // A service that went back to an earlier state names a key from before the app's own
    // newest: this copy is the one that took over.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        assert!(app.rotate().await.unwrap());
    }
    let conflict = |app: &App, n: u64| Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "receive_key": other_key(app, n).signed() }),
    };
    w.dispatch.fail_next(conflict(&app, 1));
    assert!(!app.rotate().await.unwrap());
    assert_eq!(app.pause(), None);
    // One above it is the sign.
    w.dispatch.fail_next(conflict(&app, 3));
    assert_paused(app.rotate().await);
    assert_eq!(app.pause().map(|pause| pause.n), Some(3));
}

#[tokio::test]
async fn test_pause_at_a_move_on_a_conflict_over_a_registered_key() {
    // The entry at the next service showed the app's own key, and another copy registered
    // above it before the re-registration got there.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = providers::join(&w, &router).await;
    let n_key = providers::next_key();
    w.dispatch
        .freeze(&providers::freeze_for(&w, &n_key, 2))
        .unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(NEXT, &next);
    app.receive(None).await.unwrap();
    let inbox = Inbox::new(NEXT, n_key.verifying_key().to_bytes());
    providers::publish_at(&w, &next, inbox, 2, None);
    next.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "receive_key": other_key(&app, 1).signed() }),
    });
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
}

#[tokio::test]
async fn test_pause_not_hidden_by_a_device_sync_from_before_a_provider_loss() {
    // Another device's keys, registered at the lost service, come after the loss, shared
    // before it or once that device followed it: they say nothing of the next service, where
    // another copy registered above this device's key.
    for followed in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = providers::join(&w, &router).await;
        app.set_multi_device(true).await.unwrap();
        let backup = app.backup().await.unwrap();
        let mut device = restore_through_router(&w, &router, &backup).await;
        device.receive(None).await.unwrap();
        for _ in 0..3 {
            w.clock.advance_ms(1_000);
            assert!(device.rotate().await.unwrap());
        }
        let mut late = device.device_keys();
        let next = declare_loss(&w, &router);
        if followed {
            next.fail_next(Fault::Unreachable {
                path: "ops".into(),
                after: 0,
            });
            device.refresh_identity().await.unwrap();
            assert!(device.receive(None).await.is_err());
            late = device.device_keys();
        }
        app.refresh_identity().await.unwrap();
        app.receive(None).await.unwrap();
        assert_eq!(app.receive_key_numbers().last(), Some(&1));
        other_copy_registers(&next, &app.cert().clone(), 2);
        assert!(app.receive(None).await.unwrap().stopped);
        assert_eq!(app.pause(), None);
        assert_paused(app.take_device_keys(late).await);
        assert_eq!(app.pause().map(|pause| pause.n), Some(2));
        // Told by the pause alone.
        assert_eq!(elsewhere(&app.take_events()).len(), 1);
    }
}

#[tokio::test]
async fn test_pause_not_hidden_by_a_shared_key_no_service_registered() {
    // A device shares the key it made before its registration got anywhere, and another copy
    // registered that number: the shared key says nothing of the one registered.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut device = restore_elsewhere(&w, &backup).await;
    device.receive(None).await.unwrap();
    app.take_device_keys(device.device_keys()).await.unwrap();
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    assert!(app.rotate().await.is_err());
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    other_copy_registers(&w.dispatch, &app.cert().clone(), 2);
    assert!(device.receive(None).await.unwrap().stopped);
    assert_eq!(device.pause(), None);
    assert_paused(device.take_device_keys(app.device_keys()).await);
    assert_eq!(device.pause().map(|pause| pause.n), Some(2));
}
