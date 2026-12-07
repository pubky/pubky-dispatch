//! After a load, the first change of the app's record reads the record the Dispatch holds
//! and builds on the later of it and the one held (Dispatch spec 4.2, "The base after a
//! load").

use super::*;
use crate::app::RecordBaseCause;
use pubky_dispatch_core::records::AppRecord;

const TASKS: &str = "tasks";

fn protocols(w: &World) -> crate::app::ProtocolSet {
    let tasks = crate::testing::TestProtocol::new(ProtocolSpec {
        name: TASKS.into(),
        ..ProtocolSpec::default()
    });
    crate::app::ProtocolSet::new(vec![w.protocol.clone(), Arc::new(tasks)]).unwrap()
}

/// An app of two protocols on `store`, with a member of each, delivered and read.
async fn joined(w: &World, store: &Arc<MemoryStore>) -> App {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(Arc::clone(store) as Arc<dyn StateStore>),
        protocols(w),
        publishing(),
        request,
    )
    .await
    .unwrap();
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    app.set_protocol_member(TASKS, member(json!({ "t": 1 })), None)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    app
}

async fn loaded(w: &World, store: &Arc<MemoryStore>, id: [u8; 16]) -> App {
    App::load(
        w.env_on(Arc::clone(store) as Arc<dyn StateStore>),
        protocols(w),
        publishing(),
        id,
    )
    .await
    .unwrap()
}

/// Another device of the app delivers a later record with its own member of `tasks`.
fn other_device_delivers(w: &World, id: [u8; 16], tasks: serde_json::Value) -> AppRecord {
    w.clock.advance_ms(1_000);
    let held = AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap();
    let mut body = held.body().clone();
    body.updated_at = w.clock.now_ms();
    body.protocols.insert(TASKS.into(), member(tasks).unwrap());
    let later = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: later.signed().clone(),
            },
        )
        .unwrap();
    later
}

/// The app's entry at the Dispatch shows a receive key record that doesn't verify with
/// the record's certificate, so the whole entry doesn't (Dispatch spec 8.1).
fn unverifiable_entry(w: &World, id: [u8; 16]) {
    let record = w.held(id);
    w.dispatch.lock().apps.get_mut(&id).unwrap().receive_key = record;
}

fn directory_unreachable(w: &World) {
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
}

#[tokio::test]
async fn test_own_record_load_builds_the_first_change_on_the_later_record_at_the_dispatch() {
    // Another device of the app delivered a later record while this one was closed. The
    // first change after the load is built on that record: the other device's member of
    // `tasks` stays, and the change goes.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let later = other_device_delivers(&w, id, json!({ "t": 2 }));
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    let record = record_of(&app);
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
    assert!(record.updated_at() > later.updated_at());
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_load_with_an_entry_that_does_not_verify_waits_for_the_go_ahead() {
    // After the load the app's entry at the Dispatch doesn't verify: the first change is
    // refused and the cause told, as after a restore, until the user goes on from the
    // record held.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let mut app = loaded(&w, &store, id).await;
    let puts = w.app_puts();
    let refused = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(how))) if how.contains("build_on_held_record")),
        "{refused:?}"
    );
    assert_eq!(w.app_puts(), puts);
    let told: Vec<_> = app
        .unacknowledged_events()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            AppEvent::RecordBaseUnread { cause, .. } => Some(cause),
            _ => None,
        })
        .collect();
    assert_eq!(told, [RecordBaseCause::EntryUnverified]);
    app.build_on_held_record().await.unwrap();
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert_eq!(w.app_puts(), puts + 1);
}

#[tokio::test]
async fn test_own_record_load_first_change_fails_with_the_read_error_when_the_dispatch_is_unreachable()
 {
    // The read before the first change after a load can't reach the Dispatch: the change
    // fails with that error, not a refusal, and nothing of it is kept or signed. Made again
    // once the Dispatch answers, it goes.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    let held = app.record().clone();
    let puts = w.app_puts();
    directory_unreachable(&w);
    let failed = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(matches!(&failed, Err(AppError::Transport(_))), "{failed:?}");
    assert_eq!(app.record(), &held);
    assert_eq!(app.state.pending_record, None);
    assert_eq!(w.app_puts(), puts);
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(
        record_of(&app).body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_with_no_entry_at_the_dispatch_builds_on_the_record_held() {
    // The Dispatch's directory shows no entry of the app: the record held is the base, and
    // the first change after the load goes.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    w.dispatch.lock().kept_app_ids.push(id);
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    w.dispatch.lock().kept_app_ids.retain(|kept| kept != &id);
    let record = record_of(&app);
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 1 })).as_ref()
    );
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_load_reads_the_base_once_for_two_changes() {
    // The base after a load is read once: the second change of the run makes no directory
    // read, so a directory that can't be reached doesn't stop it.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    directory_unreachable(&w);
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await
        .unwrap();
    assert_eq!(
        record_of(&app).body().protocol(PROTO),
        member(json!({ "a": 3 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_that_resumes_a_restores_first_read_keeps_the_restores_rule() {
    // A restore, then a load before its first read: the restore's own rule holds. The
    // change is refused until a read, and makes no directory read of its own.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    let backup = app.backup().await.unwrap();
    drop(app);
    let restored_store = Arc::new(MemoryStore::new());
    let restored = App::restore(
        w.env_on(Arc::clone(&restored_store) as Arc<dyn StateStore>),
        protocols(&w),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    drop(restored);
    let mut app = loaded(&w, &restored_store, id).await;
    directory_unreachable(&w);
    let refused = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(how))) if how.contains("since the restore")),
        "{refused:?}"
    );
}

#[tokio::test]
async fn test_own_record_load_signing_before_the_read_is_refused() {
    // Every path that signs a record of the app passes the same gate: before the base after
    // the load is read, a signing that skipped the read is refused.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    let body = crate::app::next_body::NextBody::held(&app.state).unwrap();
    let expiries = app.record_expiries().await.unwrap();
    let updated_at = w.clock.now_ms() + 1;
    let refused = app.sign_record_at(body, &expiries, updated_at);
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(how))) if how.contains("since the load")),
        "{refused:?}"
    );
    app.receive(None).await.unwrap();
    let body = crate::app::next_body::NextBody::held(&app.state).unwrap();
    assert!(app.sign_record_at(body, &expiries, updated_at + 1).is_ok());
}

#[tokio::test]
async fn test_own_record_load_retirement_builds_on_the_later_record_at_the_dispatch() {
    // Retiring a protocol after a load reads the base first, as any change of the record,
    // and builds on the later record another device delivered: nothing of the copy held
    // goes over it.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    // A protocol retires once its published member is gone.
    w.clock.advance_ms(1_000);
    app.set_protocol_member(TASKS, None, None).await.unwrap();
    drop(app);
    w.clock.advance_ms(1_000);
    let held = AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap();
    assert_eq!(held.body().protocol(TASKS), None);
    let mut body = held.body().clone();
    body.updated_at = w.clock.now_ms();
    body.protocols
        .insert(PROTO.into(), member(json!({ "a": 7 })).unwrap());
    let later = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: later.signed().clone(),
            },
        )
        .unwrap();
    // The retirement reads the base first: a directory that can't be reached fails it.
    let app = loaded(&w, &store, id).await;
    directory_unreachable(&w);
    let failed = app.retire_protocol(TASKS).await;
    assert!(matches!(&failed, Err(AppError::Transport(_))), "{failed:?}");
    let app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.retire_protocol(TASKS).await.unwrap();
    // Nothing of the copy held went over the later record.
    assert_eq!(w.held(id).as_ref(), Some(later.signed()));
}

#[tokio::test]
async fn test_own_record_load_conflict_on_a_kept_record_builds_on_the_record_it_names() {
    // A record kept for delivery before the load meets, at its delivery after the load, a
    // different record of the same time at the Dispatch (`409 conflict`). The conflict names
    // the Dispatch's record, so the base is read: the record built again goes, on it.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap_err();
    let kept = record_of(&app);
    assert!(app.state.pending_record.is_some());
    drop(app);
    let held = AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap();
    let mut body = held.body().clone();
    body.updated_at = kept.updated_at();
    body.protocols
        .insert(TASKS.into(), member(json!({ "t": 2 })).unwrap());
    let theirs = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: theirs.signed().clone(),
            },
        )
        .unwrap();
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.publish_record().await.unwrap();
    let record = AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap();
    assert!(record.updated_at() > theirs.updated_at());
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
}
