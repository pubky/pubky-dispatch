//! Sequences around the base after a load that turn on a kept record, a renewal or the
//! order of what protocols are told (Dispatch spec 4.2, "The base after a load"). Kept
//! self-contained.

use super::*;
use crate::app::RecordBaseCause;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{AppRecord, AppRecordBody};

const TASKS: &str = "tasks";

fn protocols(w: &World) -> crate::app::ProtocolSet {
    let tasks = crate::testing::TestProtocol::new(ProtocolSpec {
        name: TASKS.into(),
        ..ProtocolSpec::default()
    });
    crate::app::ProtocolSet::new(vec![w.protocol.clone(), Arc::new(tasks)]).unwrap()
}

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
    app.receive_known(None).await.unwrap();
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

fn at_dispatch(w: &World, id: [u8; 16]) -> AppRecord {
    AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap()
}

fn other_device_changes(
    w: &World,
    id: [u8; 16],
    change: impl FnOnce(&mut AppRecordBody),
) -> AppRecord {
    w.clock.advance_ms(1_000);
    let mut body = at_dispatch(w, id).body().clone();
    body.updated_at = w.clock.now_ms();
    change(&mut body);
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

/// A change of `PROTO` signed and kept; its delivery answers with `fault`.
async fn kept_change(w: &World, app: &mut App, value: i64, expiry: Option<u64>, fault: Fault) {
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(fault);
    let _ = app
        .set_protocol_member(PROTO, member(json!({ "a": value })), expiry)
        .await;
    assert!(app.state.pending_record.is_some());
}

fn unreachable_ops() -> Fault {
    Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    }
}

#[tokio::test]
async fn test_own_record_load_replayed_kept_record_keeps_a_later_withdrawal() {
    // The Dispatch applied the kept record A, its answer lost; another device then withdrew
    // `tasks`, later. After the load, a change keeps the withdrawal.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    kept_change(
        &w,
        &mut app,
        2,
        None,
        Fault::LoseAnswer {
            path: "/ops".into(),
        },
    )
    .await;
    assert_eq!(w.held(id).as_ref(), Some(app.record()), "A applied");
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols.remove(TASKS);
    });
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    let changed = app
        .set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await;
    assert!(changed.is_ok(), "{changed:?}");
    assert_eq!(at_dispatch(&w, id).body().protocol(TASKS), None);
}

#[tokio::test]
async fn test_own_record_load_kept_renewal_with_a_kept_change_keeps_a_later_record() {
    // A kept renewal, a kept change, and another device's later record under the
    // certificate presented; the renewal is listed after. A change after the load keeps
    // the other device's member.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: renewed.signed().clone(),
        }])
        .unwrap();
    app.receive(None).await.unwrap();
    assert!(app.kept_renewal().is_some());
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(TASKS.into(), member(json!({ "t": 2 })).unwrap());
    });
    list_renewal(&w, id, &old, &renewed);
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    let mut last = None;
    for _ in 0..3 {
        last = Some(
            app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
                .await,
        );
        if matches!(last, Some(Ok(_))) {
            break;
        }
        w.clock.advance_ms(1_000);
        let _ = app.receive(None).await;
    }
    assert!(matches!(last, Some(Ok(_))), "{last:?}");
    assert_eq!(
        at_dispatch(&w, id).body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_refused_renewal_then_an_accepted_one_lets_the_app_go_on() {
    // Another device put the record under a renewal C1 the protocols refuse; the identity
    // holder then lists an accepted renewal C2. After the load the app takes C2 and a
    // change goes.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    let c0 = app.cert().clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let c1 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a", "news"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: c1.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &c0, &c1);
    w.clock.advance_ms(1_000);
    let body = AppRecordBody::new(&c1, vec![], w.clock.now_ms());
    let theirs = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: theirs.signed().clone(),
            },
        )
        .unwrap();
    w.clock.advance_ms(1_000);
    let c2 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: c2.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &c1, &c2);
    let mut app = loaded(&w, &store, id).await;
    let mut last = None;
    for _ in 0..4 {
        w.clock.advance_ms(1_000);
        let _ = app.receive(None).await;
        last = Some(
            app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
                .await,
        );
        if matches!(last, Some(Ok(_))) {
            break;
        }
    }
    assert!(matches!(last, Some(Ok(_))), "{last:?}");
    assert_eq!(app.cert().hash(), c2.hash());
}

#[tokio::test]
async fn test_own_record_load_renewal_only_in_the_feed_with_a_kept_change_lets_the_app_go_on() {
    // A change kept under C0; the identity holder renews to C2 and lists it while the app
    // is closed. After the load the reads take C2 and a change goes.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    let c0 = app.cert().clone();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    drop(app);
    w.clock.advance_ms(1_000);
    let c2 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: c2.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &c0, &c2);
    let mut app = loaded(&w, &store, id).await;
    // The reads go on and take C2; the kept change is built anew under it and goes.
    for _ in 0..4 {
        w.clock.advance_ms(1_000);
        let read = app.receive(None).await;
        assert!(read.is_ok(), "{read:?}");
        if app.cert().hash() == c2.hash() && app.state.pending_record.is_none() {
            break;
        }
    }
    assert_eq!(app.cert().hash(), c2.hash());
    assert_eq!(app.state.pending_record, None);
    let record = at_dispatch(&w, id);
    assert_eq!(record.cert().hash(), c2.hash());
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await
        .unwrap();
    assert_eq!(
        at_dispatch(&w, id).body().protocol(PROTO),
        member(json!({ "a": 3 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_kept_member_past_its_expiry_lets_its_owner_withdraw_it() {
    // A change of `sample` with an absolute expiry is kept; another device changes `tasks`
    // later; the app reopens after the expiry. The owner withdraws its member, and that
    // goes.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    let deadline = w.clock.now_ms() + 61_000;
    kept_change(&w, &mut app, 2, Some(deadline), unreachable_ops()).await;
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(TASKS.into(), member(json!({ "t": 2 })).unwrap());
    });
    w.clock.advance_ms(120_000);
    let mut app = loaded(&w, &store, id).await;
    let mut last = None;
    for _ in 0..3 {
        last = Some(app.set_protocol_member(PROTO, None, None).await);
        if matches!(last, Some(Ok(_))) {
            break;
        }
        w.clock.advance_ms(1_000);
        let _ = app.receive(None).await;
    }
    assert!(matches!(last, Some(Ok(_))), "{last:?}");
    let record = at_dispatch(&w, id);
    assert_eq!(record.body().protocol(PROTO), None);
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_member_change_comes_after_an_earlier_message_of_its_protocol() {
    // A message to `sample` comes before another device's change of `sample`'s member in
    // the feed. After the load a change of `tasks` takes the later record; `sample` is
    // told of its member after the message.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    w.note(id, "before the change");
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(PROTO.into(), member(json!({ "a": 5 })).unwrap());
    });
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(TASKS, member(json!({ "t": 2 })), None)
        .await
        .unwrap();
    let mut events = app.take_events();
    w.clock.advance_ms(1_000);
    events.extend(app.receive_known(None).await.unwrap().events);
    let note = events
        .iter()
        .position(|e| matches!(e, AppEvent::MessageReceived { .. }));
    let changed = events
        .iter()
        .position(|e| matches!(e, AppEvent::MemberChanged { protocol, .. } if protocol == PROTO));
    assert!(note.is_some() && changed.is_some(), "{events:?}");
    assert!(note < changed, "{events:?}");
}

#[tokio::test]
async fn test_own_record_load_nameless_conflict_before_the_read_keeps_the_kept_record() {
    // Before the base after the load is read, a delivery of the kept record meets a conflict
    // naming no record: the kept record stays as it is.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(TASKS.into(), member(json!({ "t": 2 })).unwrap());
    });
    let mut app = loaded(&w, &store, id).await;
    let kept = app.state.pending_record.clone();
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    let _ = app.deliver_pending_record().await;
    assert_eq!(app.state.pending_record, kept);
}

#[tokio::test]
async fn test_own_record_load_publication_after_a_load_publishes_the_kept_record_it_delivers() {
    // A kept record the Dispatch accepts at the first publication after a load is published
    // in that call.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    let kept = app.record().clone();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    let published = app.publish_record().await;
    assert!(
        matches!(published, Ok(Publication::Published)),
        "{published:?}"
    );
    assert_eq!(w.published(id), Some(serde_json::to_vec(&kept).unwrap()));
}

#[tokio::test]
async fn test_own_record_load_kept_record_signed_later_than_a_record_it_never_saw_is_held_aside() {
    // A change of `sample` is signed later than another device's change of `tasks`, which
    // reached the Dispatch first: the kept record wasn't built over it, so after the load it
    // is dropped and held aside, whatever the times say, and `tasks` keeps the other
    // device's member.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    let before = w.clock.now_ms();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    let kept_at = AppRecord::verify(app.record(), &w.alice.public())
        .unwrap()
        .updated_at();
    drop(app);
    let mut body = at_dispatch(&w, id).body().clone();
    body.updated_at = before + 500;
    assert!(body.updated_at < kept_at);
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
    app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await
        .unwrap();
    let record = at_dispatch(&w, id);
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 3 })).as_ref()
    );
    let held = app.held_record_edit(PROTO).await.unwrap().unwrap();
    assert_eq!(held.member, member(json!({ "a": 2 })));
}

#[tokio::test]
async fn test_own_record_load_kept_record_is_compared_once_an_unread_entry_verifies() {
    // As above, but the first answer after the load shows an entry that doesn't verify, and
    // only the next one the other device's record: the kept record still isn't sent over it,
    // its change is held aside for its owner, and the other device's change is told.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    let before = w.clock.now_ms();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    let kept_at = AppRecord::verify(app.record(), &w.alice.public())
        .unwrap()
        .updated_at();
    drop(app);
    let mut body = at_dispatch(&w, id).body().clone();
    body.updated_at = before + 500;
    assert!(body.updated_at < kept_at);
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
    {
        let mut dispatch = w.dispatch.lock();
        let entry = dispatch.apps.get_mut(&id).unwrap();
        entry.shown_record = entry.receive_key.clone();
    }
    let mut app = loaded(&w, &store, id).await;
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    assert!(app.receive(None).await.is_err());
    assert_eq!(
        app.state.base_unread,
        Some(RecordBaseCause::EntryUnverified)
    );
    assert!(app.state.pending_record.is_some());
    w.dispatch.lock().apps.get_mut(&id).unwrap().shown_record = None;
    let mut events = app.receive(None).await.unwrap().events;
    events.extend(app.receive(None).await.unwrap().events);
    assert_eq!(w.held(id).as_ref(), Some(theirs.signed()));
    let changed = events.iter().filter_map(|event| match event {
        AppEvent::MemberChanged { protocol, .. } => Some(protocol.as_str()),
        _ => None,
    });
    // The kept change no longer stands either, so its owner is told too.
    assert_eq!(changed.collect::<Vec<_>>(), [PROTO, TASKS]);
    let held = app.held_record_edit(PROTO).await.unwrap().unwrap();
    assert_eq!(held.member, member(json!({ "a": 2 })));
    // Its owner makes the change again, over the other device's record.
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, held.member.clone(), None)
        .await
        .unwrap();
    let record = at_dispatch(&w, id);
    assert_eq!(record.body().protocol(PROTO), held.member.as_ref());
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_going_on_over_an_unread_entry_resolves_the_base() {
    // The read after the load goes on over the entry with the kept change. The next change
    // builds on that record, and needs no other look at the directory.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    drop(app);
    {
        let mut dispatch = w.dispatch.lock();
        let entry = dispatch.apps.get_mut(&id).unwrap();
        entry.shown_record = entry.receive_key.clone();
    }
    let mut app = loaded(&w, &store, id).await;
    app.receive(None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    w.clock.advance_ms(1_000);
    app.set_protocol_member(TASKS, member(json!({ "t": 2 })), None)
        .await
        .unwrap();
    let record = at_dispatch(&w, id);
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
    assert_eq!(
        record.body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
}

#[tokio::test]
async fn test_own_record_load_kept_record_waits_while_a_certificate_never_taken_is_listed() {
    // A change kept under C0; the own document then lists a certificate C1 the app never
    // gets. The kept record waits, it isn't sent and refused; the reads go on.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    let c0 = app.cert().clone();
    kept_change(&w, &mut app, 2, None, unreachable_ops()).await;
    let kept = app.state.pending_record.clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let c1 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    list_renewal(&w, id, &c0, &c1);
    let mut app = loaded(&w, &store, id).await;
    let applied = w.dispatch.applied().len();
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        let read = app.receive(None).await;
        assert!(read.is_ok(), "{read:?}");
    }
    assert_eq!(app.state.pending_record, kept);
    assert_eq!(w.dispatch.applied().len(), applied);
    assert_eq!(app.cert().hash(), c0.hash());
}

#[tokio::test]
async fn test_own_record_load_kept_record_dropped_keeps_a_later_accepts_edit_held_aside() {
    // A record changing the accepted kinds is kept, its delivery lost; a later change of
    // them stays unsigned and the load holds it aside. Another device's record is later
    // than the accepted one: the kept record is dropped, and the later edit held aside
    // stays, not the kept record's older one.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let protocol = Arc::new(Narrowing::default());
    *protocol.only.lock().unwrap() = Some(vec!["sample.notice".into()]);
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        protocol.clone(),
        publishing(),
        request,
    )
    .await
    .unwrap();
    let id = app.app_id();
    *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(unreachable_ops());
    let _ = app.update_accepts().await;
    assert!(app.state.pending_record.is_some());
    let later: Vec<String> = vec!["sample.note".into(), "sample.notice".into()];
    *protocol.only.lock().unwrap() = Some(later.clone());
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    app.update_accepts().await.unwrap_err();
    drop(app);
    other_device_changes(&w, id, |_| {});
    let mut app = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        protocol.clone(),
        publishing(),
        id,
    )
    .await
    .unwrap();
    assert_eq!(app.held_accepts().await.unwrap(), Some(later.clone()));
    w.clock.advance_ms(1_000);
    app.publish_record().await.unwrap();
    assert_eq!(app.state.pending_record, None);
    assert_eq!(app.held_accepts().await.unwrap(), Some(later));
}

#[tokio::test]
async fn test_own_record_load_member_change_comes_before_a_later_message_while_a_newer_record_waits()
 {
    // Another device changes `sample`'s member between two messages to `sample`, and a
    // renewal whose `cert.put` hasn't come is listed. After the load a change of `tasks`
    // takes that record and signs one over it, which waits for the renewal. The read tells
    // `sample` of its member at the item that delivered the record: after the first message
    // and before the second.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    let c0 = app.cert().clone();
    drop(app);
    w.note(id, "before the change");
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(PROTO.into(), member(json!({ "a": 5 })).unwrap());
    });
    w.note(id, "after the change");
    w.clock.advance_ms(1_000);
    let c1 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    list_renewal(&w, id, &c0, &c1);
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    let _ = app
        .set_protocol_member(TASKS, member(json!({ "t": 2 })), None)
        .await;
    assert!(app.state.pending_record.is_some());
    let mut events = app.take_events();
    w.clock.advance_ms(1_000);
    events.extend(app.receive_known(None).await.unwrap().events);
    assert!(app.state.pending_record.is_some());
    let notes: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e, AppEvent::MessageReceived { .. }))
        .map(|(at, _)| at)
        .collect();
    let changed = events
        .iter()
        .position(|e| matches!(e, AppEvent::MemberChanged { protocol, .. } if protocol == PROTO));
    assert_eq!(notes.len(), 2, "{events:?}");
    let changed = changed.unwrap_or_else(|| panic!("{events:?}"));
    assert!(notes[0] < changed && changed < notes[1], "{events:?}");
}

#[tokio::test]
async fn test_own_record_load_refused_renewal_kept_from_an_earlier_run_then_an_accepted_one_taken_by_reads()
 {
    // A run read the record under a renewal C1 the protocols refuse, and kept that cause.
    // While the app is closed the identity holder lists an accepted renewal C2. After the
    // load the reads alone take C2, the way out the cause names.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    let c0 = app.cert().clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let c1 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a", "news"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: c1.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &c0, &c1);
    w.clock.advance_ms(1_000);
    let body = AppRecordBody::new(&c1, vec![], w.clock.now_ms());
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
    app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await
        .unwrap_err();
    assert_eq!(
        app.state.base_unread,
        Some(RecordBaseCause::CertificateRefused)
    );
    drop(app);
    w.clock.advance_ms(1_000);
    let c2 = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: c2.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &c1, &c2);
    let mut app = loaded(&w, &store, id).await;
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        let read = app.receive(None).await;
        assert!(read.is_ok(), "{read:?}");
    }
    assert_eq!(app.cert().hash(), c2.hash());
    assert_eq!(app.state.base_unread, None);
}
