//! After a load, the first change of the app's record reads the record the Dispatch holds
//! and builds on the later of it and the one held (Dispatch spec 4.2, "The base after a
//! load").

use super::*;
use crate::app::RecordBaseCause;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{AppCert, AppRecord};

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
    let told = base_unread_told(&mut app).await;
    app.build_on_held_record(told).await.unwrap();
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
    // Nor is it held as an unsigned edit.
    assert!(!app.protocol_record(PROTO).await.unwrap().pending);
    assert!(app.held_record_edit(PROTO).await.unwrap().is_none());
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
    let mut app = joined(&w, &store).await;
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
    // the load is read, a signing that skipped the read is refused, also after a read that
    // had no work on the record and so read no base.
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
    // A read with no work on the record leaves the base unread: still refused.
    app.receive(None).await.unwrap();
    let body = crate::app::next_body::NextBody::held(&app.state).unwrap();
    assert!(app.sign_record_at(body, &expiries, updated_at + 1).is_err());
    app.read_base_after_load().await.unwrap();
    let body = crate::app::next_body::NextBody::held(&app.state).unwrap();
    assert!(app.sign_record_at(body, &expiries, updated_at + 2).is_ok());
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
async fn test_own_record_load_kept_record_meeting_another_of_the_same_time_is_held_aside() {
    // A record kept before the load meets, after it, a different record of the same time at
    // the Dispatch, which another device delivered and the kept one wasn't built over. The
    // kept record is dropped, its change held aside for its owner; the Dispatch's record is
    // the base, and nothing is signed over it.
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
    assert_eq!(w.held(id).as_ref(), Some(theirs.signed()));
    assert_eq!(app.record(), theirs.signed());
    assert_eq!(app.state.pending_record, None);
    let held = app.held_record_edit(PROTO).await.unwrap().unwrap();
    assert_eq!(held.member, member(json!({ "a": 2 })));
}

/// The record the Dispatch holds for `id`, verified.
fn at_dispatch(w: &World, id: [u8; 16]) -> AppRecord {
    AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap()
}

/// Another device delivers a later record that `change` makes of the one the Dispatch holds.
fn other_device_changes(
    w: &World,
    id: [u8; 16],
    change: impl FnOnce(&mut pubky_dispatch_core::records::AppRecordBody),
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

/// A change of `PROTO` the app signs and keeps, its delivery failing.
async fn keep_a_change(w: &World, app: &mut App, value: i64) {
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.set_protocol_member(PROTO, member(json!({ "a": value })), None)
        .await
        .unwrap_err();
    assert!(app.state.pending_record.is_some());
}

fn base_causes(events: &[AppEvent]) -> Vec<RecordBaseCause> {
    events
        .iter()
        .filter_map(|event| match event {
            AppEvent::RecordBaseUnread { cause, .. } => Some(*cause),
            _ => None,
        })
        .collect()
}

fn member_changes(events: &[AppEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            AppEvent::MemberChanged { protocol, .. } => Some(protocol.clone()),
            _ => None,
        })
        .collect()
}

/// A certificate of the app's App ID with its signing key and another bundle key: no
/// renewal of the one it presents.
fn other_keys_cert(w: &World) -> pubky_dispatch_core::records::AppCert {
    let spec = crate::app::tests::sample_app(&["sample-a"]);
    let issued = w.clock.now_ms();
    let body = pubky_dispatch_core::records::AppCertBody::new(
        w.alice.public(),
        app_keys("wallet").signing_public(),
        app_keys("other").bundle_public(),
        spec.scopes.clone(),
        &spec.permissions,
        issued,
        issued + 30 * pubky_dispatch_core::records::DAY_MS,
    );
    pubky_dispatch_core::records::AppCert::issue(&w.alice, body).unwrap()
}

#[tokio::test]
async fn test_own_record_load_drops_a_kept_record_the_dispatch_went_past_and_holds_its_change() {
    // A change of `sample` is kept, not delivered; another device then withdraws `tasks`.
    // After the load the kept record is dropped, its change of `sample` held aside for its
    // owner: the next change builds on the withdrawal, and `tasks` stays withdrawn.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    keep_a_change(&w, &mut app, 2).await;
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols.remove(TASKS);
    });
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await
        .unwrap();
    let record = at_dispatch(&w, id);
    assert_eq!(record.body().protocol(TASKS), None);
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({ "a": 3 })).as_ref()
    );
    assert_eq!(app.state.pending_record, None);
    let held = app.held_record_edit(PROTO).await.unwrap().unwrap();
    assert_eq!(held.member, member(json!({ "a": 2 })));
}

#[tokio::test]
async fn test_own_record_load_over_a_record_under_another_certificate_holds_the_change() {
    // After the load the Dispatch shows a record under a certificate of the App ID with
    // other keys: the answer is classified as after a restore, the cause told, and the
    // change refused; nothing is sent.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    w.clock.advance_ms(1_000);
    let other = other_keys_cert(&w);
    let body = pubky_dispatch_core::records::AppRecordBody::new(&other, vec![], w.clock.now_ms());
    let shown = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(shown.signed().clone());
    let mut app = loaded(&w, &store, id).await;
    let puts = w.app_puts();
    let refused = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(_)))),
        "{refused:?}"
    );
    assert_eq!(w.app_puts(), puts);
    let told = app.unacknowledged_events().await.unwrap();
    assert_eq!(base_causes(&told), [RecordBaseCause::OtherCertificate]);
    assert!(!app.record_waits_for_renewal());
}

/// The signer renews `cert` with `scopes`: the renewal is put at the Dispatch, and no document
/// lists it yet.
fn renew(w: &World, cert: &AppCert, scopes: &[&str]) -> AppCert {
    w.clock.advance_ms(1_000);
    let renewed = cert_for(&w.alice, &app_keys("wallet"), w.clock.now_ms(), scopes);
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: cert.app_id(),
            cert: renewed.signed().clone(),
        }])
        .unwrap();
    renewed
}

/// An app just loaded, whose own document lists a renewal with a scope no protocol takes, and
/// another device's record is under it; with that renewal.
async fn under_a_refused_renewal(w: &World, store: &Arc<MemoryStore>) -> (App, AppCert) {
    let app = joined(w, store).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
    let renewed = renew(w, &old, &["sample-a", "news"]);
    list_renewal(w, id, &old, &renewed);
    w.clock.advance_ms(1_000);
    let body = pubky_dispatch_core::records::AppRecordBody::new(&renewed, vec![], w.clock.now_ms());
    let theirs = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: theirs.signed().clone(),
            },
        )
        .unwrap();
    (loaded(w, store, id).await, renewed)
}

/// A change of the app's record, held for now.
async fn assert_change_held(app: &mut App) {
    let held = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(&held, Err(AppError::Refused(Refusal::NotNow(_)))),
        "{held:?}"
    );
}

#[tokio::test]
async fn test_own_record_load_under_a_refused_renewal_holds_the_change() {
    // After the load the cause is told, and the change refused.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let (mut app, renewed) = under_a_refused_renewal(&w, &store).await;
    assert_change_held(&mut app).await;
    assert_ne!(app.cert().hash(), renewed.hash());
    let told = app.unacknowledged_events().await.unwrap();
    assert_eq!(base_causes(&told), [RecordBaseCause::CertificateRefused]);
}

#[tokio::test]
async fn test_own_record_under_a_refused_renewal_waits_until_another_is_taken() {
    // The record waits for a renewal the app runs with. Once that is taken, with the document
    // or by the first read after another load, a change waits only for the next read.
    for loaded_again in [false, true] {
        let w = World::new();
        let store = Arc::new(MemoryStore::new());
        let (mut app, refused) = under_a_refused_renewal(&w, &store).await;
        let id = app.app_id();
        assert_change_held(&mut app).await;
        assert!(app.record_waits_for_renewal());
        let next = renew(&w, &refused, &["sample-a"]);
        app.receive(None).await.unwrap();
        assert!(app.record_waits_for_renewal(), "kept, not listed yet");
        list_renewal(&w, id, &refused, &next);
        if loaded_again {
            drop(app);
            app = loaded(&w, &store, id).await;
            app.receive(None).await.unwrap();
        } else {
            app.refresh_identity().await.unwrap();
        }
        assert_eq!(app.cert().hash(), next.hash(), "{loaded_again}");
        assert!(!app.record_waits_for_renewal(), "{loaded_again}");
        assert_change_held(&mut app).await;
        app.receive(None).await.unwrap();
        assert!(!app.record_waits_for_renewal());
        app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_own_record_waits_for_a_renewal_while_the_listed_one_is_refused() {
    // The own document lists a renewal the app refused, with no record under it: the app's
    // record waits until the app takes a renewal it runs with.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    assert!(!app.record_waits_for_renewal());

    let mut listed = app.cert().clone();
    for (scopes, waits) in [
        (&["sample-a", "news"][..], true),
        (&["sample-a"][..], false),
    ] {
        w.clock.advance_ms(1_000);
        let renewed = cert_for(&w.alice, &app_keys("wallet"), w.clock.now_ms(), scopes);
        w.dispatch
            .signer_batch(vec![OpKind::CertPut {
                target_app_id: id,
                cert: renewed.signed().clone(),
            }])
            .unwrap();
        list_renewal(&w, id, &listed, &renewed);
        app.receive(None).await.unwrap();
        assert_eq!(app.record_waits_for_renewal(), waits);
        let changed = app
            .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await;
        if waits {
            assert!(
                matches!(&changed, Err(AppError::Refused(Refusal::NotNow(_)))),
                "{changed:?}"
            );
        } else {
            changed.unwrap();
        }
        listed = renewed;
    }
}

#[tokio::test]
async fn test_own_record_load_takes_no_kept_renewal_before_the_base_is_read() {
    // The app keeps a renewal its own document doesn't list yet; after the load the
    // document lists it. Taking that document before the base is read takes no renewal and
    // signs nothing; the first read reads the base, then takes it.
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
    assert_eq!(app.kept_renewal().map(|r| r.hash()), Some(renewed.hash()));
    drop(app);
    list_renewal(&w, id, &old, &renewed);
    let mut app = loaded(&w, &store, id).await;
    let puts = w.app_puts();
    app.refresh_identity().await.unwrap();
    assert_eq!(app.cert().hash(), old.hash());
    assert_eq!(w.app_puts(), puts);
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
}

#[tokio::test]
async fn test_own_record_load_conflict_before_the_base_is_read_keeps_the_kept_record() {
    // A kept record meets a later one at the Dispatch before the base after the load is
    // read: nothing is built or dropped on its conflict, the error is returned and the batch
    // stays as it is. The first change reads the base: the kept record, which the later one
    // wasn't built over, is dropped and its change held aside.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut app = joined(&w, &store).await;
    let id = app.app_id();
    keep_a_change(&w, &mut app, 2).await;
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(TASKS.into(), member(json!({ "t": 2 })).unwrap());
    });
    let mut app = loaded(&w, &store, id).await;
    let kept = app.state.pending_record.clone();
    let puts = w.app_puts();
    let conflict = app.deliver_pending_record().await;
    assert!(
        matches!(&conflict, Err(error) if error.code() == Some(ErrorCode::Conflict)),
        "{conflict:?}"
    );
    assert_eq!(app.state.pending_record, kept);
    assert_eq!(w.app_puts(), puts);
    assert!(app.load_read_due());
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
async fn test_own_record_load_tells_a_member_change_it_took_once_at_a_read() {
    // The read after a load takes another device's change of `tasks` out of the feed's
    // order: the change builds on it at once, but `tasks` is told at a read, in order. A
    // second later change of `tasks` taken after another load, before that read, is told
    // with it: once.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(TASKS.into(), member(json!({ "t": 2 })).unwrap());
    });
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert_eq!(
        record_of(&app).body().protocol(TASKS),
        member(json!({ "t": 2 })).as_ref()
    );
    let kept = app.unacknowledged_events().await.unwrap();
    assert!(member_changes(&kept).is_empty(), "{kept:?}");
    // The run ends before a read; another device changes `tasks` again.
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols
            .insert(TASKS.into(), member(json!({ "t": 3 })).unwrap());
    });
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
        .await
        .unwrap();
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    let told = app.unacknowledged_events().await.unwrap();
    assert_eq!(member_changes(&told), [TASKS.to_string()]);
    assert_eq!(
        app.protocol_record(TASKS).await.unwrap().member,
        member(json!({ "t": 3 }))
    );
}

#[tokio::test]
async fn test_own_record_load_retirement_drops_a_member_change_owed_to_it() {
    // Another device withdrew `tasks`; the read after the load takes it and owes `tasks`
    // the change. Retiring `tasks` drops what is owed to it in the same commit: nothing is
    // told to a protocol gone.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    other_device_changes(&w, id, |body| {
        body.protocols.remove(TASKS);
    });
    let mut app = loaded(&w, &store, id).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    app.retire_protocol(TASKS).await.unwrap();
    let mut app = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        crate::app::ProtocolSet::new(vec![w.protocol.clone()]).unwrap(),
        publishing(),
        id,
    )
    .await
    .unwrap();
    // Dropped in the retirement's commit, not only left untold.
    // The row as stored, not as a read of it keeps only registered names.
    let owed: Option<crate::app::renewal::OwedMemberChanges> = app
        .reader()
        .get(crate::app::state::key::MEMBER_CHANGES_OWED)
        .await
        .unwrap();
    assert!(owed.is_none_or(|owed| !owed.names.iter().any(|name| name == TASKS)));
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    let told = app.unacknowledged_events().await.unwrap();
    assert!(member_changes(&told).is_empty(), "{told:?}");
}

#[tokio::test]
async fn test_own_record_load_first_change_fails_with_a_signed_service_error() {
    // The service answers the read with a signed error: the change fails with it, not a
    // refusal, and nothing of it is kept, signed or held unsigned.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    let held = app.record().clone();
    w.dispatch.fail_next(Fault::Error {
        path: "/directory".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    let failed = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(matches!(&failed, Err(AppError::Dispatch(_))), "{failed:?}");
    assert_eq!(app.record(), &held);
    assert!(!app.protocol_record(PROTO).await.unwrap().pending);
    assert!(app.held_record_edit(PROTO).await.unwrap().is_none());
}

#[tokio::test]
async fn test_own_record_load_publication_reads_the_base_first() {
    // An explicit publication is an operation on the record too: after a load it reads the
    // base first, so a directory that can't be reached stops it.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    directory_unreachable(&w);
    let failed = app.publish_record().await;
    assert!(matches!(&failed, Err(AppError::Transport(_))), "{failed:?}");
    app.publish_record().await.unwrap();
    assert!(!app.load_read_due());
}

#[tokio::test]
async fn test_own_record_load_settle_cut_by_a_store_failure_leaves_the_read_due() {
    // The answer's settle can't commit its cause: the change fails with the store's error,
    // the read stays due, and the next change reads again and is refused for the cause.
    let w = World::new();
    let inner = Arc::new(MemoryStore::new());
    let app = joined(&w, &inner).await;
    let id = app.app_id();
    drop(app);
    w.clock.advance_ms(1_000);
    let other = other_keys_cert(&w);
    let body = pubky_dispatch_core::records::AppRecordBody::new(&other, vec![], w.clock.now_ms());
    let shown = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(shown.signed().clone());
    let store = Arc::new(crate::store::FaultStore::new(
        Arc::clone(&inner) as Arc<dyn StateStore>,
        crate::store::Fault::None,
    ));
    let mut app = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        protocols(&w),
        publishing(),
        id,
    )
    .await
    .unwrap();
    store.fail_put_once(crate::app::state::key::RECORD_BASE.as_bytes());
    let failed = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(matches!(&failed, Err(AppError::Store(_))), "{failed:?}");
    assert!(app.load_read_due());
    let refused = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(_)))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn test_own_record_load_first_read_with_nothing_kept_reads_no_directory() {
    // A load with nothing kept and no renewal to take: its first read reads the feed only,
    // as before the base after a load was read, and a directory that can't be reached
    // doesn't stop it. The first change then reads the base.
    let w = World::new();
    let store = Arc::new(MemoryStore::new());
    let app = joined(&w, &store).await;
    let id = app.app_id();
    drop(app);
    let mut app = loaded(&w, &store, id).await;
    directory_unreachable(&w);
    w.clock.advance_ms(1_000);
    let read = app.receive(None).await;
    assert!(read.is_ok(), "{read:?}");
    assert!(app.load_read_due());
    w.clock.advance_ms(1_000);
    let failed = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(matches!(&failed, Err(AppError::Transport(_))), "{failed:?}");
}
