//! After a restore, a read that can't take the record the Dispatch holds as the base leaves
//! it unread: nothing is built on the record held until a read takes one, or, for an entry
//! that doesn't verify, the user goes on from the record held (Dispatch spec 4.2).

use super::*;
use crate::app::state::{BaseEntry, key};
use crate::app::{EventId, RecordBaseCause};
use crate::error::StoreError;
use pubky_dispatch_core::records::AppCert;

fn not_now(result: Result<impl std::fmt::Debug, AppError>, part: &str) {
    match result {
        Err(AppError::Refused(Refusal::NotNow(how))) if how.contains(part) => {}
        other => panic!("not a refusal for now naming `{part}`: {other:?}"),
    }
}

fn usage(result: Result<impl std::fmt::Debug, AppError>) {
    assert!(
        matches!(result, Err(AppError::Refused(Refusal::Usage(_)))),
        "{result:?}"
    );
}

async fn told(app: &mut App) -> Vec<RecordBaseCause> {
    app.unacknowledged_events()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            AppEvent::RecordBaseUnread { cause, .. } => Some(cause),
            _ => None,
        })
        .collect()
}

/// The causes of the `RecordBaseUnread` events handed to the host since the last call.
fn handed(app: &mut App) -> Vec<RecordBaseCause> {
    causes(app.take_events())
}

/// The causes of the `RecordBaseUnread` events among `events`.
fn causes(events: Vec<AppEvent>) -> Vec<RecordBaseCause> {
    events
        .into_iter()
        .filter_map(|e| match e {
            AppEvent::RecordBaseUnread { cause, .. } => Some(cause),
            _ => None,
        })
        .collect()
}

/// A publishing app with a member, read, and a backup of it.
async fn backed_up(w: &World) -> (App, crate::app::AppBackup) {
    let mut app = w.join_publishing("wallet").await;
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    (app, backup)
}

/// The Dispatch's directory shows, in the entry of `id`, a receive key record that doesn't
/// verify with the record's certificate, so the whole entry doesn't (Dispatch spec 8.1).
fn unverifiable_entry(w: &World, id: [u8; 16]) {
    let record = w.held(id);
    w.dispatch.lock().apps.get_mut(&id).unwrap().shown_key = record;
}

/// As [`unverifiable_entry`], with another record: another entry that doesn't verify.
fn other_unverifiable_entry(w: &World, id: [u8; 16]) {
    let other = record_under(&other_keys_cert(w, &["sample-a"]));
    w.dispatch.lock().apps.get_mut(&id).unwrap().shown_key = Some(other.signed().clone());
}

/// The entry of `id` shows the key the Dispatch holds again.
fn verifiable_entry(w: &World, id: [u8; 16]) {
    w.dispatch.lock().apps.get_mut(&id).unwrap().shown_key = None;
}

/// What the store holds of the base left unread: `rbase` and `rbasee`.
async fn stored_base(app: &App) -> (Option<RecordBaseCause>, Option<BaseEntry>) {
    let reader = app.reader();
    (
        reader.get(key::RECORD_BASE).await.unwrap(),
        reader.get(key::RECORD_BASE_ENTRY).await.unwrap(),
    )
}

#[tokio::test]
async fn test_own_record_restore_over_an_entry_that_does_not_verify_leaves_the_base_unread() {
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let puts = w.app_puts();
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    // No key was read: whether the restored one is current isn't known.
    assert!(!restored.state.restore.as_ref().unwrap().key_current);
    let change = member(json!({ "a": 2 }));
    not_now(
        restored
            .set_protocol_member(PROTO, change.clone(), None)
            .await,
        "build_on_held_record",
    );
    not_now(restored.publish_record().await, "build_on_held_record");
    // The point every `app.put` leaves through refuses too, whatever builds the batch.
    let batch = restored.record_batch(restored.record()).unwrap();
    not_now(
        restored.submit(&batch).await.map(|_| ()),
        "build_on_held_record",
    );
    // Each read looks again, and the cause, unchanged, is told once.
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(told(&mut restored).await.len(), 1);
    assert_eq!(w.app_puts(), puts);
    // The user goes on from the record held: the change replaces the entry.
    let notice = base_unread_told(&mut restored).await;
    restored.build_on_held_record(notice).await.unwrap();
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, change.clone(), None)
        .await
        .unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
    assert_eq!(record_of(&restored).body().protocol(PROTO), change.as_ref());
}

#[tokio::test]
async fn test_own_record_entry_that_verifies_again_settles_the_base() {
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    verifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.state.base_unread, None);
    let change = member(json!({ "a": 2 }));
    restored
        .set_protocol_member(PROTO, change.clone(), None)
        .await
        .unwrap();
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_restore_under_a_refused_renewal_leaves_the_base_unread() {
    // After the backup, the signer renewed the app with a scope no registered protocol
    // owns, and another device of the app put its record under it. The restored app
    // refuses the renewal, and builds nothing on the record it holds: a record under the
    // certificate it presents is refused for good at the Dispatch. Once the signer renews
    // with a certificate the protocols run with, the read takes it, builds its record
    // over the one the Dispatch shows, and the base is known.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a", "news"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: renewed.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &old, &renewed);
    w.clock.advance_ms(1_000);
    let mut body = AppRecordBody::new(&renewed, vec![], w.clock.now_ms());
    let theirs = member(json!({ "a": 7 })).unwrap();
    body.protocols.insert(PROTO.into(), theirs.clone());
    let other = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: other.signed().clone(),
            },
        )
        .unwrap();
    let puts = w.app_puts();
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(restored.cert().hash(), old.hash());
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::CertificateRefused]
    );
    not_now(
        restored
            .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "renewed certificate the app refused",
    );
    let notice = base_unread_told(&mut restored).await;
    usage(restored.build_on_held_record(notice).await);
    assert_eq!(w.app_puts(), puts);
    assert_eq!(w.held(id), Some(other.signed().clone()));

    w.clock.advance_ms(1_000);
    let runs = renew_listed_to(&w, id, &["sample-a"]);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.cert().hash(), runs.hash());
    assert_eq!(restored.state.base_unread, None);
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::CertificateRefused]
    );
    let held = AppRecord::verify(&w.held(id).unwrap(), &w.alice.public()).unwrap();
    assert_eq!(held.cert().hash(), runs.hash());
    assert_eq!(held.body().protocol(PROTO), Some(&theirs));
}

/// The signer stores a renewal of the app to `scopes` and lists it in place of the one
/// listed; returns it.
fn renew_listed_to(w: &World, id: [u8; 16], scopes: &[&str]) -> AppCert {
    let renewed = cert_for(&w.alice, &app_keys("wallet"), w.clock.now_ms(), scopes);
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: renewed.signed().clone(),
        }])
        .unwrap();
    w.next_doc(|body| {
        for app in body.apps.iter_mut().filter(|app| app.app_id == id) {
            app.cert = renewed.hash();
        }
    });
    renewed
}

#[tokio::test]
async fn test_own_record_kept_renewal_on_an_unread_base_takes_the_record_under_it() {
    // The base is unread: the Dispatch shows a record under a certificate of this App ID with
    // other keys, no renewal of the one presented, so nothing is built over it. A renewal
    // is then listed and kept, and taking it builds on nothing. Once another device of the
    // app puts its record under that renewal, the read takes the renewal from that record,
    // and the base is known.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let unlisted = other_keys_cert(&w, &["sample-a"]);
    let body = AppRecordBody::new(&unlisted, vec![], w.clock.now_ms());
    let shown = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(shown.signed().clone());
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::OtherCertificate]
    );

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
    list_renewal(&w, id, &old, &renewed);
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(
        restored.kept_renewal().map(|r| r.hash()),
        Some(renewed.hash())
    );
    assert_eq!(restored.cert().hash(), old.hash());

    w.clock.advance_ms(1_000);
    let mut body = AppRecordBody::new(&renewed, vec![], w.clock.now_ms());
    let theirs = member(json!({ "a": 8 })).unwrap();
    body.protocols.insert(PROTO.into(), theirs.clone());
    let later = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: later.signed().clone(),
            },
        )
        .unwrap();
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(restored.state.base_unread, None);
    assert_eq!(record_of(&restored).body().protocol(PROTO), Some(&theirs));
}

#[tokio::test]
async fn test_own_record_restore_over_a_record_under_another_certificate_leaves_the_base_unread() {
    // The Dispatch shows a record under a certificate the app neither presents nor refused:
    // nothing is built until a read shows a record the app can build on.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    let shown = w.held(id);
    w.clock.advance_ms(1_000);
    let other_cert = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let body = AppRecordBody::new(&other_cert, vec![], w.clock.now_ms());
    let other = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(other.signed().clone());
    let puts = w.app_puts();
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::OtherCertificate]
    );
    let change = member(json!({ "a": 3 }));
    not_now(
        restored
            .set_protocol_member(PROTO, change.clone(), None)
            .await,
        "doesn't present",
    );
    let notice = base_unread_told(&mut restored).await;
    usage(restored.build_on_held_record(notice).await);
    assert_eq!(w.app_puts(), puts);

    // The Dispatch shows the app's own record again: the base is read.
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = shown;
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.state.base_unread, None);
    restored
        .set_protocol_member(PROTO, change.clone(), None)
        .await
        .unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_base_left_unread_takes_no_renewal() {
    // A renewal the app runs with is listed since the backup, and the app's entry doesn't
    // verify: the renewal's record would build on the record held, so it isn't taken until
    // the user goes on from that record.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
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
    list_renewal(&w, id, &old, &renewed);
    unverifiable_entry(&w, id);
    let puts = w.app_puts();
    let mut restored = restored_publishing(&w, &backup).await;
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    assert_eq!(
        restored.kept_renewal().map(|r| r.hash()),
        Some(renewed.hash())
    );
    assert_eq!(restored.cert().hash(), old.hash());
    assert_eq!(w.app_puts(), puts);
    let notice = base_unread_told(&mut restored).await;
    restored.build_on_held_record(notice).await.unwrap();
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(w.app_puts(), puts + 1);
}

#[tokio::test]
async fn test_own_record_restore_in_place_over_record_rows_that_do_not_read_counts_them() {
    // The store's own record, its expiry policies and its refused-renewal mark don't read.
    // A restore in place is how such a store is mended: it leaves them behind, counts the
    // record and the policies, and the first read takes what the Dispatch holds.
    let w = World::new();
    let (mut app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let mut tx = app.tx().unwrap();
    for row in [key::RECORD, key::RECORD_EXPIRIES, key::CERT_REFUSED] {
        tx.put_raw(row, vec![7, 7]).unwrap();
    }
    app.commit(tx).await.unwrap();
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), publishing(), &backup)
        .await
        .unwrap();
    let left = restored
        .unacknowledged_events()
        .await
        .unwrap()
        .into_iter()
        .find_map(|e| match e {
            AppEvent::RestoreLeftBehind { record_edits, .. } => Some(record_edits),
            _ => None,
        });
    // The record, the policies and the mark, each once.
    assert_eq!(left, Some(3));
    restored.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_restore_after_a_renewal_another_device_took_builds_on_its_record() {
    // Since the backup the Dispatch lists a renewal, and another device of the app put its
    // record under it: the restored app's first read takes the renewal from that record,
    // builds on it, and the base is known.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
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
    list_renewal(&w, id, &old, &renewed);
    w.clock.advance_ms(1_000);
    let mut body = AppRecordBody::new(&renewed, w.protocol.accepts(&renewed), w.clock.now_ms());
    let theirs = member(json!({ "a": 9 })).unwrap();
    body.protocols.insert(PROTO.into(), theirs.clone());
    let other = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: other.signed().clone(),
            },
        )
        .unwrap();
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert!(told(&mut restored).await.is_empty());
    assert_eq!(record_of(&restored).body().protocol(PROTO), Some(&theirs));
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, member(json!({ "a": 10 })), None)
        .await
        .unwrap();
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_second_refused_renewal_keeps_the_way_out() {
    // The Dispatch holds a record under a renewal the app refuses, and the signer then lists
    // a second renewal the app refuses too. The record at the Dispatch is still under a
    // refused renewal, and a third one the protocols run with is taken over it.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let first = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a", "news"],
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: first.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &old, &first);
    w.clock.advance_ms(1_000);
    let body = AppRecordBody::new(&first, vec![], w.clock.now_ms());
    let other = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: other.signed().clone(),
            },
        )
        .unwrap();
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::CertificateRefused]
    );
    w.clock.advance_ms(1_000);
    renew_listed_to(&w, id, &["sample-a", "news"]);
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(
        restored.state.base_unread,
        Some(RecordBaseCause::CertificateRefused)
    );
    // The way out takes no renewal the protocols refuse.
    assert_eq!(restored.cert().hash(), old.hash());
    w.clock.advance_ms(1_000);
    let runs = renew_listed_to(&w, id, &["sample-a"]);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.cert().hash(), runs.hash());
    assert_eq!(restored.state.base_unread, None);
}

#[tokio::test]
async fn test_own_record_restore_in_place_counts_a_newer_record_it_cannot_keep() {
    // The store's own record is newer than the backup's and reads, but its expiry
    // policies and its refusal mark don't: the record can't be kept as the base without
    // the policies it was signed with, so it is left behind and counted, and so is the
    // mark.
    let w = World::new();
    let (mut app, backup) = backed_up(&w).await;
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    let mut tx = app.tx().unwrap();
    for row in [key::RECORD_EXPIRIES, key::CERT_REFUSED] {
        tx.put_raw(row, vec![7, 7]).unwrap();
    }
    app.commit(tx).await.unwrap();
    drop(app);
    let mut restored = App::restore(w.env(), w.protocol.clone(), publishing(), &backup)
        .await
        .unwrap();
    let left = restored
        .unacknowledged_events()
        .await
        .unwrap()
        .into_iter()
        .find_map(|e| match e {
            AppEvent::RestoreLeftBehind { record_edits, .. } => Some(record_edits),
            _ => None,
        });
    assert_eq!(left, Some(3));
}

#[tokio::test]
async fn test_own_record_backup_over_a_refusal_mark_that_does_not_read() {
    // A refusal mark that doesn't read names nothing at a load; a backup reads it the
    // same way, and goes.
    let w = World::new();
    let (mut app, _) = backed_up(&w).await;
    let mut tx = app.tx().unwrap();
    tx.put_raw(key::CERT_REFUSED, vec![7, 7]).unwrap();
    app.commit(tx).await.unwrap();
    app.backup().await.unwrap();
}

#[tokio::test]
async fn test_own_record_record_under_a_certificate_with_other_keys_is_another_certificate() {
    // The Dispatch shows a record under a certificate of this App ID, later and with a scope
    // the protocols refuse, but with another bundle key: not a renewal of the one the app
    // presents, so it reads as another certificate, never as a refused renewal.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    w.clock.advance_ms(1_000);
    let other_keys = other_keys_cert(&w, &["sample-a", "news"]);
    assert_eq!(other_keys.app_id(), id);
    let record = AppRecordBody::new(&other_keys, vec![], w.clock.now_ms());
    let shown = AppRecord::sign(&app_keys("wallet"), record).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(shown.signed().clone());
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::OtherCertificate]
    );
}

/// A certificate of the app's App ID, issued now, with its signing key and another bundle
/// key: no renewal of the one it presents.
fn other_keys_cert(w: &World, scopes: &[&str]) -> AppCert {
    let spec = crate::app::tests::sample_app(scopes);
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
    AppCert::issue(&w.alice, body).unwrap()
}

#[tokio::test]
async fn test_own_record_renewal_is_built_over_an_unlisted_renewal_of_the_app() {
    // The Dispatch shows a record under a later certificate of the app, with its keys, that
    // is listed no more and that the protocols don't refuse: another certificate, but the
    // app's own content. A renewal listed then is built over it, and the base settles.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    w.clock.advance_ms(1_000);
    let unlisted = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let mut body = AppRecordBody::new(&unlisted, vec![], w.clock.now_ms());
    let theirs = member(json!({ "a": 6 })).unwrap();
    body.protocols.insert(PROTO.into(), theirs.clone());
    let shown = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(shown.signed().clone());
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::OtherCertificate]
    );
    w.clock.advance_ms(1_000);
    let listed = renew_listed_to(&w, id, &["sample-a"]);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.cert().hash(), listed.hash());
    assert_eq!(restored.state.base_unread, None);
    assert_eq!(record_of(&restored).body().protocol(PROTO), Some(&theirs));
}

#[tokio::test]
async fn test_own_record_go_ahead_lost_with_a_reload_is_asked_again() {
    // The user goes on from the record held over an entry that doesn't verify, and the app
    // restarts before any change goes. The base is unread again: a change is refused, the
    // cause is told again, and the go-ahead is asked again.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let notice = base_unread_told(&mut restored).await;
    let events = restored.unacknowledged_events().await.unwrap();
    let last = events
        .iter()
        .filter_map(AppEvent::id)
        .max_by_key(|id| id.counter())
        .unwrap();
    restored.ack_events(last).await.unwrap();
    restored.build_on_held_record(notice).await.unwrap();
    drop(restored);

    let mut restored = w
        .load_publishing_on(Arc::clone(&store) as Arc<dyn StateStore>, id)
        .await;
    let change = member(json!({ "a": 2 }));
    not_now(
        restored
            .set_protocol_member(PROTO, change.clone(), None)
            .await,
        "build_on_held_record",
    );
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    let again = base_unread_told(&mut restored).await;
    restored.build_on_held_record(again).await.unwrap();
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, change.clone(), None)
        .await
        .unwrap();
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

/// The certificates of the table in `STATE.md`, "The restored base": P, the one presented;
/// one earlier and two later with its keys; one later with other keys.
struct Certs {
    p: AppCert,
    earlier: AppCert,
    c1: AppCert,
    c2: AppCert,
    other: AppCert,
}

impl Certs {
    fn new(w: &World) -> Self {
        let at = w.clock.now_ms();
        let cert = |issued| cert_for(&w.alice, &app_keys("wallet"), issued, &["sample-a"]);
        let other = other_keys_cert(w, &["sample-a"]);
        Self {
            p: cert(at),
            earlier: cert(at - 1_000),
            c1: cert(at + 1_000),
            c2: cert(at + 2_000),
            other,
        }
    }
}

fn record_under(cert: &AppCert) -> AppRecord {
    let body = AppRecordBody::new(cert, vec![], cert.issued_at());
    AppRecord::sign(&app_keys("wallet"), body).unwrap()
}

/// What a read shows in a row of the table.
#[derive(Clone, Copy, Debug)]
enum Shows {
    Nothing,
    Unverified,
    Earlier,
    Presented,
    C1,
    C2,
    OtherKeys,
}

#[tokio::test]
async fn test_own_record_restored_base_rows_make_nothing_pending_that_cannot_go() {
    // Every row of the read and renewal tables: what each answer settles is the table's
    // cause, and a renewal is built over the record shown only when the record built for
    // it settles the base at the next read, so a record made pending can always go.
    use crate::app::renewal::{base_cause, builds_over};
    let w = World::new();
    let c = Certs::new(&w);
    let listed_options = [c.p.clone(), c.c1.clone(), c.c2.clone()];
    let refusals: [&[&AppCert]; 4] = [&[], &[&c.c1], &[&c.c2], &[&c.c1, &c.c2]];
    let shows = [
        Shows::Nothing,
        Shows::Unverified,
        Shows::Earlier,
        Shows::Presented,
        Shows::C1,
        Shows::C2,
        Shows::OtherKeys,
    ];
    let mut rows = 0;
    for show in shows {
        let shown_cert = match show {
            Shows::Nothing | Shows::Unverified => None,
            Shows::Earlier => Some(&c.earlier),
            Shows::Presented => Some(&c.p),
            Shows::C1 => Some(&c.c1),
            Shows::C2 => Some(&c.c2),
            Shows::OtherKeys => Some(&c.other),
        };
        let shown = shown_cert.map(record_under);
        for listed in &listed_options {
            for refused in refusals {
                rows += 1;
                let refuses = |cert: &AppCert| refused.iter().any(|r| r.hash() == cert.hash());
                let row = format!(
                    "{show:?}, listed {}, refused {}",
                    listed.issued_at(),
                    refused.len()
                );
                // The read table.
                let expected = match show {
                    Shows::Nothing | Shows::Earlier | Shows::Presented => None,
                    Shows::Unverified => Some(RecordBaseCause::EntryUnverified),
                    Shows::OtherKeys => Some(RecordBaseCause::OtherCertificate),
                    Shows::C1 | Shows::C2 => match refuses(shown_cert.unwrap()) {
                        true => Some(RecordBaseCause::CertificateRefused),
                        false => Some(RecordBaseCause::OtherCertificate),
                    },
                };
                // The row "S = L, accepted": the app takes L from that record.
                let taken_from_shown = shown_cert.is_some_and(|s| {
                    s.hash() == listed.hash() && listed.hash() != c.p.hash() && !refuses(listed)
                });
                let cause = base_cause(
                    &c.p,
                    shown.as_ref(),
                    matches!(show, Shows::Unverified),
                    refuses,
                );
                if taken_from_shown {
                    let after = base_cause(listed, shown.as_ref(), false, refuses);
                    assert_eq!(after, None, "{row}: taken from the record shown");
                    continue;
                }
                assert_eq!(cause, expected, "{row}");
                // The renewal table, for a cause that a renewal is built over.
                if listed.hash() == c.p.hash()
                    || refuses(listed)
                    || !matches!(
                        cause,
                        Some(
                            RecordBaseCause::CertificateRefused | RecordBaseCause::OtherCertificate
                        )
                    )
                {
                    continue;
                }
                let shown = shown.as_ref().unwrap();
                let built = builds_over(&c.p, shown, listed);
                let s_no_later_than_l = shown.cert().issued_at() <= listed.issued_at();
                let expected_built = matches!(show, Shows::C1 | Shows::C2) && s_no_later_than_l;
                assert_eq!(built, expected_built, "{row}: built over the record shown");
                if built {
                    // P becomes L: the next unchanged read settles none, so it goes.
                    let next = base_cause(listed, Some(shown), false, refuses);
                    assert_eq!(next, None, "{row}: the record built can go");
                }
            }
        }
    }
    assert_eq!(rows, 7 * 3 * 4);
}

#[tokio::test]
async fn test_own_record_restored_base_rows_tell_the_cause_held_at_each_load() {
    // The load and rebuild rows, for every cause and every set of retained events, with and
    // without a go-ahead: while a gate is closed for a cause, an event of exactly that cause
    // is retained or told at the load or the rebuild, and an event of another cause doesn't
    // count for it.
    use crate::app::events::Duty;
    let causes = [
        RecordBaseCause::EntryUnverified,
        RecordBaseCause::CertificateRefused,
        RecordBaseCause::OtherCertificate,
    ];
    for (i, cause) in causes.into_iter().enumerate() {
        let other = causes[(i + 1) % causes.len()];
        let retained_options: [&[RecordBaseCause]; 4] = [&[], &[cause], &[other], &[cause, other]];
        for retained in retained_options {
            for (go_ahead, rebuild) in [
                (false, false),
                (false, true),
                (cause == RecordBaseCause::EntryUnverified, false),
                (cause == RecordBaseCause::EntryUnverified, true),
            ] {
                let w = World::new();
                let mut app = w.join_publishing("wallet").await;
                let id = app.app_id();
                let to = app.protocols.names();
                let mut tx = app.tx().unwrap();
                tx.put(key::RECORD_BASE, &cause).unwrap();
                let mut kept_of_cause = None;
                for kept in retained {
                    let duty = Duty::RecordBaseUnread { cause: *kept };
                    let n = app
                        .keep_duty_for_numbered(&mut tx, to.clone(), duty)
                        .unwrap();
                    if *kept == cause {
                        kept_of_cause = Some(n);
                    }
                }
                // The event told for the entry: the retained one of the cause, or else the next
                // counter, which no retained event has.
                let entry = BaseEntry {
                    digest: [7; 32],
                    told: kept_of_cause.unwrap_or(app.state.next_duty),
                };
                if go_ahead {
                    tx.put(key::RECORD_BASE_ENTRY, &entry).unwrap();
                }
                app.commit(tx).await.unwrap();
                app.state.base_unread = Some(cause);
                if go_ahead {
                    app.state.base_entry = Some(entry);
                    let id = EventId::new(app.state.duty_epoch.epoch, entry.told);
                    app.build_on_held_record(id).await.unwrap();
                }
                let row = format!(
                    "{cause:?}, retained {retained:?}, go-ahead {go_ahead}, rebuild {rebuild}"
                );
                // The state rebuilt from the store, as after a failed commit; or a load.
                let mut app = if rebuild {
                    app.reload = true;
                    app
                } else {
                    drop(app);
                    w.load_publishing_on(Arc::clone(&w.store) as Arc<dyn StateStore>, id)
                        .await
                };
                let told = told(&mut app).await;
                assert!(told.contains(&cause), "{row}: {told:?}");
                // The gate is closed for that cause. After a load, a change would read the
                // base first, which settles a cause written here over an entry that
                // verifies: the gate is asked as it stands.
                let refused = match rebuild {
                    true => app
                        .set_protocol_member(PROTO, member(json!({ "a": 9 })), None)
                        .await
                        .map(|_| ()),
                    false => app.record_base_known(),
                };
                assert!(
                    matches!(&refused, Err(AppError::Refused(Refusal::NotNow(_)))),
                    "{row}: {refused:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_own_record_go_ahead_after_a_cause_change_and_an_exact_acknowledgement_is_asked_again()
{
    // An event of one cause is retained; the cause becomes `EntryUnverified`; the host
    // acknowledges exactly that event and goes on; the app reloads. The earlier cause's
    // event tells nothing of this one: the cause held is told again and the gate stays shut.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    let shown = w.held(id);
    let other = other_keys_cert(&w, &["sample-a"]);
    w.dispatch.lock().apps.get_mut(&id).unwrap().record =
        Some(record_under(&other).signed().clone());
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::OtherCertificate]
    );
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = shown;
    unverifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    let unverified = restored
        .unacknowledged_events()
        .await
        .unwrap()
        .into_iter()
        .find_map(|e| match e {
            AppEvent::RecordBaseUnread {
                id,
                cause: RecordBaseCause::EntryUnverified,
            } => Some(id),
            _ => None,
        })
        .unwrap();
    restored
        .ack_event_with(PROTO, unverified, &[])
        .await
        .unwrap();
    // Acknowledged, the event still names the entry while no newer one is told.
    restored.build_on_held_record(unverified).await.unwrap();
    drop(restored);
    let mut restored = w
        .load_publishing_on(Arc::clone(&store) as Arc<dyn StateStore>, id)
        .await;
    assert!(
        told(&mut restored)
            .await
            .contains(&RecordBaseCause::EntryUnverified)
    );
    not_now(
        restored
            .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "build_on_held_record",
    );
    // The load told a new event: the one acknowledged before it is refused, the new one
    // opens the gate.
    not_now(restored.build_on_held_record(unverified).await, "newest");
    let again = base_unread_told(&mut restored).await;
    assert!(again.counter() > unverified.counter());
    restored.build_on_held_record(again).await.unwrap();
    assert_eq!(restored.base_unread_now(), None);
}

#[tokio::test]
async fn test_own_record_listed_renewal_older_than_the_record_shown_makes_nothing_pending() {
    // Certificates P < C1 < C2 with the app's keys. The directory shows a record under C2,
    // and the own document lists C1. A record for C1 built over C2 would leave the base
    // unread and never go, so nothing is built: no record is made pending.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let presented = app.cert().clone();
    drop(app);
    let c = Certs::new(&w);
    w.dispatch.lock().apps.get_mut(&id).unwrap().record =
        Some(record_under(&c.c2).signed().clone());
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::OtherCertificate]
    );
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: c.c1.signed().clone(),
        }])
        .unwrap();
    list_renewal(&w, id, &presented, &c.c1);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.state.pending_record, None);
    assert_eq!(restored.cert().hash(), presented.hash());
    assert_eq!(
        restored.state.base_unread,
        Some(RecordBaseCause::OtherCertificate)
    );
}

#[tokio::test]
async fn test_own_record_go_ahead_lost_with_a_failed_commit_is_told_again() {
    // The cause `EntryUnverified` is acknowledged and the user goes on; a later commit fails,
    // and the next call rebuilds the state from the store. The go-ahead is gone with it: the
    // cause is told again, and the setter is refused until the user goes on again.
    use crate::store::{Fault as StoreFault, FaultStore};
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        StoreFault::None,
    ));
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let notice = base_unread_told(&mut restored).await;
    let events = restored.unacknowledged_events().await.unwrap();
    let last = events
        .iter()
        .filter_map(AppEvent::id)
        .max_by_key(|id| id.counter())
        .unwrap();
    restored.ack_events(last).await.unwrap();
    restored.build_on_held_record(notice).await.unwrap();
    // The go-ahead passes the gate.
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    restored.take_events();
    store.fail_put_once(b"");
    restored.set_multi_device(true).await.unwrap_err();
    not_now(
        restored
            .set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
            .await,
        "build_on_held_record",
    );
    // Handed to the host again, not only kept.
    assert_eq!(handed(&mut restored), [RecordBaseCause::EntryUnverified]);
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
}

/// Restored over an entry that doesn't verify, on `store`, read, every event acknowledged,
/// and the user's go-ahead given; the events handed so far taken.
async fn restored_with_go_ahead(w: &World, store: &Arc<crate::store::FaultStore>) -> App {
    let (app, backup) = backed_up(w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(w, id);
    let mut restored = App::restore(
        w.env_on(Arc::clone(store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let notice = base_unread_told(&mut restored).await;
    if let Some(last) = restored
        .unacknowledged_events()
        .await
        .unwrap()
        .iter()
        .filter_map(AppEvent::id)
        .max_by_key(|id| id.counter())
    {
        restored.ack_events(last).await.unwrap();
    }
    restored.build_on_held_record(notice).await.unwrap();
    restored.take_events();
    restored
}

fn fault_store() -> Arc<crate::store::FaultStore> {
    Arc::new(crate::store::FaultStore::new(
        Arc::new(MemoryStore::new()),
        crate::store::Fault::None,
    ))
}

/// The places the go-ahead is dropped (`STATE.md`, "The restored base"), and the read that
/// keeps it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum GoAheadRow {
    Load,
    Rebuild,
    RebuildFailingPartWay,
    GenerationFollowed,
    GenerationChangedThenDropped,
    GenerationChangedUntold,
    EntryVerifiesUnderOtherKeys,
    NoEntryThenUnverified,
    AnswerDroppedBeforeItsSettle,
    OtherEntryUnverified,
    EntryStillUnverified,
}

#[tokio::test]
async fn test_own_record_go_ahead_rows_close_the_gate_and_tell_the_cause() {
    // Every row that drops the go-ahead, after the user went on and acknowledged every
    // event: the gate stays closed for an entry that doesn't verify, an event of the cause
    // held is handed to the host after the drop, and no go-ahead is left. The read whose
    // entry still doesn't verify keeps it.
    use crate::app::GoAhead;
    for row in [
        GoAheadRow::Load,
        GoAheadRow::Rebuild,
        GoAheadRow::RebuildFailingPartWay,
        GoAheadRow::GenerationFollowed,
        GoAheadRow::GenerationChangedThenDropped,
        GoAheadRow::GenerationChangedUntold,
        GoAheadRow::EntryVerifiesUnderOtherKeys,
        GoAheadRow::NoEntryThenUnverified,
        GoAheadRow::AnswerDroppedBeforeItsSettle,
        GoAheadRow::OtherEntryUnverified,
        GoAheadRow::EntryStillUnverified,
    ] {
        let w = World::new();
        let store = fault_store();
        let mut app = restored_with_go_ahead(&w, &store).await;
        let id = app.app_id();
        w.clock.advance_ms(1_000);
        let mut app = match row {
            GoAheadRow::Load => {
                drop(app);
                w.load_publishing_on(Arc::clone(&store) as Arc<dyn StateStore>, id)
                    .await
            }
            GoAheadRow::Rebuild => {
                app.reload = true;
                app
            }
            GoAheadRow::RebuildFailingPartWay => {
                app.reload = true;
                store.fail_scan(crate::app::state::key::DUTY_PREFIX.as_bytes(), 0);
                app.set_multi_device(true).await.unwrap_err();
                app
            }
            // A move's switch or a loss: the go-ahead ends before the generation changes in
            // memory, and the commit that follows tells it.
            GoAheadRow::GenerationFollowed => {
                app.go_ahead_ends();
                app.state.meta.generation += 1;
                let tx = app.tx().unwrap();
                app.commit_followed_generation(tx).await.unwrap();
                app.state.meta.generation -= 1;
                app
            }
            // The same, the call dropped before that commit.
            GoAheadRow::GenerationChangedThenDropped => {
                app.go_ahead_ends();
                app.state.meta.generation += 1;
                app
            }
            // A generation changed in memory with the go-ahead still given: the gate
            // compares generations.
            GoAheadRow::GenerationChangedUntold => {
                app.state.meta.generation += 1;
                let refused = app
                    .set_protocol_member(PROTO, member(json!({ "a": 7 })), None)
                    .await;
                assert!(
                    matches!(&refused, Err(AppError::Refused(Refusal::NotNow(_)))),
                    "{row:?}: {refused:?}"
                );
                app.state.meta.generation -= 1;
                app.go_ahead_ends();
                app
            }
            GoAheadRow::EntryVerifiesUnderOtherKeys => {
                let other = other_keys_cert(&w, &["sample-a"]);
                {
                    let mut dispatch = w.dispatch.lock();
                    let entry = dispatch.apps.get_mut(&id).unwrap();
                    entry.shown_key = None;
                    entry.record = Some(record_under(&other).signed().clone());
                }
                let report = app.receive(None).await.unwrap();
                assert_eq!(
                    causes(report.events),
                    [RecordBaseCause::OtherCertificate],
                    "{row:?}"
                );
                app
            }
            // No entry settles the base; the restore's own check is still outstanding, and a
            // later entry that doesn't verify asks again.
            GoAheadRow::NoEntryThenUnverified => {
                app.state.restore.as_mut().unwrap().key_checked = false;
                w.dispatch.lock().kept_app_ids.push(id);
                app.receive(None).await.unwrap();
                assert_eq!(app.state.base_unread, None, "{row:?}");
                w.dispatch.lock().kept_app_ids.retain(|kept| kept != &id);
                // The rebuild the read armed runs first.
                app.publish_record().await.unwrap();
                app.state.restore.as_mut().unwrap().key_checked = false;
                w.clock.advance_ms(1_000);
                let report = app.receive(None).await.unwrap();
                assert_eq!(
                    causes(report.events),
                    [RecordBaseCause::EntryUnverified],
                    "{row:?}"
                );
                app
            }
            // An answer whose entry verifies, the call dropped after it ended the go-ahead
            // and before its settle.
            GoAheadRow::AnswerDroppedBeforeItsSettle => {
                app.answer_ends_go_ahead(None);
                app
            }
            // Another entry that doesn't verify: the go-ahead was for the one before, and the
            // read tells the cause again for this one.
            GoAheadRow::OtherEntryUnverified => {
                other_unverifiable_entry(&w, id);
                let report = app.receive(None).await.unwrap();
                assert_eq!(
                    causes(report.events),
                    [RecordBaseCause::EntryUnverified],
                    "{row:?}"
                );
                app
            }
            GoAheadRow::EntryStillUnverified => {
                app.receive(None).await.unwrap();
                app
            }
        };
        let told_in_row = matches!(
            row,
            GoAheadRow::EntryVerifiesUnderOtherKeys
                | GoAheadRow::NoEntryThenUnverified
                | GoAheadRow::OtherEntryUnverified
        );
        let change = app
            .set_protocol_member(PROTO, member(json!({ "a": 7 })), None)
            .await;
        let held = app.state.base_unread;
        let handed = handed(&mut app);
        if row == GoAheadRow::EntryStillUnverified {
            assert!(change.is_ok(), "{row:?}: {change:?}");
            assert!(
                matches!(app.state.go_ahead, GoAhead::Given { .. }),
                "{row:?}"
            );
            // The same entry tells nothing again.
            assert_eq!(handed, [], "{row:?}");
            continue;
        }
        assert_eq!(app.state.go_ahead, GoAhead::None, "{row:?}");
        let cause = held.unwrap_or_else(|| panic!("{row:?}: no cause held"));
        assert!(
            told_in_row || handed.contains(&cause),
            "{row:?}: {handed:?}"
        );
        assert!(
            matches!(&change, Err(AppError::Refused(Refusal::NotNow(_)))),
            "{row:?}: {change:?}"
        );
    }
}

#[tokio::test]
async fn test_own_record_go_ahead_ends_at_another_entry_that_does_not_verify() {
    // The user went on over one entry that doesn't verify. A read then shows another entry
    // that doesn't verify either: the go-ahead was for the first, so it ends, the cause is
    // told again with a new event, and only a go-ahead that answers that event opens the
    // gate. The first event's ID, and an ID of another store, are refused (Dispatch spec
    // 4.2, 12.4).
    use crate::app::GoAhead;
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    let first = base_unread_told(&mut restored).await;
    restored.build_on_held_record(first).await.unwrap();
    let puts = w.app_puts();

    other_unverifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    let report = restored.receive(None).await.unwrap();
    assert_eq!(causes(report.events), [RecordBaseCause::EntryUnverified]);
    let change = member(json!({ "a": 2 }));
    not_now(
        restored
            .set_protocol_member(PROTO, change.clone(), None)
            .await,
        "build_on_held_record",
    );
    assert_eq!(restored.state.go_ahead, GoAhead::None);
    not_now(restored.build_on_held_record(first).await, "newest");
    let epoch = restored.state.duty_epoch.epoch.map(|byte| !byte);
    usage(
        restored
            .build_on_held_record(EventId::new(epoch, first.counter()))
            .await,
    );
    not_now(
        restored
            .set_protocol_member(PROTO, change.clone(), None)
            .await,
        "build_on_held_record",
    );
    assert_eq!(w.app_puts(), puts);

    let second = base_unread_told(&mut restored).await;
    assert!(second.counter() > first.counter());
    restored.build_on_held_record(second).await.unwrap();
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, change.clone(), None)
        .await
        .unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_go_ahead_over_a_store_without_its_entry_waits_for_a_read() {
    // A store written before the entry was kept: `rbase` holds `EntryUnverified` and an
    // event of it is retained, but there is no `rbasee`. It loads, and no go-ahead is taken,
    // for that event's ID either, until a read tells the entry with a new event.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let retained = base_unread_told(&mut restored).await;
    let mut tx = restored.tx().unwrap();
    tx.delete(key::RECORD_BASE_ENTRY).unwrap();
    restored.commit(tx).await.unwrap();
    drop(restored);

    let mut app = w
        .load_publishing_on(Arc::clone(&store) as Arc<dyn StateStore>, id)
        .await;
    assert_eq!(
        app.state.base_unread,
        Some(RecordBaseCause::EntryUnverified)
    );
    assert_eq!(app.state.base_entry, None);
    // The retained event stands for the cause: the load tells nothing more.
    assert_eq!(base_unread_told(&mut app).await, retained);
    not_now(
        app.build_on_held_record(retained).await,
        "read (receive) first",
    );
    let change = member(json!({ "a": 2 }));
    not_now(
        app.set_protocol_member(PROTO, change.clone(), None).await,
        "build_on_held_record",
    );

    w.clock.advance_ms(1_000);
    let report = app.receive(None).await.unwrap();
    assert_eq!(causes(report.events), [RecordBaseCause::EntryUnverified]);
    let told = base_unread_told(&mut app).await;
    assert!(told.counter() > retained.counter());
    let (cause, entry) = stored_base(&app).await;
    assert_eq!(cause, Some(RecordBaseCause::EntryUnverified));
    assert_eq!(entry.map(|entry| entry.told), Some(told.counter()));
    assert_eq!(entry, app.state.base_entry);
    not_now(app.build_on_held_record(retained).await, "newest");
    app.build_on_held_record(told).await.unwrap();
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, change, None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_load_drops_an_entry_identity_that_does_not_decode() {
    // `rbase` holds `EntryUnverified` and `rbasee` is there but doesn't read (a damaged
    // row). The load goes on as for a store without it: no go-ahead is taken, for the
    // retained event's ID either, until a read tells the entry with a new event and writes
    // `rbasee` again.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let retained = base_unread_told(&mut restored).await;
    let mut bytes = restored
        .reader()
        .get_raw(key::RECORD_BASE_ENTRY.as_bytes())
        .await
        .unwrap()
        .unwrap();
    bytes.truncate(bytes.len() - 2);
    let mut tx = restored.tx().unwrap();
    tx.put_raw(key::RECORD_BASE_ENTRY, bytes).unwrap();
    restored.commit(tx).await.unwrap();
    assert!(matches!(
        restored
            .reader()
            .get::<BaseEntry>(key::RECORD_BASE_ENTRY)
            .await,
        Err(AppError::Store(StoreError::Corrupt))
    ));
    drop(restored);

    let puts = w.app_puts();
    let mut app = w
        .load_publishing_on(Arc::clone(&store) as Arc<dyn StateStore>, id)
        .await;
    assert_eq!(
        app.state.base_unread,
        Some(RecordBaseCause::EntryUnverified)
    );
    assert_eq!(app.state.base_entry, None);
    assert_eq!(base_unread_told(&mut app).await, retained);
    not_now(
        app.build_on_held_record(retained).await,
        "read (receive) first",
    );
    let change = member(json!({ "a": 2 }));
    not_now(
        app.set_protocol_member(PROTO, change.clone(), None).await,
        "build_on_held_record",
    );
    assert_eq!(w.app_puts(), puts);

    w.clock.advance_ms(1_000);
    let report = app.receive(None).await.unwrap();
    assert_eq!(causes(report.events), [RecordBaseCause::EntryUnverified]);
    let told = base_unread_told(&mut app).await;
    assert!(told.counter() > retained.counter());
    let (cause, entry) = stored_base(&app).await;
    assert_eq!(cause, Some(RecordBaseCause::EntryUnverified));
    assert_eq!(entry.map(|entry| entry.told), Some(told.counter()));
    assert_eq!(entry, app.state.base_entry);
    app.build_on_held_record(told).await.unwrap();
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, change, None).await.unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_base_entry_goes_with_its_cause() {
    // `rbasee` is kept only beside `rbase` holding `EntryUnverified`: a cause that changes
    // deletes it, and so does a base settled. A load reads it only beside that cause, and
    // ignores it elsewhere, even when it doesn't read.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    let shown = w.held(id);
    unverifiable_entry(&w, id);
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    let (cause, entry) = stored_base(&restored).await;
    assert_eq!(cause, Some(RecordBaseCause::EntryUnverified));
    assert!(entry.is_some());
    assert_eq!(entry, restored.state.base_entry);

    // The cause changes: a record under another certificate.
    let other = other_keys_cert(&w, &["sample-a"]);
    {
        let mut dispatch = w.dispatch.lock();
        let entry = dispatch.apps.get_mut(&id).unwrap();
        entry.shown_key = None;
        entry.record = Some(record_under(&other).signed().clone());
    }
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(
        stored_base(&restored).await,
        (Some(RecordBaseCause::OtherCertificate), None)
    );
    assert_eq!(restored.state.base_entry, None);

    // An entry that doesn't verify again, then one that verifies: the base settles.
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = shown;
    unverifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert!(stored_base(&restored).await.1.is_some());
    verifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(stored_base(&restored).await, (None, None));
    assert_eq!(restored.state.base_entry, None);

    let mut tx = restored.tx().unwrap();
    tx.put_raw(key::RECORD_BASE_ENTRY, vec![7, 7]).unwrap();
    restored.commit(tx).await.unwrap();
    drop(restored);
    let app = w
        .load_publishing_on(Arc::clone(&store) as Arc<dyn StateStore>, id)
        .await;
    assert_eq!(app.state.base_unread, None);
    assert_eq!(app.state.base_entry, None);
}

#[tokio::test]
async fn test_own_record_receive_key_read_of_another_entry_ends_the_go_ahead() {
    // The receive-key read (`own_directory_key`) never settles the base. One that shows
    // another entry that doesn't verify ends the go-ahead given over the first: the rebuild
    // tells the cause again for the entry held, and the next read that takes the entry
    // tells the new one, whose event alone a go-ahead then answers.
    use crate::app::GoAhead;
    let w = World::new();
    let store = fault_store();
    let mut app = restored_with_go_ahead(&w, &store).await;
    let id = app.app_id();
    let held = app.state.base_entry.unwrap();
    other_unverifiable_entry(&w, id);
    app.own_directory_key().await.unwrap();
    assert_eq!(app.state.go_ahead, GoAhead::Lost { told: None });
    let change = member(json!({ "a": 2 }));
    not_now(
        app.set_protocol_member(PROTO, change.clone(), None).await,
        "build_on_held_record",
    );
    assert!(handed(&mut app).contains(&RecordBaseCause::EntryUnverified));
    let rebuilt = base_unread_told(&mut app).await;
    assert_eq!(
        app.state.base_entry,
        Some(BaseEntry {
            told: rebuilt.counter(),
            ..held
        })
    );

    w.clock.advance_ms(1_000);
    let report = app.receive(None).await.unwrap();
    assert_eq!(causes(report.events), [RecordBaseCause::EntryUnverified]);
    let entry = app.state.base_entry.unwrap();
    assert_ne!(entry.digest, held.digest);
    let newest = base_unread_told(&mut app).await;
    assert_eq!(entry.told, newest.counter());
    not_now(app.build_on_held_record(rebuilt).await, "newest");
    app.build_on_held_record(newest).await.unwrap();
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, change, None).await.unwrap();
}

#[tokio::test]
async fn test_own_record_entry_told_by_a_failed_or_unknown_commit_stays_with_its_event() {
    // The commit that tells another entry that doesn't verify fails, or applies with its
    // answer lost: `rbase`, `rbasee` and the event `rbasee` names go together or not at
    // all, so after the rebuild the entry held is the one its newest event was told for.
    for unknown in [false, true] {
        let row = format!("unknown {unknown}");
        let w = World::new();
        let store = fault_store();
        let mut app = restored_with_go_ahead(&w, &store).await;
        let id = app.app_id();
        let held = app.state.base_entry.unwrap();
        other_unverifiable_entry(&w, id);
        match unknown {
            false => store.fail_put_once(key::RECORD_BASE.as_bytes()),
            true => store.apply_put_once_as_unknown(key::RECORD_BASE.as_bytes()),
        }
        w.clock.advance_ms(1_000);
        let read = app.receive(None).await;
        assert!(matches!(&read, Err(AppError::Store(_))), "{row}: {read:?}");

        // The rebuild: nothing more told after a commit that applied.
        let newest = base_unread_told(&mut app).await;
        let (cause, entry) = stored_base(&app).await;
        let entry = entry.unwrap();
        assert_eq!(cause, Some(RecordBaseCause::EntryUnverified), "{row}");
        assert_eq!(entry.told, newest.counter(), "{row}");
        assert_eq!(app.state.base_entry, Some(entry), "{row}");
        assert_eq!(entry.digest != held.digest, unknown, "{row}");
        if unknown {
            assert_eq!(
                told(&mut app).await,
                [RecordBaseCause::EntryUnverified],
                "{row}"
            );
        }

        // The next read tells the entry it shows, if not told yet; its event opens the gate.
        w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
        let newest = base_unread_told(&mut app).await;
        let entry = app.state.base_entry.unwrap();
        assert_ne!(entry.digest, held.digest, "{row}");
        assert_eq!(entry.told, newest.counter(), "{row}");
        app.build_on_held_record(newest).await.unwrap();
        w.clock.advance_ms(1_000);
        app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_own_record_go_ahead_lost_while_its_rebuild_fails_is_told_again() {
    // At every duty scan of a rebuild (`next_duty`, `queue_unreported_duties`, and
    // `go_ahead_lost`), both with every duty acknowledged and with an earlier duty still
    // unacknowledged: a failed scan fails with `Store(Unavailable)`, leaves the rebuild due
    // (`app.reload`) and the go-ahead lost, and the next call completes the rebuild and hands
    // the fresh `EntryUnverified` reminder to the host.
    use crate::app::GoAhead;
    for acked in [true, false] {
        for skip in 0..=2 {
            let row = format!("acked={acked}, skip={skip}");
            let w = World::new();
            let store = fault_store();
            let mut app = if acked {
                restored_with_go_ahead(&w, &store).await
            } else {
                let (base, backup) = backed_up(&w).await;
                let id = base.app_id();
                drop(base);
                unverifiable_entry(&w, id);
                let mut restored = App::restore(
                    w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
                    w.protocol.clone(),
                    publishing(),
                    &backup,
                )
                .await
                .unwrap();
                restored.receive(None).await.unwrap();
                let notice = base_unread_told(&mut restored).await;
                restored.build_on_held_record(notice).await.unwrap();
                restored.take_events();
                restored
            };
            let earlier_max = app
                .unacknowledged_events()
                .await
                .unwrap()
                .iter()
                .filter_map(AppEvent::id)
                .map(|id| id.counter())
                .max()
                .unwrap_or(0);
            if acked {
                assert_eq!(earlier_max, 0, "{row}");
            } else {
                assert!(earlier_max > 0, "{row}: expected an unacknowledged duty");
            }
            store.fail_put_once(b"");
            app.set_multi_device(true).await.unwrap_err();
            assert!(app.reload, "{row}: failed commit must arm rebuild");
            store.fail_scan(crate::app::state::key::DUTY_PREFIX.as_bytes(), skip);
            let first = app
                .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
                .await;
            assert!(
                matches!(&first, Err(AppError::Store(StoreError::Unavailable))),
                "{row}: {first:?}"
            );
            assert!(
                app.reload,
                "{row}: rebuild must stay due after a failed duty scan"
            );
            assert!(
                matches!(app.state.go_ahead, GoAhead::Lost { .. }),
                "{row}: {:?}",
                app.state.go_ahead
            );
            not_now(
                app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
                    .await,
                "build_on_held_record",
            );
            assert!(
                !app.reload,
                "{row}: rebuild must finish once the scan passes"
            );
            assert_eq!(app.state.go_ahead, GoAhead::None, "{row}");
            let events = app.take_events();
            let fresh_id = events
                .iter()
                .filter_map(|e| match e {
                    AppEvent::RecordBaseUnread {
                        id,
                        cause: RecordBaseCause::EntryUnverified,
                    } => Some(id.counter()),
                    _ => None,
                })
                .max();
            assert!(
                fresh_id.is_some_and(|id| id > earlier_max),
                "{row}: expected fresh EntryUnverified > {earlier_max}, got {events:?}"
            );
            assert!(
                told(&mut app)
                    .await
                    .contains(&RecordBaseCause::EntryUnverified),
                "{row}"
            );
        }
    }
}

#[tokio::test]
async fn test_own_record_go_ahead_told_by_a_commit_whose_answer_was_lost_is_told_once() {
    // The rebuild's commit that tells the cause again applies, but its answer is lost. The
    // next rebuild finds that event and tells nothing more: one event for one go-ahead.
    let w = World::new();
    let store = fault_store();
    let mut app = restored_with_go_ahead(&w, &store).await;
    store.fail_put_once(b"");
    app.set_multi_device(true).await.unwrap_err();
    store.apply_put_once_as_unknown(crate::app::state::key::DUTY_PREFIX.as_bytes());
    let first = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(&first, Err(AppError::Store(StoreError::Unknown))),
        "{first:?}"
    );
    not_now(
        app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "build_on_held_record",
    );
    assert_eq!(told(&mut app).await, [RecordBaseCause::EntryUnverified]);
}

#[tokio::test]
async fn test_own_record_go_ahead_after_the_cause_returns_is_told_again_at_a_rebuild() {
    // The cause goes `EntryUnverified`, `OtherCertificate`, `EntryUnverified`. The host
    // acknowledges exactly the newest event and goes on; a rebuild drops the go-ahead. The
    // older event of the same cause, retained and handed before, doesn't stand for it: the
    // cause is handed again.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    let other = other_keys_cert(&w, &["sample-a"]);
    {
        let mut dispatch = w.dispatch.lock();
        let entry = dispatch.apps.get_mut(&id).unwrap();
        entry.shown_key = None;
        entry.record = Some(record_under(&other).signed().clone());
    }
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    unverifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [
            RecordBaseCause::EntryUnverified,
            RecordBaseCause::OtherCertificate,
            RecordBaseCause::EntryUnverified
        ]
    );
    let newest = restored
        .unacknowledged_events()
        .await
        .unwrap()
        .iter()
        .filter_map(AppEvent::id)
        .max_by_key(|id| id.counter())
        .unwrap();
    restored.ack_event_with(PROTO, newest, &[]).await.unwrap();
    restored.build_on_held_record(newest).await.unwrap();
    restored.take_events();
    restored.reload = true;
    not_now(
        restored
            .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "build_on_held_record",
    );
    assert_eq!(handed(&mut restored), [RecordBaseCause::EntryUnverified]);
}

#[tokio::test]
async fn test_own_record_go_ahead_ends_before_a_verifying_answer_takes_a_kept_renewal() {
    // The user went on over an entry that doesn't verify, and a renewal is listed and kept,
    // not taken while the base is unread. The entry then verifies, with a record under a
    // certificate with other keys. The answer ends the go-ahead before it takes anything:
    // the kept renewal is not signed over the record held, nothing is sent, and the new
    // cause is told.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let old = app.cert().clone();
    drop(app);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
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
    list_renewal(&w, id, &old, &renewed);
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(
        restored.kept_renewal().map(|r| r.hash()),
        Some(renewed.hash())
    );
    assert_eq!(restored.cert().hash(), old.hash());
    let notice = base_unread_told(&mut restored).await;
    restored.build_on_held_record(notice).await.unwrap();
    restored.take_events();
    w.clock.advance_ms(1_000);
    let other = other_keys_cert(&w, &["sample-a"]);
    {
        let mut dispatch = w.dispatch.lock();
        let entry = dispatch.apps.get_mut(&id).unwrap();
        entry.shown_key = None;
        entry.record = Some(record_under(&other).signed().clone());
    }
    let puts = w.app_puts();
    w.clock.advance_ms(1_000);
    let report = restored.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    assert_eq!(restored.cert().hash(), old.hash());
    assert_eq!(restored.state.pending_record, None);
    assert_eq!(causes(report.events), [RecordBaseCause::OtherCertificate]);
}

#[tokio::test]
async fn test_own_record_go_ahead_ends_when_the_entry_is_gone() {
    // The user went on over an entry that doesn't verify; a read then finds no entry, and a
    // later one an entry that doesn't verify again. The go-ahead ended with the first: the
    // gate is closed and the cause is told again, so the user is asked again.
    let w = World::new();
    let store = fault_store();
    let mut app = restored_with_go_ahead(&w, &store).await;
    let id = app.app_id();
    // The restore's own check still outstanding, as while it waits behind a registration at
    // a service a provider change took the app to.
    app.state.restore.as_mut().unwrap().key_checked = false;
    w.dispatch.lock().kept_app_ids.push(id);
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(app.state.base_unread, None);
    w.dispatch.lock().kept_app_ids.retain(|kept| kept != &id);
    // The rebuild the read armed runs first.
    app.publish_record().await.unwrap();
    app.state.restore.as_mut().unwrap().key_checked = false;
    w.clock.advance_ms(1_000);
    let report = app.receive(None).await.unwrap();
    assert_eq!(
        app.state.base_unread,
        Some(RecordBaseCause::EntryUnverified)
    );
    assert_eq!(causes(report.events), [RecordBaseCause::EntryUnverified]);
    not_now(
        app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "build_on_held_record",
    );
}

#[tokio::test]
async fn test_own_record_restore_base_ignores_published_record_ahead_of_clock_tolerance() {
    // At restore, a published record more than CLOCK_TOLERANCE_MS ahead of the device clock
    // is ignored and does not replace the backup's base; once within the tolerance it is
    // taken normally (Dispatch spec 4.2, 12.4).
    use pubky_dispatch_core::records::CLOCK_TOLERANCE_MS;
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let cert = app.cert().clone();
    let accepts = record_of(&app).body().accepts.clone();
    let backed_up_record = app.record().clone();
    drop(app);

    let ahead_time = w.clock.now_ms() + CLOCK_TOLERANCE_MS + 1;
    let mut future_body = AppRecordBody::new(&cert, accepts, ahead_time);
    future_body
        .protocols
        .insert(PROTO.into(), member(json!({ "a": 99 })).unwrap());
    let future_record = AppRecord::sign(&app_keys("wallet"), future_body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(future_record.signed().clone());

    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(restored.record(), &backed_up_record);

    // Advance 1 ms so `ahead_time == now + CLOCK_TOLERANCE_MS`: restoring now takes it.
    w.clock.advance_ms(1);
    let mut restored_within = restored_publishing(&w, &backup).await;
    restored_within.receive(None).await.unwrap();
    assert_eq!(restored_within.record(), future_record.signed());
}

/// A backup at key 0, another copy of the app having registered key 1 since.
async fn backed_up_before_key_1(w: &World) -> ([u8; 16], crate::app::AppBackup) {
    let (app, backup) = backed_up(w).await;
    let id = app.app_id();
    crate::app::tests::other_copy_registers(&w.dispatch, app.cert(), 1);
    (id, backup)
}

#[tokio::test]
async fn test_restore_over_an_unverifiable_entry_registers_above_the_number_named() {
    // The own directory entry doesn't verify, so it shows no key: the restore registers one
    // above the highest it holds and takes the number the refusal gives. The feed is read to
    // its end, and the protocol ends the mode (Dispatch spec 12.4 "Receive keys").
    let w = World::new();
    let (id, backup) = backed_up_before_key_1(&w).await;
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    assert_eq!(restored.receive_key_numbers().last(), Some(&2));
    assert_eq!(taken(&restored), vec![1]);
    assert_eq!(restored.pause(), None);
    // The record's base stays unread until an entry verifies; the restore's end doesn't wait.
    let restore = restored.state.restore.clone().unwrap();
    assert!(!restore.key_checked && !restore.key_open && !restore.key_current);
    assert!(restored.end_reconcile_for(PROTO).await.unwrap());
    assert!(!restored.reconcile_mode());
    assert!(restored.state.restore.is_none());

    verifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.state.base_unread, None);
    assert_eq!(restored.receive_key_numbers().last(), Some(&2));
}

#[tokio::test]
async fn test_restore_takes_the_number_of_a_named_record_that_does_not_verify() {
    // The refusal names a record that doesn't verify: only its number is used, once a read.
    // A wrong one brings another refusal, with nothing handed over; the next read goes on.
    for (named, registered) in [(1, true), (6, false)] {
        let w = World::new();
        let (id, backup) = backed_up_before_key_1(&w).await;
        unverifiable_entry(&w, id);
        let mut restored = restored_publishing(&w, &backup).await;
        let position = restored.cursor();
        let other = other_keys_cert(&w, &["sample-a"]);
        let key = pubky_dispatch_core::keys::ReceiveKey::generate(named).unwrap();
        let record = pubky_dispatch_core::records::ReceiveKeyRecord::sign(
            &app_keys("wallet"),
            &other,
            pubky_dispatch_core::records::ReceiveKeyBody::new(&other, &key),
        )
        .unwrap();
        w.dispatch.fail_next(crate::testing::Fault::Error {
            path: "ops".into(),
            code: ErrorCode::Conflict,
            current: json!({ "receive_key": record.signed() }),
        });
        let read = restored.receive(None).await;
        assert_eq!(read.is_ok(), registered, "{named}: {read:?}");
        assert_eq!(restored.restore_key_open(), !registered);
        if !registered {
            assert_eq!(restored.cursor(), position);
            restored.receive(None).await.unwrap();
        }
        assert_eq!(restored.receive_key_numbers().last(), Some(&2));
        assert_eq!(taken(&restored), vec![1]);
        assert_eq!(restored.pause(), None);
    }
}

/// The `current` of a refusal that names key `n` in a record that doesn't verify, or, without
/// one, as the highest number registered.
fn unverified_number(w: &World, n: u64, in_record: bool) -> serde_json::Value {
    if !in_record {
        return json!({ "receive_key": null, "highest_n": n });
    }
    let cert = other_keys_cert(w, &["sample-a"]);
    let key = pubky_dispatch_core::keys::ReceiveKey::generate(n).unwrap();
    let body = pubky_dispatch_core::records::ReceiveKeyBody::new(&cert, &key);
    // Without the app's signature: only the app itself can make a record that verifies.
    let forged = SignedDoc::from_parts(&body.to_json().unwrap(), &[0; 64]);
    json!({ "receive_key": forged })
}

#[tokio::test]
async fn test_restore_takes_no_number_an_app_never_reaches() {
    // One answer that names a number near the highest the wire format has, unverified: taken,
    // the app would have no number left, at this service or at the next.
    use pubky_dispatch_core::json::MAX_INT;
    for in_record in [true, false] {
        for named in [MAX_INT - 1, MAX_INT] {
            let w = World::new();
            let (id, backup) = backed_up_before_key_1(&w).await;
            unverifiable_entry(&w, id);
            let mut restored = restored_publishing(&w, &backup).await;
            w.dispatch.fail_next(crate::testing::Fault::Error {
                path: "ops".into(),
                code: ErrorCode::Conflict,
                current: unverified_number(&w, named, in_record),
            });
            let read = restored.receive(None).await;
            assert!(read.is_err(), "{in_record} {named}: {read:?}");
            assert!(restored.unused_key_n().unwrap() < 10, "{in_record} {named}");
            restored.receive(None).await.unwrap();
            assert_eq!(restored.receive_key_numbers().last(), Some(&2));
            assert!(restored.rotate().await.unwrap());
            assert_eq!(w.dispatch.app(&id).receive_n, Some(3));
        }
    }
}

#[tokio::test]
async fn test_restore_keeps_no_trace_of_a_number_it_never_registered() {
    // The number an answer names is wrong: the key made above it is refused, and goes with
    // its kid, in memory and in the store.
    for in_record in [true, false] {
        let w = World::new();
        let (id, backup) = backed_up_before_key_1(&w).await;
        unverifiable_entry(&w, id);
        let env = w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>);
        let mut restored = App::restore(env.clone(), w.protocol.clone(), publishing(), &backup)
            .await
            .unwrap();
        w.dispatch.fail_next(crate::testing::Fault::Error {
            path: "ops".into(),
            code: ErrorCode::Conflict,
            current: unverified_number(&w, 6, in_record),
        });
        assert!(restored.receive(None).await.is_err());
        assert_eq!(restored.unused_key_n().unwrap(), 2);
        drop(restored);
        let mut restored = App::load(env, w.protocol.clone(), publishing(), id)
            .await
            .unwrap();
        assert_eq!(restored.unused_key_n().unwrap(), 2);
        restored.receive(None).await.unwrap();
        assert_eq!(restored.receive_key_numbers().last(), Some(&2));
        assert_eq!(taken(&restored), vec![1]);
    }
}

#[tokio::test]
async fn test_restore_does_not_take_its_own_key_for_the_backups() {
    // The entry didn't verify when the restore registered its key, and the answer was lost.
    // The entry then shows that key: whether the backup's was still current isn't known.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    w.dispatch
        .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
    assert!(restored.receive(None).await.is_err());
    assert!(restored.restore_key_open());
    verifiable_entry(&w, id);
    restored.receive(None).await.unwrap();
    let restore = restored.state.restore.clone().unwrap();
    assert!(restore.key_checked && !restore.key_open && !restore.key_current);
    assert_eq!(w.dispatch.app(&id).receive_n, Some(1));
}

#[tokio::test]
async fn test_restore_own_key_under_a_number_of_the_backup_is_not_the_backups() {
    // The backup holds key 1, never registered, and the entry doesn't verify: the restore's
    // own key takes number 1. Shown later, it doesn't say that the backup's was current.
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    app.new_key(1).await.unwrap();
    let backup = app.backup().await.unwrap();
    drop(app);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(w.dispatch.app(&id).receive_n, Some(1));
    verifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    restored.receive(None).await.unwrap();
    let restore = restored.state.restore.clone().unwrap();
    assert!(restore.key_checked && !restore.key_open && !restore.key_current);
}

#[tokio::test]
async fn test_restore_of_a_key_never_sent_still_rotates() {
    // The backup holds key 1, which never reached the service. The restore asks for number 2,
    // the service's next is 1, and its refusal names key 0. So key 2 was never registered,
    // and goes: kept as the newest, it would put every later rotation one number too high.
    for multi_device in [false, true] {
        let w = World::new();
        let mut app = w.join_publishing("wallet").await;
        app.set_multi_device(multi_device).await.unwrap();
        let id = app.app_id();
        app.receive(None).await.unwrap();
        app.new_key(1).await.unwrap();
        let backup = app.backup().await.unwrap();
        drop(app);
        let mut restored = restored_publishing(&w, &backup).await;
        restored.receive(None).await.unwrap();
        assert_eq!(w.dispatch.app(&id).receive_n, Some(1));
        for n in 2..4 {
            assert!(restored.rotate().await.unwrap(), "{n}");
            assert_eq!(w.dispatch.app(&id).receive_n, Some(n));
        }
    }
}

#[tokio::test]
async fn test_restore_keeps_a_registered_key_when_an_earlier_one_is_named() {
    // The refusal names an earlier key, as a service that went back does. The number above it
    // is that of a key the backup holds registered: it stays, and the next read goes on.
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    assert!(app.rotate().await.unwrap());
    let backup = app.backup().await.unwrap();
    let mut restored = restored_publishing(&w, &backup).await;
    let key = pubky_dispatch_core::keys::ReceiveKey::generate(0).unwrap();
    let earlier = pubky_dispatch_core::records::ReceiveKeyRecord::sign(
        &app_keys("wallet"),
        restored.cert(),
        pubky_dispatch_core::records::ReceiveKeyBody::new(restored.cert(), &key),
    )
    .unwrap();
    let kept = restored.state.receive_keys[&1].key.kid;
    w.dispatch.fail_next(crate::testing::Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "receive_key": earlier.signed() }),
    });
    assert!(restored.receive(None).await.is_err());
    assert!(restored.restore_key_open());
    assert_eq!(restored.state.receive_keys[&1].key.kid, kept);
    restored.receive(None).await.unwrap();
    assert_eq!(w.dispatch.app(&app.app_id()).receive_n, Some(2));
    assert_eq!(restored.receive_key_numbers().last(), Some(&2));
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_restore_drops_the_registration_its_backup_had_still_to_send() {
    // The backup holds key 2 with its registration not answered. The restored app registers
    // a key of its own instead, so the copy it came from finds a key it doesn't know.
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    app.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    app.new_key(1).await.unwrap();
    let backup = app.backup().await.unwrap();
    let kept = backup.receive_keys.last().unwrap();
    assert!(!kept.pending.is_empty());
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    // Number 1 was free at the service, so the key that takes it is the restore's.
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
    assert_ne!(restored.state.receive_keys[&1].key.kid, kept.key.kid);
    assert!(!restored.restore_key_open());
    // The copy the backup came from sends its own at last, and pauses.
    assert!(matches!(
        app.rotate().await,
        Err(AppError::Refused(Refusal::Paused))
    ));
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
}
