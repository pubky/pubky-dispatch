//! The app's own directory entry that doesn't verify: after a second read that finds it so,
//! the app goes on by itself, once, and overwrites nothing it could have read (Dispatch spec
//! 4.2, 12.4).

use super::restore_base::{
    backed_up, not_now, renew_listed_to, told, unverifiable_entry, verifiable_entry,
};
use super::*;
use crate::app::state::{UnreadEntry, key};
use crate::app::tests::held_cursor::declare_loss;
use crate::app::tests::moves::Router;
use crate::app::{Collection, HeldCursor, RecordBaseCause, RecordTarget};
use crate::client::answers::EntryPart;
use crate::testing::{Retention, ScriptedDispatch};
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::records::{AppCert, ReceiveKeyBody, ReceiveKeyRecord};

/// The entry of `id` shows a record that doesn't verify, whatever the Dispatch holds.
fn unverifiable_record(w: &World, id: [u8; 16]) {
    let mut dispatch = w.dispatch.lock();
    let entry = dispatch.apps.get_mut(&id).unwrap();
    entry.shown_record = entry.receive_key.clone();
}

/// Neither part of the entry of `id` verifies.
fn unverifiable_parts(w: &World, id: [u8; 16]) {
    unverifiable_entry(w, id);
    unverifiable_record(w, id);
}

/// A receive key record with the number `n` that doesn't verify for alice's wallet.
fn unread_key(w: &World, n: u64) -> SignedDoc {
    let keys = app_keys("another app");
    let cert = cert_for(&w.alice, &keys, w.clock.now_ms(), &["sample-a"]);
    let key = ReceiveKey::from_secret(n, [48; 32]);
    let record = ReceiveKeyRecord::sign(&keys, &cert, ReceiveKeyBody::new(&cert, &key));
    record.unwrap().signed().clone()
}

/// How many receive key registrations the Dispatch applied.
fn registrations(w: &World) -> usize {
    registrations_at(&w.dispatch)
}

fn registrations_at(dispatch: &ScriptedDispatch) -> usize {
    dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::ReceiveKeyPut { .. }))
        .count()
}

/// How many records of apps `dispatch` applied.
fn puts_at(dispatch: &ScriptedDispatch) -> usize {
    dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::AppPut { .. }))
        .count()
}

/// Another device of the app signs a later record with the member `value`.
fn signed_later(w: &World, cert: &AppCert, value: Value) -> AppRecord {
    w.clock.advance_ms(1_000);
    let mut body = AppRecordBody::new(cert, vec![], w.clock.now_ms());
    body.protocols.insert(PROTO.into(), member(value).unwrap());
    AppRecord::sign(&app_keys("wallet"), body).unwrap()
}

fn delivers(w: &World, record: &AppRecord) {
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
}

/// A publishing app loaded again, whose first change found its entry not to verify.
async fn loaded_over_a_bad_entry(w: &World, garble: impl Fn(&World, [u8; 16])) -> App {
    let (app, _) = backed_up(w).await;
    let id = app.app_id();
    drop(app);
    garble(w, id);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    not_now(
        app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "doesn't verify",
    );
    app
}

fn protocol_member(app: &App) -> Option<Map<String, Value>> {
    record_of(app).body().protocol(PROTO).cloned()
}

#[tokio::test]
async fn test_own_record_unread_record_is_signed_again_after_a_second_read() {
    // The entry's record doesn't verify, twice in one read: the record held goes again,
    // later, is published, and changes go. The cause is told once, and asks nothing.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let held = record_of(&app);
    drop(app);
    unverifiable_record(&w, id);
    let (puts, keys) = (w.app_puts(), registrations(&w));
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    assert_eq!(w.app_puts(), puts + 1);
    let again = record_of(&restored);
    assert!(again.updated_at() > held.updated_at());
    assert_eq!(again.body().protocols, held.body().protocols);
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
    assert_eq!(w.published(id), Some(bytes_of(restored.record())));
    // The key record verifies, and the restore registered its own: no other goes.
    assert_eq!(registrations(&w), keys + 1);
    assert!(restored.end_reconcile_for(PROTO).await.unwrap());
    w.clock.advance_ms(1_000);
    let change = member(json!({ "a": 2 }));
    restored
        .set_protocol_member(PROTO, change.clone(), None)
        .await
        .unwrap();
    assert_eq!(protocol_member(&restored), change);
    assert_eq!(w.app_puts(), puts + 2);
}

#[tokio::test]
async fn test_own_record_directory_that_never_verifies_gets_one_record_and_one_key() {
    // Neither part of the entry verifies, at any read: one record and one registration go,
    // over several reads, a load, and answers without an entry or with another bad one. The
    // registration of a restore is that one.
    for restore in [false, true] {
        let w = World::new();
        let (app, backup) = backed_up(&w).await;
        let id = app.app_id();
        drop(app);
        unverifiable_entry(&w, id);
        unverifiable_record(&w, id);
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let (mut app, store) = if restore {
            let env = w.env_on(Arc::clone(&store));
            let app = App::restore(env, w.protocol.clone(), publishing(), &backup).await;
            (app.unwrap(), store)
        } else {
            let mut app = w.load_publishing_on(w.store.clone(), id).await;
            not_now(app.update_accepts().await, "doesn't verify");
            (app, w.store.clone() as Arc<dyn StateStore>)
        };
        let (puts, keys) = (w.app_puts(), registrations(&w));
        for read in 0..6 {
            w.clock.advance_ms(1_000);
            match read {
                2 => {
                    drop(app);
                    app = w.load_publishing_on(store.clone(), id).await;
                }
                3 => w.dispatch.fail_next(Fault::Replace {
                    path: "/directory".into(),
                    member: "apps".into(),
                    value: json!([]),
                }),
                4 => {
                    w.dispatch.lock().apps.get_mut(&id).unwrap().shown_key = w.held(id);
                }
                _ => {}
            }
            app.receive(None).await.unwrap();
            assert_eq!(w.app_puts(), puts + 1, "restore {restore}, read {read}");
            assert_eq!(
                registrations(&w),
                keys + 1,
                "restore {restore}, read {read}"
            );
        }
        assert_eq!(told(&mut app).await, [RecordBaseCause::EntryUnverified]);
        // The registration was accepted with its proof: the key is the app's current one.
        assert_eq!(app.receive_key_numbers().last(), Some(&1));
        assert!(app.state.receive_keys[&1].registered);
        app.set_protocol_member(PROTO, member(json!({ "a": 3 })), None)
            .await
            .unwrap();
        assert_eq!(w.app_puts(), puts + 2);
        assert_eq!(app.pause(), None);
        assert_eq!(app.alarm(), None);
    }
}

#[tokio::test]
async fn test_own_record_unread_entry_is_gone_on_from_again_once_one_verified() {
    // The entry verifies after the app went on, and later doesn't again: that is another
    // case, and the app goes on once more.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_entry).await;
    let id = app.app_id();
    let keys = registrations(&w);
    app.receive(None).await.unwrap();
    assert_eq!(registrations(&w), keys + 1);
    verifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(app.state.base_unread, None);
    assert_eq!(app.state.unread_entry, None);
    let kept: Option<UnreadEntry> = app.reader().get(key::UNREAD_ENTRY).await.unwrap();
    assert_eq!(kept, None);
    drop(app);
    unverifiable_entry(&w, id);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    not_now(
        app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
            .await,
        "doesn't verify",
    );
    app.receive(None).await.unwrap();
    assert_eq!(registrations(&w), keys + 2);
}

#[tokio::test]
async fn test_own_record_answer_without_an_entry_keeps_the_one_attempt() {
    // After the app went on, the directory leaves its entry out, and then shows one that
    // doesn't verify again: the app, loaded since, changes its record as it is and goes on
    // no second time.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_parts).await;
    let id = app.app_id();
    let (puts, keys) = (w.app_puts(), registrations(&w));
    app.receive(None).await.unwrap();
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([]),
    });
    app.receive(None).await.unwrap();
    assert_eq!(app.state.base_unread, None);
    drop(app);
    w.clock.advance_ms(1_000);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts + 2, "the first and the change");
    assert_eq!(registrations(&w), keys + 1);
}

#[tokio::test]
async fn test_own_record_one_unread_answer_signs_nothing() {
    // One answer whose entry doesn't verify, and one that does at the end of the same read:
    // the record there is the base, and nothing is signed or registered for it.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let later = signed_later(&w, app.cert(), json!({ "a": 7 }));
    drop(app);
    delivers(&w, &later);
    let (puts, keys) = (w.app_puts(), registrations(&w));
    let mut restored = restored_publishing(&w, &backup).await;
    let record = w.held(id).unwrap();
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([{
            "app_id": pubky_dispatch_core::enc::zbase32_encode(&id),
            "record": record, "receive_key": record,
        }]),
    });
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::EntryUnverified]
    );
    assert_eq!(restored.state.base_unread, None);
    assert_eq!(restored.record(), later.signed());
    assert_eq!(w.app_puts(), puts);
    assert_eq!(registrations(&w), keys + 1, "the restore's own");
}

#[tokio::test]
async fn test_own_record_failed_second_read_decides_nothing() {
    // A read that fails isn't an entry that doesn't verify: nothing is signed, and the next
    // read that gets an answer goes on. The entry's key verifies, so no fresh one goes.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
    let (puts, keys) = (w.app_puts(), registrations(&w));
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 1,
    });
    app.receive(None).await.unwrap_err();
    assert_eq!(w.app_puts(), puts);
    not_now(app.publish_record().await, "doesn't verify");
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(registrations(&w), keys);
}

#[tokio::test]
async fn test_own_record_record_that_verifies_beside_a_bad_key_is_taken() {
    // Only the receive key record of the entry doesn't verify. The later record beside it
    // is another device's: it is taken as the base, never signed over, and a fresh key goes.
    let w = World::new();
    let (app, _) = backed_up(&w).await;
    let id = app.app_id();
    let cert = app.cert().clone();
    drop(app);
    let later = signed_later(&w, &cert, json!({ "a": 7 }));
    delivers(&w, &later);
    unverifiable_entry(&w, id);
    let (puts, keys) = (w.app_puts(), registrations(&w));
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    not_now(app.update_accepts().await, "doesn't verify");
    assert_eq!(app.record(), later.signed(), "taken before any feed");
    app.receive(None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(later.signed()));
    assert_eq!(app.record(), later.signed());
    assert_eq!(w.app_puts(), puts);
    assert_eq!(registrations(&w), keys + 1);
}

#[tokio::test]
async fn test_own_record_goes_on_from_a_later_record_the_feed_shows() {
    // The directory's copy doesn't verify, and the feed shows the later record another
    // device put: the read takes it on the way, and goes on from that one.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let later = signed_later(&w, app.cert(), json!({ "a": 7 }));
    drop(app);
    delivers(&w, &later);
    unverifiable_record(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(protocol_member(&restored), member(json!({ "a": 7 })));
    assert!(record_of(&restored).updated_at() > later.updated_at());
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_waits_for_the_end_of_a_long_feed() {
    // The later record lies past what one read takes: the reads before the feed's end sign
    // nothing, and the one that reaches it goes on from that record.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    let cert = app.cert().clone();
    drop(app);
    for _ in 0..=crate::app::feed::FEED_PAGES_PER_READ {
        w.note(id, "queued");
    }
    let later = signed_later(&w, &cert, json!({ "a": 7 }));
    delivers(&w, &later);
    unverifiable_record(&w, id);
    let puts = w.app_puts();
    let mut restored = restored_publishing(&w, &backup).await;
    restored.config.page_size = 1;
    assert!(restored.receive(None).await.unwrap().more);
    assert_eq!(w.app_puts(), puts);
    while restored.receive(None).await.unwrap().more {
        assert_eq!(w.app_puts(), puts);
    }
    assert_eq!(protocol_member(&restored), member(json!({ "a": 7 })));
    assert_eq!(w.app_puts(), puts + 1);
}

#[tokio::test]
async fn test_own_record_goes_on_from_a_later_published_copy() {
    // The Homeserver has a later record of the app than the one held. While it can't be
    // read nothing is signed; then the app goes on from it.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
    let id = app.app_id();
    let later = signed_later(&w, app.cert(), json!({ "a": 7 }));
    w.homeserver.put(
        w.alice.public(),
        &app_record_path(&id),
        bytes_of(later.signed()),
    );
    let puts = w.app_puts();
    w.homeserver.set_down(true);
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    not_now(app.publish_record().await, "doesn't verify");
    w.homeserver.set_down(false);
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(protocol_member(&app), member(json!({ "a": 7 })));
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_unread_record_beside_another_copys_key_pauses() {
    // The entry's record doesn't verify, and its key is one another copy registered above
    // the app's own: the app pauses, and signs nothing over that copy's record.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
    let (puts, keys) = (w.app_puts(), registrations(&w));
    crate::app::tests::other_copy_registers(&w.dispatch, app.cert(), 1);
    // The step alone: the feed would show the registration first.
    let refused = app.go_on_from_held_record().await;
    assert!(
        matches!(refused, Err(AppError::Refused(Refusal::Paused))),
        "{refused:?}"
    );
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    assert_eq!((w.app_puts(), registrations(&w)), (puts, keys + 1));
}

#[tokio::test]
async fn test_own_record_load_tells_the_cause_that_holds_the_record() {
    // At a load, a cause that holds the record has an event of its own: one retained, or one
    // told then. An entry the app went on over holds nothing, and is told no more.
    let causes = [
        RecordBaseCause::EntryUnverified,
        RecordBaseCause::CertificateRefused,
        RecordBaseCause::OtherCertificate,
    ];
    for (i, cause) in causes.into_iter().enumerate() {
        let other = causes[(i + 1) % causes.len()];
        for went_on in [false, true] {
            for retained in [&[][..], &[cause], &[other]] {
                let w = World::new();
                let mut app = w.join_publishing("wallet").await;
                let id = app.app_id();
                let mut tx = app.tx().unwrap();
                tx.put(key::RECORD_BASE, &cause).unwrap();
                let entry = UnreadEntry { kid: None, went_on };
                tx.put(key::UNREAD_ENTRY, &entry).unwrap();
                for cause in retained {
                    let duty = crate::app::events::Duty::RecordBaseUnread { cause: *cause };
                    app.keep_duty(&mut tx, duty).unwrap();
                }
                app.commit(tx).await.unwrap();
                drop(app);
                let mut app = w.load_publishing_on(w.store.clone(), id).await;
                let holds = cause != RecordBaseCause::EntryUnverified || !went_on;
                let row = format!("{cause:?}, went on {went_on}, retained {retained:?}");
                assert_eq!(app.record_base_known().is_err(), holds, "{row}");
                let mut expected = retained.to_vec();
                if holds && !expected.contains(&cause) {
                    expected.push(cause);
                }
                assert_eq!(told(&mut app).await, expected, "{row}");
            }
        }
    }
}

#[tokio::test]
async fn test_own_record_first_look_reads_the_key_beside_an_unread_record() {
    // Another copy took over, and the record it put doesn't verify here: the key beside it
    // does, so the copy left behind pauses at its first write, before it changes anything.
    let w = World::new();
    let (app, _) = backed_up(&w).await;
    let id = app.app_id();
    crate::app::tests::other_copy_registers(&w.dispatch, app.cert(), 1);
    drop(app);
    unverifiable_record(&w, id);
    let puts = w.app_puts();
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    let refused = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await;
    assert!(
        matches!(refused, Err(AppError::Refused(Refusal::Paused))),
        "{refused:?}"
    );
    assert_eq!(w.app_puts(), puts);
}

#[tokio::test]
async fn test_own_record_conflict_reads_the_key_beside_an_unread_record() {
    // A registration is refused with no key named, and the entry's record doesn't verify:
    // the key beside it does, and shows that another copy took over.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
    crate::app::tests::other_copy_registers(&w.dispatch, app.cert(), 1);
    match app.conflict_receive_key(&json!({})).await.unwrap() {
        EntryPart::Verified(read) => assert_eq!(read.n(), 1),
        other => panic!("not the key beside the record: {other:?}"),
    }
}

#[tokio::test]
async fn test_own_record_conflict_naming_a_bad_key_ends_the_one_attempt() {
    // The fresh key is refused for a later one that can't be read: the attempt ends without
    // failing the reads, and isn't made again.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_entry).await;
    let keys = registrations(&w);
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "receive_key": unread_key(&w, 1) }),
    });
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
        assert_eq!(registrations(&w), keys);
        assert!(!app.state.rotation.due_now);
    }
    // An earlier send may have been applied: the key stays held, to open what it receives.
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_own_record_goes_on_without_a_record_whose_expiry_passed() {
    // The protocol's fixed expiry passed, so the record held can't be signed again as it
    // is: the read goes on without it, and the protocol's next change replaces the entry.
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let expiry = w.clock.now_ms() + 5_000;
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), Some(expiry))
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    drop(app);
    unverifiable_record(&w, id);
    w.clock.advance_ms(10_000);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    not_now(app.update_accepts().await, "doesn't verify");
    let puts = w.app_puts();
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert_eq!(w.app_puts(), puts + 1);
}

#[tokio::test]
async fn test_own_record_going_on_survives_a_failed_commit_and_a_lost_answer() {
    // The step's commit fails: nothing went, and the next read makes it. The answer to its
    // `app.put` is lost: the same record goes again, and no other.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_record(&w, id);
    let puts = w.app_puts();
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
    store.fail_put_once(key::PENDING_RECORD.as_bytes());
    restored.receive(None).await.unwrap_err();
    assert_eq!(w.app_puts(), puts);
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    restored.receive(None).await.unwrap_err();
    assert_eq!(w.app_puts(), puts + 1);
    let went = w.held(id);
    restored.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id), went);
    assert_eq!(went.as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_listed_renewal_waits_for_the_second_read() {
    // A renewal the app runs with is listed since the backup, and the app's entry doesn't
    // verify: its record would build on the record held, so it is taken only once the app
    // went on from that record.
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
    unverifiable_record(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(restored.cert().hash(), old.hash());
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_restore_behind_a_reduction_goes_on_over_an_unread_entry() {
    // A renewal took a scope since the backup, so the service takes the restore's key only
    // once a record carries that renewal, and the app's entry doesn't verify, its record or
    // the key beside it: the app goes on from the record it holds before it registers.
    for garble in [unverifiable_record, unverifiable_entry] {
        let w = World::new();
        let request = w.approve(&app_keys("wallet"), &["sample-a", "sample-b"]);
        let mut app = App::join(w.env(), w.protocol.clone(), publishing(), request)
            .await
            .unwrap();
        let id = app.app_id();
        w.clock.advance_ms(1_000);
        app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
            .await
            .unwrap();
        let backup = app.backup().await.unwrap();
        garble(&w, id);
        w.clock.advance_ms(1_000);
        let renewed = crate::app::tests::flows::renew_listed(&w, &app);
        drop(app);
        assert!(w.dispatch.app(&id).receive_key.is_none());
        let puts = w.app_puts();
        let mut restored = restored_publishing(&w, &backup).await;
        restored.receive(None).await.unwrap();
        assert_eq!(restored.cert().hash(), renewed.hash());
        assert!(!restored.restore_key_open());
        assert_eq!(w.dispatch.app(&id).receive_n, Some(1));
        assert_eq!(w.held(id).as_ref(), Some(restored.record()));
        assert_eq!(protocol_member(&restored), member(json!({ "a": 1 })));
        assert_eq!(w.app_puts(), puts + 1);
        assert!(restored.end_reconcile_for(PROTO).await.unwrap());
    }
}

/// The next registration is refused, naming a key the app can't read.
fn refuses_with_an_unread_key(dispatch: &ScriptedDispatch, named: Option<&SignedDoc>) {
    dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "receive_key": named }),
    });
}

#[tokio::test]
async fn test_rotation_refused_with_an_unread_key_is_not_sent_again() {
    // A rotation that came due by itself is refused for a later key that can't be read: no
    // read sends that registration again, and the next rotation goes above it, an interval
    // later.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_entry).await;
    let id = app.app_id();
    let rotation_ms = publishing().rotation_ms();
    app.receive(None).await.unwrap();
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
    w.note(id, "opens the key");
    app.receive(None).await.unwrap();
    assert!(app.state.rotation.opened_since);
    w.clock.advance_ms(rotation_ms);
    refuses_with_an_unread_key(&w.dispatch, Some(&unread_key(&w, 2)));
    let keys = registrations(&w);
    app.receive(None).await.unwrap();
    assert_eq!(app.receive_key_numbers().last(), Some(&2));
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        let report = app.receive(None).await.unwrap();
        // Nor does one try the number after it.
        let lost = |event: &AppEvent| matches!(event, AppEvent::RotationLost { .. });
        assert!(!report.events.iter().any(lost));
    }
    assert_eq!(registrations(&w), keys);
    // Sent again, the key would be registered. It stays held: an earlier send may have been
    // applied.
    let held = &app.state.receive_keys[&2];
    assert!(!held.registered && held.pending.is_empty());
    refuses_with_an_unread_key(&w.dispatch, Some(&unread_key(&w, 3)));
    w.clock.advance_ms(rotation_ms);
    app.receive(None).await.unwrap();
    assert_eq!(app.receive_key_numbers().last(), Some(&3));
    assert!(!app.state.receive_keys[&3].registered);
    assert_eq!(app.pause(), None);
}

#[tokio::test]
async fn test_rotation_after_a_reduction_ends_only_for_a_later_key() {
    // The app went on over an entry whose record doesn't verify. A renewal then takes a
    // scope, which cuts off its key 0, and the rotation it makes due is refused. Only a key
    // with a higher number, named by the answer or shown by the entry, has replaced the one
    // cut off: then the rotation is over. Otherwise it stays due, and goes at the next read.
    for (named, shown, ends) in [
        (None, None, false),
        (Some(None), None, false),
        (Some(Some(0)), Some(0), false),
        (Some(Some(1)), None, true),
        (None, Some(1), true),
    ] {
        let row = format!("named {named:?}, shown {shown:?}");
        let w = World::new();
        let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
        let id = app.app_id();
        app.receive(None).await.unwrap();
        assert!(app.state.unread_entry.unwrap().went_on);
        {
            let mut dispatch = w.dispatch.lock();
            let entry = dispatch.apps.get_mut(&id).unwrap();
            entry.receive_key = None;
            entry.shown_key = shown.map(|n| unread_key(&w, n));
        }
        app.state.rotation.due_now = true;
        let mut tx = app.tx().unwrap();
        tx.put(key::ROTATION, &app.state.rotation).unwrap();
        app.commit(tx).await.unwrap();
        // One without a number is the app's own record.
        let named = named.map(|n| n.map_or_else(|| w.held(id).unwrap(), |n| unread_key(&w, n)));
        refuses_with_an_unread_key(&w.dispatch, named.as_ref());
        let keys = registrations(&w);
        w.clock.advance_ms(1_000);
        let read = app.receive(None).await;
        if ends {
            read.unwrap();
        } else {
            let refused = matches!(read, Err(AppError::InvalidData(_)));
            assert!(refused, "{row}: {read:?}");
        }
        assert_eq!(app.state.rotation.due_now, !ends, "{row}");
        w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
        assert!(!app.state.rotation.due_now, "{row}");
        assert_eq!(registrations(&w), keys + usize::from(!ends), "{row}");
    }
}

/// An app that publishes, then a provider loss to a service where another copy put the app's
/// record: neither part of the app's entry there verifies. The app is loaded 10 seconds
/// later, after its member expired when it `expires`: the record can't be signed again as it
/// is.
async fn lost_over_a_bad_entry(
    w: &World,
    router: &Router,
    expires: bool,
) -> (App, Arc<ScriptedDispatch>) {
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let env = router.env(w, w.store.clone());
    let mut app = App::join(env, w.protocol.clone(), publishing(), request)
        .await
        .unwrap();
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    let expiry = expires.then(|| w.clock.now_ms() + 5_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), expiry)
        .await
        .unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
    let record = app.record().clone();
    drop(app);
    let next = declare_loss(w, router);
    next.app_op(
        &app_keys("wallet"),
        OpKind::AppPut {
            record: record.clone(),
        },
    )
    .unwrap();
    {
        let mut dispatch = next.lock();
        let entry = dispatch.apps.get_mut(&id).unwrap();
        entry.shown_key = Some(record);
        entry.shown_record = w.dispatch.app(&id).receive_key;
    }
    w.dispatch.lock().not_hosted_unpinned = true;
    w.clock.advance_ms(10_000);
    let env = router.env(w, w.store.clone());
    let mut app = App::load(env, w.protocol.clone(), publishing(), id)
        .await
        .unwrap();
    app.refresh_identity().await.unwrap();
    (app, next)
}

#[tokio::test]
async fn test_loss_refused_with_an_unread_key_goes_on() {
    // The recovering service holds a key of the app that this build can't read, and the
    // registration is refused for it: the record goes alone, the app keeps the key it made,
    // and the recovery comes to its end.
    let w = World::new();
    let router = Router::of(&w);
    let (mut app, next) = lost_over_a_bad_entry(&w, &router, true).await;
    let id = app.app_id();
    refuses_with_an_unread_key(&next, Some(&unread_key(&w, 1)));
    let mut events = Vec::new();
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        events.extend(app.receive(None).await.unwrap().events);
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, AppEvent::ProviderRecovered { .. })),
        "{events:?}"
    );
    assert_eq!(app.cursor().generation, 2);
    assert_eq!(app.receive_key_numbers().last(), Some(&1));
    assert!(!app.state.receive_keys[&1].registered);
    assert_eq!(app.pause(), None);
    assert_eq!(next.app(&id).record.as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_loss_does_not_take_the_published_copy_for_an_accepted_record() {
    // The copy on the Homeserver is from before the loss: the recovering service hasn't
    // accepted it, so while the registration there fails nothing says it has.
    let w = World::new();
    let router = Router::of(&w);
    let (mut app, next) = lost_over_a_bad_entry(&w, &router, true).await;
    for _ in 0..2 {
        next.fail_next(Fault::Unreachable {
            path: "ops".into(),
            after: 0,
        });
        w.clock.advance_ms(1_000);
        assert!(app.receive(None).await.is_err());
        assert_eq!(app.cursor().generation, 2);
        assert_eq!(app.state.accepted, None);
        assert_eq!(app.state.pending_publish, None);
    }
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(app.state.accepted.as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_loss_sends_the_record_and_the_key_it_goes_on_with_once() {
    // The app goes on over the entry before it registers at the recovering service: the
    // registration carries the record signed again and the fresh key, and neither goes a
    // second time.
    let w = World::new();
    let router = Router::of(&w);
    let (mut app, next) = lost_over_a_bad_entry(&w, &router, false).await;
    let puts = puts_at(&next);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
    }
    assert_eq!(app.cursor().generation, 2);
    assert_eq!(puts_at(&next), puts + 1);
    assert_eq!(registrations_at(&next), 1);
    assert_eq!(app.state.pending_record, None);
    assert_eq!(app.state.accepted.as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_loss_to_a_directory_that_never_verifies_still_lists() {
    // The recovering service never shows a record of the app this build can verify: the
    // listings owed there end all the same, over the one record the app registered with.
    let w = World::new();
    with_a_collection(&w);
    let router = Router::of(&w);
    let (mut app, next) = lost_over_a_bad_entry(&w, &router, false).await;
    let puts = puts_at(&next);
    for _ in 0..3 {
        for _ in 0..3 {
            w.clock.advance_ms(1_000);
            app.receive(None).await.unwrap();
        }
        assert_eq!(app.cursor().generation, 2);
        assert!(!app.listing_owed().await.unwrap());
        assert_eq!(puts_at(&next), puts + 1);
        next.push_missed(3, START, START + 1);
    }
}

#[tokio::test]
async fn test_restore_takes_a_key_its_feed_no_longer_shows() {
    // Another copy registered key 1 since the backup, and the service dropped that part of
    // its chain. The entry shows the key beside a record that doesn't verify, or neither
    // part verifies and only the refusal of the restore's own key names it: the restore
    // takes it as the app's own, registers above it, and tells it.
    for garble in [unverifiable_record, unverifiable_parts] {
        let w = World::new();
        let (app, backup) = backed_up(&w).await;
        let id = app.app_id();
        crate::app::tests::other_copy_registers(&w.dispatch, app.cert(), 1);
        drop(app);
        let registered = w.dispatch.tip_seq();
        let phone = w.other_app(
            "phone",
            &[pubky_dispatch_core::scopes::Permission::ListsManage],
        );
        w.clock.advance_ms(60_000);
        w.dispatch.set_retention(Some(Retention {
            checkpoint_behind: 1,
            cursor_hold_ms: 1,
            ..Retention::default()
        }));
        for i in 0..6 {
            let deny = OpKind::DenyPut { pubky: [i; 32] };
            w.dispatch.app_op(&phone, deny).unwrap();
        }
        garble(&w, id);
        let mut restored = restored_publishing(&w, &backup).await;
        let mut events = Vec::new();
        for _ in 0..3 {
            w.clock.advance_ms(1_000);
            events.extend(restored.receive(None).await.unwrap().events);
        }
        assert!(w.dispatch.retained().1 >= registered);
        assert_eq!(crate::app::tests::elsewhere(&events), [(1, None)]);
        assert_eq!(taken(&restored), [1]);
        assert_eq!(restored.receive_key_numbers().last(), Some(&2));
        assert_eq!(restored.pause(), None);
    }
}

#[tokio::test]
async fn test_restore_with_its_key_current_beside_an_unread_record_is_clean() {
    // Nothing was passed since the backup, and its key is the one the entry shows: that the
    // record beside it doesn't verify says nothing of the held cursor.
    let w = World::new();
    let (mut app, _) = backed_up(&w).await;
    let id = app.app_id();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    drop(app);
    unverifiable_record(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.refresh_identity().await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_own_record_unread_entry_is_read_twice_in_one_read() {
    // A read after a load with a record to send reads the entry for it, and a second time at
    // the end of its feed, not a third.
    let w = World::new();
    let (mut app, _) = backed_up(&w).await;
    let id = app.app_id();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap_err();
    assert!(app.state.pending_record.is_some());
    drop(app);
    unverifiable_record(&w, id);
    let router = Router::of(&w);
    let env = router.env(&w, w.store.clone());
    let mut app = App::load(env, w.protocol.clone(), publishing(), id)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    let log = router.log();
    let reads = log
        .iter()
        .filter(|line| line.contains("/directory"))
        .count();
    assert_eq!(reads, 2, "{log:?}");
    assert_eq!(protocol_member(&app), member(json!({ "a": 2 })));
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_fresh_key_goes_while_the_published_copy_cannot_be_read() {
    // Neither part of the entry verifies, and the Homeserver can't be read: only the changes
    // of the record wait for it, the fresh key doesn't.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_parts).await;
    let (puts, keys) = (w.app_puts(), registrations(&w));
    w.homeserver.set_down(true);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
        assert_eq!((w.app_puts(), registrations(&w)), (puts, keys + 1));
    }
    not_now(app.publish_record().await, "doesn't verify");
    w.homeserver.set_down(false);
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!((w.app_puts(), registrations(&w)), (puts + 1, keys + 1));
}

#[tokio::test]
async fn test_restore_loaded_after_going_on_reads_the_entry_first() {
    // A restored app went on over an entry of which neither part verifies, and is loaded
    // again. Another device's record came since, in an entry that verifies: the first change
    // reads it, and is built on it.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_parts(&w, id);
    let store = Arc::new(MemoryStore::new());
    let env = w.env_on(store.clone() as Arc<dyn StateStore>);
    let mut app = App::restore(env, w.protocol.clone(), publishing(), &backup)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    assert!(app.state.unread_entry.unwrap().went_on);
    let cert = app.cert().clone();
    drop(app);
    w.clock.advance_ms(1_000);
    let mut body = AppRecordBody::new(&cert, vec![], w.clock.now_ms());
    body.protocols.insert("calendar".into(), Map::new());
    delivers(&w, &AppRecord::sign(&app_keys("wallet"), body).unwrap());
    verifiable_entry(&w, id);
    w.clock.advance_ms(1_000);
    let mut app = w.load_publishing_on(store, id).await;
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert!(record_of(&app).body().protocol("calendar").is_some());
    assert_eq!(protocol_member(&app), member(json!({ "a": 2 })));
}

#[tokio::test]
async fn test_own_record_renewal_is_built_over_a_record_beside_a_bad_key() {
    // The entry shows another device's record under a renewal the app refused, beside a key
    // that doesn't verify. The renewal the signer lists next is taken, and its record is
    // built over the one shown.
    let w = World::new();
    let (app, backup) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    w.clock.advance_ms(1_000);
    let refused = renew_listed_to(&w, id, &["sample-a", "news"]);
    let theirs = signed_later(&w, &refused, json!({ "a": 7 }));
    delivers(&w, &theirs);
    unverifiable_entry(&w, id);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    assert_eq!(
        told(&mut restored).await,
        [RecordBaseCause::CertificateRefused]
    );
    w.clock.advance_ms(1_000);
    let runs = renew_listed_to(&w, id, &["sample-a"]);
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.cert().hash(), runs.hash());
    assert_eq!(protocol_member(&restored), member(json!({ "a": 7 })));
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
}

#[tokio::test]
async fn test_own_record_superseding_record_beside_a_bad_key_is_taken() {
    // A kept record is refused with no record named, and the entry shows another device's
    // later one beside a key that doesn't verify: that one is taken.
    let w = World::new();
    let (mut app, _) = backed_up(&w).await;
    let id = app.app_id();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap_err();
    let later = signed_later(&w, app.cert(), json!({ "a": 3 }));
    delivers(&w, &later);
    unverifiable_entry(&w, id);
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    app.receive(None).await.unwrap();
    assert_eq!(app.record(), later.signed());
    assert_eq!(app.state.pending_record, None);
}

#[tokio::test]
async fn test_own_record_answer_without_an_entry_forgets_one_not_gone_on_over() {
    // An entry that doesn't verify is met, then the answer has none: one met later is a new
    // one, compared with the receive key the app has then.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_entry).await;
    let met = app.state.unread_entry.unwrap();
    assert_eq!((met.kid, met.went_on), (app.current_kid(), false));
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([]),
    });
    app.receive(None).await.unwrap();
    assert_eq!(app.state.unread_entry, None);
    let kept: Option<UnreadEntry> = app.reader().get(key::UNREAD_ENTRY).await.unwrap();
    assert_eq!(kept, None);
}

#[tokio::test]
async fn test_own_record_goes_on_over_no_other_copy_signed_at_the_same_time() {
    // The Homeserver holds a record of the app under a certificate it doesn't present,
    // signed in the same millisecond as the one held: nothing is signed over it.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
    let id = app.app_id();
    let at = record_of(&app).updated_at();
    let cert = cert_for(&w.alice, &app_keys("wallet"), at, &["sample-a", "news"]);
    let copy = AppRecord::sign(&app_keys("wallet"), AppRecordBody::new(&cert, vec![], at));
    w.homeserver.put(
        w.alice.public(),
        &app_record_path(&id),
        bytes_of(copy.unwrap().signed()),
    );
    let puts = w.app_puts();
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    not_now(app.publish_record().await, "doesn't verify");
}

/// A collection the app reads, registered: a restore, and a `missed` item, owe a listing
/// of it.
fn with_a_collection(w: &World) -> Collection {
    let policy = Policy::new("sample-a", &["sample-a"]);
    let collection = Collection::new("sample.items", policy);
    let registered = vec![collection.clone()];
    *w.protocol.collections.lock().unwrap() = registered;
    collection
}

#[tokio::test]
async fn test_restore_lists_beside_an_unread_entry() {
    // The restore owes a listing, which the feed waits for, and the listing waits for the
    // app's own record. A record beside a bad key is enough. One that doesn't verify is
    // gone on over there, once: the listing counts the record the Dispatch accepted, now
    // and whenever another one is owed, whatever the directory still shows.
    for (garble, again) in [
        (unverifiable_entry as fn(&World, [u8; 16]), 0),
        (unverifiable_record, 1),
        (unverifiable_parts, 1),
    ] {
        let w = World::new();
        with_a_collection(&w);
        let (app, backup) = backed_up(&w).await;
        let id = app.app_id();
        drop(app);
        garble(&w, id);
        let (puts, keys) = (w.app_puts(), registrations(&w));
        let mut restored = restored_publishing(&w, &backup).await;
        assert!(restored.listing_owed().await.unwrap());
        restored.receive(None).await.unwrap();
        assert!(!restored.listing_owed().await.unwrap());
        assert_eq!(w.app_puts(), puts + again);
        assert_eq!(w.held(id).as_ref(), Some(restored.record()));
        assert!(restored.end_reconcile_for(PROTO).await.unwrap());
        for _ in 0..3 {
            w.clock.advance_ms(1_000);
            w.note(id, "moves the head on");
            w.dispatch.push_missed(3, START, START + 1);
            restored.receive(None).await.unwrap();
            restored.receive(None).await.unwrap();
            assert!(!restored.listing_owed().await.unwrap());
        }
        assert_eq!(w.app_puts(), puts + again);
        assert_eq!(registrations(&w), keys + 1);
        w.clock.advance_ms(1_000);
        let change = member(json!({ "a": 2 }));
        restored
            .set_protocol_member(PROTO, change.clone(), None)
            .await
            .unwrap();
        assert_eq!(protocol_member(&restored), change);
    }
}

#[tokio::test]
async fn test_own_record_entry_is_gone_on_over_for_a_listing_after_a_load() {
    // No restore: a `missed` item owes the listing, and the listing is the first to read
    // the app's entry since the load.
    let w = World::new();
    with_a_collection(&w);
    let (app, _) = backed_up(&w).await;
    let id = app.app_id();
    drop(app);
    unverifiable_record(&w, id);
    w.dispatch.push_missed(3, START, START + 1);
    let puts = w.app_puts();
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
    }
    w.clock.advance_ms(1_000);
    assert!(!app.receive(None).await.unwrap().more);
    assert!(!app.listing_owed().await.unwrap());
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_entry_is_gone_on_over_for_a_listing_of_a_running_app() {
    // The app reads, and only then its entry stops verifying: the listing a `missed` item
    // owes meets it, the app goes on over it once, and what comes after is handed over.
    let w = World::new();
    let collection = with_a_collection(&w);
    let (mut app, _) = backed_up(&w).await;
    let id = app.app_id();
    // The chain moves on, so the next listing looks at the entry again.
    let target = RecordTarget::new(collection, b"key");
    app.put_record(&target, b"{}", vec![]).await.unwrap();
    assert!(!app.receive_known(None).await.unwrap().more);
    unverifiable_record(&w, id);
    w.dispatch.push_missed(3, START, START + 1);
    let (note, _) = w.note(id, "after the missed item");
    let puts = w.app_puts();
    let mut events = Vec::new();
    let mut more = true;
    for _ in 0..4 {
        w.clock.advance_ms(1_000);
        let report = app.receive_known(None).await.unwrap();
        events.extend(report.events);
        more = report.more;
    }
    assert!(!more);
    assert!(!app.listing_owed().await.unwrap());
    assert!(
        crate::app::tests::flows::received(&events, note),
        "{events:?}"
    );
    assert_eq!(w.app_puts(), puts + 1);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    // Another listing signs nothing more, and an entry that verifies ends it.
    w.dispatch.push_missed(3, START, START + 1);
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        app.receive_known(None).await.unwrap();
    }
    assert!(!app.listing_owed().await.unwrap());
    assert_eq!(w.app_puts(), puts + 1);
    verifiable_entry(&w, id);
    app.receive_known(None).await.unwrap();
    assert_eq!(
        (app.state.base_unread, app.state.unread_entry),
        (None, None)
    );
    assert_eq!(w.app_puts(), puts + 1);
}

#[tokio::test]
async fn test_own_record_listing_beside_a_bad_key_leaves_it_to_the_feeds_end() {
    // The record verifies, so nothing of the app's holds the listing: one of more pages than
    // a read takes doesn't bring the going on forward, which waits for the feed's end.
    let w = World::new();
    let collection = with_a_collection(&w);
    let (mut app, _) = backed_up(&w).await;
    let id = app.app_id();
    for n in 0..=crate::app::LISTING_PAGES_PER_READ {
        let target = RecordTarget::new(collection.clone(), &n.to_be_bytes());
        app.put_record(&target, b"{}", vec![]).await.unwrap();
    }
    let backup = app.backup().await.unwrap();
    drop(app);
    unverifiable_entry(&w, id);
    w.dispatch.lock().max_page_bytes = 1;
    let mut restored = restored_publishing(&w, &backup).await;
    assert!(restored.receive(None).await.unwrap().more);
    assert!(restored.listing_owed().await.unwrap());
    let went_on = |app: &App| app.state.unread_entry.unwrap().went_on;
    assert!(!went_on(&restored));
    let mut reads = 1;
    while restored.receive(None).await.unwrap().more {
        reads += 1;
        assert!(reads < 8, "the feed ends");
    }
    assert!(!restored.listing_owed().await.unwrap());
    assert!(went_on(&restored));
}

#[tokio::test]
async fn test_own_record_listing_signs_nothing_once_paused_or_alarmed() {
    // An app that another copy took over pauses before it goes on for the listing, and one
    // stopped on an alarm asks its service nothing: neither signs.
    for paused in [true, false] {
        let w = World::new();
        with_a_collection(&w);
        let mut app = loaded_over_a_bad_entry(&w, unverifiable_record).await;
        let cert = app.cert().clone();
        w.note(app.app_id(), "moves the head on");
        w.dispatch.push_missed(3, START, START + 1);
        if paused {
            crate::app::tests::other_copy_registers(&w.dispatch, &cert, 1);
        } else {
            let alarm = crate::app::Alarm::Rollback {
                reason: "test".into(),
            };
            let mut tx = app.tx().unwrap();
            tx.put(key::ALARM, &alarm).unwrap();
            app.commit(tx).await.unwrap();
            app.state.alarm = Some(alarm);
        }
        let (puts, keys) = (w.app_puts(), registrations(&w));
        for _ in 0..3 {
            w.clock.advance_ms(1_000);
            let _ = app.receive(None).await;
        }
        assert_eq!(
            (app.pause().is_some(), app.state.alarm.is_some()),
            (paused, !paused)
        );
        assert_eq!((w.app_puts(), registrations(&w)), (puts, keys));
        assert_eq!(app.state.pending_record, None);
        let went_on = app.state.unread_entry.is_some_and(|entry| entry.went_on);
        assert!(!went_on);
    }
}

#[tokio::test]
async fn test_own_record_goes_on_later_than_the_time_an_unread_record_names() {
    // The Dispatch takes only a record later than the one it holds, which this build can't
    // verify but which names its time. A time readers wouldn't take isn't followed.
    for (ahead, followed) in [(60_000, true), (3_600_000, false)] {
        let w = World::new();
        let (app, backup) = backed_up(&w).await;
        let id = app.app_id();
        let mut body = record_of(&app).body().clone();
        drop(app);
        let named = w.clock.now_ms() + ahead;
        body.updated_at = named;
        let unread = SignedDoc::from_parts(&body.to_json().unwrap(), &[0; 64]);
        w.dispatch.lock().apps.get_mut(&id).unwrap().shown_record = Some(unread);
        let puts = w.app_puts();
        let mut restored = restored_publishing(&w, &backup).await;
        restored.receive(None).await.unwrap();
        assert_eq!(w.app_puts(), puts + 1);
        assert_eq!(record_of(&restored).updated_at() > named, followed);
    }
}
