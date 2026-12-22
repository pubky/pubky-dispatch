//! The app's own directory entry that doesn't verify: after a second read that finds it so,
//! the app goes on by itself, once, and overwrites nothing it could have read (Dispatch spec
//! 4.2, 12.4).

use super::restore_base::{backed_up, not_now, told, unverifiable_entry, verifiable_entry};
use super::*;
use crate::app::RecordBaseCause;
use crate::app::state::{UnreadEntry, key};
use pubky_dispatch_core::records::AppCert;

/// The entry of `id` shows a record that doesn't verify, whatever the Dispatch holds.
fn unverifiable_record(w: &World, id: [u8; 16]) {
    let mut dispatch = w.dispatch.lock();
    let entry = dispatch.apps.get_mut(&id).unwrap();
    entry.shown_record = entry.receive_key.clone();
}

/// How many receive key registrations the Dispatch applied.
fn registrations(w: &World) -> usize {
    w.dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::ReceiveKeyPut { .. }))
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
    let mut app = loaded_over_a_bad_entry(&w, |w, id| {
        unverifiable_entry(w, id);
        unverifiable_record(w, id);
    })
    .await;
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
                let entry = UnreadEntry {
                    key_n: Some(0),
                    went_on,
                };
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
    let read = app.conflict_receive_key(&json!({})).await.unwrap();
    assert_eq!(read.n(), 1);
}

#[tokio::test]
async fn test_own_record_conflict_naming_a_bad_key_ends_the_one_attempt() {
    // The fresh key is refused, and the refusal and the directory name one that can't be
    // read: the attempt ends without failing the reads, and isn't made again.
    let w = World::new();
    let mut app = loaded_over_a_bad_entry(&w, unverifiable_entry).await;
    let id = app.app_id();
    let keys = registrations(&w);
    w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "receive_key": w.held(id) }),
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
