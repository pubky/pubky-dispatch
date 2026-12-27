//! Records read now, kept copies, and the head an answer was given at.

use super::*;

// -------------------------------------------------------------------------------------
// A record read now, or an earlier copy kept (Dispatch wire 7.4.9)

#[tokio::test]
async fn test_records_fresh_read_after_a_list_ending_at_an_inbox_entry() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("notes");
    let written = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let id = wallet.app_id();
    let (entry, _) = s.w.note(id, "after the record");
    let page = wallet
        .client
        .records(
            &target
                .collection
                .id(&s.w.alice.public(), &s.w.alice.naming_key()),
            None,
            Some(10),
        )
        .await
        .unwrap();
    assert_eq!(page.seq, entry);
    assert!(page.seq > page.head.seq);
    let get = wallet.client.record(&written.key).await.unwrap();
    assert_eq!(get.head, page.head);
    let listed = page.records.iter().find(|r| r.key == written.key).unwrap();
    assert_eq!(get.view.op, listed.op);
    assert_eq!(get.view.revision, listed.revision);
    assert!(
        !wallet
            .list_collection(&target.collection)
            .await
            .unwrap()
            .more
    );
    for reopen in [false, true] {
        if reopen {
            drop(wallet);
            wallet = s.load(id).await.unwrap();
        }
        match wallet.read_record_fresh(&target).await.unwrap() {
            RecordRead::Fresh(record) => {
                assert_eq!(record.version, written.version);
                assert_eq!(ids(record.content.value()), ["a"]);
            }
            other => panic!("read after listing: {other:?}"),
        }
    }
    // A later hosted absence carries a newer chain head even when the key
    // doesn't have a cached row. Remember it across a cold start.
    put_items(&mut phone, &s.target("another"), &["b"]).await;
    assert!(matches!(
        wallet.read_record_fresh(&s.target("absent")).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::NotFound,
            ..
        }
    ));
    drop(wallet);
    let mut wallet = s.load(id).await.unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(page.head.seq),
        forked: false,
    });
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Overtaken { .. },
            ..
        }
    ));
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

#[tokio::test]
async fn test_records_key_read_remembers_a_new_head_after_an_interrupted_list() {
    use crate::app::state::{ChainRecord, key};

    let s = Setup::new();
    let wallet = s.join("wallet").await;
    let id = wallet.app_id();
    drop(wallet);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let mut wallet = App::load(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        id,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    let target = s.target("notes");
    let written = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let (inbox, _) = s.w.note(id, "after the record");
    let earlier = wallet.client.record(&written.key).await.unwrap().head;
    assert!(earlier.seq < inbox);
    assert!(
        !wallet
            .list_collection(&target.collection)
            .await
            .unwrap()
            .more
    );

    put_items(&mut phone, &s.target("another"), &["b"]).await;
    let later = wallet.client.record(&written.key).await.unwrap().head;
    assert!(later.seq > inbox);
    // The page arrives, but the local certificate read fails before its first commit.
    let certs = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone.app_id())
    );
    store.fail_scan(certs.as_bytes(), 0);
    assert!(matches!(
        wallet.list_collection(&target.collection).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert_eq!(wallet.state.chain.as_ref().unwrap().newest, Some(later));
    assert_eq!(
        wallet
            .reader()
            .get::<ChainRecord>(key::CHAIN)
            .await
            .unwrap()
            .unwrap()
            .newest,
        Some(earlier.to_value())
    );

    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    drop(wallet);
    let mut wallet = s.load(id).await.unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Overtaken { .. },
            ..
        }
    ));
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

#[tokio::test]
async fn test_records_read_fresh_tells_a_fresh_read_from_a_kept_copy() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    // Read now.
    match phone.read_record_fresh(&target).await.unwrap() {
        RecordRead::Fresh(record) => assert_eq!(ids(record.content.value()), ["a", "b"]),
        other => panic!("{other:?}"),
    }
    // The wallet drops b, which the phone has seen: the newer write is refused, and the
    // phone keeps its copy.
    put_items(&mut wallet, &target, &["a"]).await;
    match phone.read_record_fresh(&target).await.unwrap() {
        RecordRead::Kept {
            record: Some(record),
            reason: KeptReason::Refused,
        } => assert_eq!(ids(record.content.value()), ["a", "b"]),
        other => panic!("{other:?}"),
    }
    // The Dispatch forgets the record: a 404, and the copy kept.
    s.w.dispatch.lock().shared.records.remove(&key);
    match phone.read_record_fresh(&target).await.unwrap() {
        RecordRead::Kept {
            record: Some(record),
            reason: KeptReason::NotFound,
        } => assert_eq!(ids(record.content.value()), ["a", "b"]),
        other => panic!("{other:?}"),
    }
    // The Dispatch can't be reached: the copy kept.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "records/".into(),
        after: 0,
    });
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(_),
            reason: KeptReason::Unreachable(_),
        }
    ));
    // The read the existing call makes still returns the copy.
    assert!(phone.read_record(&target).await.unwrap().is_some());
}

/// A newer write that fails a check, a value that doesn't open with its key held, keeps
/// the earlier copy.
/// A view that holds another key's write is a failed check of what the service sent, not an
/// answer that says nothing of the record (Dispatch spec 10.3).
#[tokio::test]
async fn test_records_read_fresh_refuses_a_view_with_another_keys_write() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let (target, other) = (s.target("n1"), s.target("n2"));
    let held = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let another = wallet
        .put_record(&other, &value(&["b"]), vec![])
        .await
        .unwrap();
    let shown = raw_view(&wallet, &another.key).await;
    s.w.dispatch.fail_next(Fault::Replace {
        path: "records/".into(),
        member: "op".into(),
        value: shown["op"].clone(),
    });
    assert_eq!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(held),
            reason: KeptReason::Refused,
        }
    );
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

/// A `404` is an absence only to an app with the record's read scope: to another it says
/// nothing of the record, and a record there is refused to it (Dispatch spec 10.3.1).
#[tokio::test]
async fn test_records_read_fresh_without_the_read_scope_is_inconclusive_on_a_404() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut limited = join_scoped(&s, "tablet", &["sample-b"]).await;
    let target = s.target("n1");
    let kept = |reason| RecordRead::Kept {
        record: None,
        reason,
    };
    assert_eq!(
        phone.read_record_fresh(&target).await.unwrap(),
        kept(KeptReason::NotFound)
    );
    assert_eq!(
        limited.read_record_fresh(&target).await.unwrap(),
        kept(KeptReason::Inconclusive)
    );
    put_items(&mut phone, &target, &["a"]).await;
    assert_eq!(
        limited.read_record_fresh(&target).await.unwrap(),
        kept(KeptReason::DispatchRefused {
            code: ErrorCode::PermissionMissing
        })
    );
}

#[tokio::test]
async fn test_records_read_fresh_keeps_a_copy_past_a_write_that_fails_a_check() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    let (_, kind) = phone
        .record_op(&target, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    let OpKind::RecordPut(mut put) = kind else {
        unreachable!("a record op");
    };
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &[3; 32],
        &s.w.alice.public(),
        1,
        "sample-a",
        &put.key,
        &value(&["a", "b"]),
    )
    .unwrap();
    s.w.dispatch
        .app_op(&app_keys("phone"), OpKind::RecordPut(put))
        .unwrap();
    match wallet.read_record_fresh(&target).await.unwrap() {
        RecordRead::Kept {
            record: Some(record),
            reason: KeptReason::Refused,
        } => assert_eq!(ids(record.content.value()), ["a"]),
        other => panic!("{other:?}"),
    }
}

/// A read the Dispatch refuses for good is told apart from one it can't answer for now.
#[tokio::test]
async fn test_records_read_fresh_tells_a_refusal_from_an_unreachable_dispatch() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    // Without the record's read scope: 403 permission_missing.
    assert_eq!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: None,
            reason: KeptReason::DispatchRefused {
                code: ErrorCode::PermissionMissing
            }
        }
    );
    // A 400, for good; a 503, for now.
    s.w.dispatch.fail_next(Fault::Error {
        path: "records/".into(),
        code: ErrorCode::BadRequest,
        current: Value::Null,
    });
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::DispatchRefused {
                code: ErrorCode::BadRequest
            },
            ..
        }
    ));
    s.w.dispatch.fail_next(Fault::Error {
        path: "records/".into(),
        code: ErrorCode::Unavailable,
        current: Value::Null,
    });
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Unreachable(_),
            ..
        }
    ));
}

/// The position of the signed head an answer was verified at, as the scripted Dispatch's
/// chain tip gives it (Dispatch wire 6.7).
fn tip_position(s: &Setup) -> crate::app::FeedPosition {
    crate::app::FeedPosition {
        generation: s.w.dispatch.generation(),
        seq: s.w.dispatch.tip_seq(),
    }
}

/// `allow_list_with_head` gives the position of the head its answer was verified at, not
/// the app's cursor: it moves with the head, and two reads compare in feed order (Dispatch
/// wire 6.7, 7.4.6; Dispatch spec 8.3).
#[tokio::test]
async fn test_admission_allow_list_with_head_gives_the_answers_head() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.keep_peer(&[21; 32]).await.unwrap();
    let (_, first) = app.allow_list_with_head().await.unwrap();
    let first = first.unwrap();
    assert_eq!(first, tip_position(&s));
    app.deny(&[22; 32]).await.unwrap();
    let (list, second) = app.allow_list_with_head().await.unwrap();
    let second = second.unwrap();
    assert_eq!(list.deny, vec![[22; 32]]);
    assert_eq!(second, tip_position(&s));
    assert!(second.seq > first.seq);
    // The app's own writes don't move its cursor: the position is the answer's head.
    assert!(app.cursor().seq < second.seq);
    assert_eq!(
        app.received_order(first, second),
        Some(std::cmp::Ordering::Less)
    );
    // `allow_list` reads the same lists.
    assert_eq!(app.allow_list().await.unwrap(), list);
}

/// An answer verified at an earlier head gives that head's position, which compares
/// before a later read's; an answer without a head gives none (Dispatch wire 6.7, 7.1).
#[tokio::test]
async fn test_admission_allow_list_with_head_earlier_head_compares_before() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.keep_peer(&[21; 32]).await.unwrap();
    let earlier = tip_position(&s);
    app.deny(&[22; 32]).await.unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/allow".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    let (_, old) = app.allow_list_with_head().await.unwrap();
    assert_eq!(old, Some(earlier));
    let (_, now) = app.allow_list_with_head().await.unwrap();
    let now = now.unwrap();
    assert_eq!(now, tip_position(&s));
    assert_eq!(
        app.received_order(earlier, now),
        Some(std::cmp::Ordering::Less)
    );
    s.w.dispatch.fail_next(Fault::Head {
        path: "/allow".into(),
        at: None,
        forked: false,
    });
    let (_, none) = app.allow_list_with_head().await.unwrap();
    assert_eq!(none, None);
    // Without lists.read: refused before anything is sent.
    let mut plain = s.join_with("phone", &[Permission::ReplyAdd]).await;
    let error = plain.allow_list_with_head().await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
}

/// A fresh record read gives the position of the head it was verified at, not the app's
/// cursor; a read verified at an earlier head compares before a later one (Dispatch wire
/// 6.7, 7.4.9; Dispatch spec 8.3).
#[tokio::test]
async fn test_records_read_fresh_with_head_gives_the_answers_head() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    put_items(&mut wallet, &s.target("n2"), &["b"]).await;
    let earlier = tip_position(&s);
    phone.receive(None).await.unwrap();
    // A later write elsewhere moves the head past the phone's cursor.
    put_items(&mut wallet, &s.target("n3"), &["c"]).await;
    // Verified at the head the phone last read, before the later write: that head's
    // position.
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    let (read, old) = phone.read_record_fresh_with_head(&target).await.unwrap();
    assert!(matches!(read, RecordRead::Fresh(_)), "{read:?}");
    let old = old.unwrap();
    assert_eq!(old, earlier);
    let (read, now) = phone.read_record_fresh_with_head(&target).await.unwrap();
    assert!(matches!(read, RecordRead::Fresh(_)), "{read:?}");
    let now = now.unwrap();
    assert_eq!(now, tip_position(&s));
    assert!(now.seq > old.seq);
    assert!(phone.cursor().seq < now.seq);
    assert_eq!(
        phone.received_order(old, now),
        Some(std::cmp::Ordering::Less)
    );
    // `read_record_fresh` reads the same record.
    assert_eq!(phone.read_record_fresh(&target).await.unwrap(), read);
}

/// A `404` gives the position of its own head, for a key the app never held a record at: one
/// verified at an earlier head compares before a later one (Dispatch wire 6.7, 7.4.9;
/// Dispatch spec 8.3).
#[tokio::test]
async fn test_records_read_fresh_with_head_absent_record_gives_the_answers_head() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let absent = s.target("absent");
    let earlier = tip_position(&s);
    put_items(&mut wallet, &s.target("n1"), &["a"]).await;
    let not_found = RecordRead::Kept {
        record: None,
        reason: KeptReason::NotFound,
    };
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    let (read, old) = phone.read_record_fresh_with_head(&absent).await.unwrap();
    assert_eq!(read, not_found);
    assert_eq!(old, Some(earlier));
    let (read, now) = phone.read_record_fresh_with_head(&absent).await.unwrap();
    assert_eq!(read, not_found);
    assert_eq!(now, Some(tip_position(&s)));
    assert!(phone.cursor().seq < tip_position(&s).seq);
    assert_eq!(
        phone.received_order(old.unwrap(), now.unwrap()),
        Some(std::cmp::Ordering::Less)
    );
}

/// A `404` whose head contradicts one seen before at the same `seq` is the Dispatch's fork
/// at once, though the stubs haven't reached either (Dispatch wire 6.7).
#[tokio::test]
async fn test_records_read_fresh_with_head_forked_absence_at_the_newest_head_alarms() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let absent = s.target("absent");
    put_items(&mut wallet, &s.target("n1"), &["a"]).await;
    let (_, head) = phone.read_record_fresh_with_head(&absent).await.unwrap();
    assert_eq!(head, Some(tip_position(&s)));
    assert!(phone.cursor().seq < tip_position(&s).seq);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(tip_position(&s).seq),
        forked: true,
    });
    let read = phone.read_record_fresh_with_head(&absent).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
}

/// A forked head of a `404` between the verified chain and the newest head seen is kept with
/// the read: the app that loads again finds the fork when the stubs reach it (Dispatch wire
/// 6.7; Dispatch spec 10.1).
#[tokio::test]
async fn test_records_read_fresh_with_head_forked_absence_before_the_newest_head_survives_a_load() {
    for forked in [false, true] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let absent = s.target("absent");
        for name in ["n1", "n2"] {
            put_items(&mut wallet, &s.target(name), &["a"]).await;
        }
        phone.read_record_fresh_with_head(&absent).await.unwrap();
        let between = tip_position(&s).seq - 1;
        assert!(phone.cursor().seq < between);
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(between),
            forked,
        });
        phone.read_record_fresh_with_head(&absent).await.unwrap();
        let id = phone.app_id();
        drop(phone);
        let mut phone = s.load(id).await.unwrap();
        let received = phone.receive(None).await;
        assert_eq!(phone.alarm().is_some(), forked, "{received:?}");
    }
}

/// A `404` at a head before the write the app holds says nothing of the record now, so it
/// gives no position; one that covers that write gives its own, beside the copy the app
/// keeps (Dispatch spec 10.3, 10.3.1 "Absence").
#[tokio::test]
async fn test_records_read_fresh_with_head_absence_before_the_held_write_gives_no_position() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let before = tip_position(&s);
    put_items(&mut wallet, &target, &["a"]).await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(before.seq),
        forked: false,
    });
    assert_eq!(
        phone.read_record_fresh_with_head(&target).await.unwrap(),
        (
            RecordRead::Kept {
                record: Some(held),
                reason: KeptReason::Inconclusive
            },
            None
        )
    );
    let (read, head) = phone.read_record_fresh_with_head(&target).await.unwrap();
    assert!(
        matches!(
            read,
            RecordRead::Kept {
                record: Some(_),
                reason: KeptReason::NotFound
            }
        ),
        "{read:?}"
    );
    assert_eq!(head, Some(tip_position(&s)));
}

/// Of the reads that keep the earlier copy, only the one that finds no record gives a
/// position: with every other reason no answer read now confirmed the copy or the absence.
#[tokio::test]
async fn test_records_read_fresh_with_head_kept_read_gives_a_position_only_when_not_found() {
    let (s, mut wallet, mut phone, target, _, older) = Box::pin(older_write_held()).await;
    let another = wallet
        .put_record(&s.target("n2"), &value(&["c"]), vec![])
        .await
        .unwrap();
    let another = raw_view(&wallet, &another.key).await;
    let mut limited = join_scoped(&s, "tablet", &["sample-b"]).await;
    let kept = |(read, head): (RecordRead, Option<crate::app::FeedPosition>)| match read {
        RecordRead::Kept { reason, .. } => (reason, head),
        fresh => panic!("not kept: {fresh:?}"),
    };
    let error = |code, current| Fault::Error {
        path: "/records/".into(),
        code,
        current,
    };

    show_older(&s, &phone, &target, older.clone(), true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(older.seq),
        forked: false,
    });
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert!(matches!(reason, KeptReason::Overtaken { .. }), "{reason:?}");
    assert_eq!(head, None);

    show_older(&s, &phone, &target, older, false);
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert!(matches!(reason, KeptReason::Older(_)), "{reason:?}");
    assert_eq!(head, None);

    s.w.dispatch.fail_next(Fault::Replace {
        path: "/records/".into(),
        member: "op".into(),
        value: another["op"].clone(),
    });
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert_eq!((reason, head), (KeptReason::Refused, None));

    s.w.dispatch
        .fail_next(error(ErrorCode::BadRequest, Value::Null));
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    let code = ErrorCode::BadRequest;
    assert_eq!((reason, head), (KeptReason::DispatchRefused { code }, None));

    // No answer, a `503`, a `404` for an identity the Dispatch doesn't host, and a `404`
    // without a head.
    for fault in [
        Fault::Unreachable {
            path: "/records/".into(),
            after: 0,
        },
        error(ErrorCode::Unavailable, Value::Null),
        error(
            ErrorCode::NotFound,
            pubky_dispatch_core::http::not_hosted_current(),
        ),
        Fault::Head {
            path: "/records/".into(),
            at: None,
            forked: false,
        },
    ] {
        if matches!(fault, Fault::Head { .. }) {
            let key = phone.record_key(&target).unwrap();
            s.w.dispatch.drop_record(&key).unwrap();
        }
        s.w.dispatch.fail_next(fault);
        let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
        assert!(matches!(reason, KeptReason::Unreachable(_)), "{reason:?}");
        assert_eq!(head, None);
    }

    // The same `404`: to an app without the record's read scope, and to one with it.
    let (reason, head) = kept(limited.read_record_fresh_with_head(&target).await.unwrap());
    assert_eq!((reason, head), (KeptReason::Inconclusive, None));
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert_eq!(
        (reason, head),
        (KeptReason::NotFound, Some(tip_position(&s)))
    );
}
