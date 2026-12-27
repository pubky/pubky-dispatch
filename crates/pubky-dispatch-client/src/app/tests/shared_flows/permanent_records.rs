//! Permanent records: a delete or absence raises the alarm.

use super::*;

/// A setup whose protocol has [`items`] and [`kept_items`], with one record written in each
/// by the wallet and taken by the phone: the setup, the wallet, the phone, and the two
/// targets, the ordinary one first.
async fn with_kept_records() -> (Setup, App, App, RecordTarget, RecordTarget) {
    let s = Setup::new();
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let ordinary = s.target("n1");
    let kept = RecordTarget::new(kept_items(), b"n1");
    for target in [&ordinary, &kept] {
        put_items(&mut wallet, target, &["a"]).await;
    }
    phone.receive_known(None).await.unwrap();
    (s, wallet, phone, ordinary, kept)
}

#[tokio::test]
async fn test_permanent_delete_refused_before_it_is_sent() {
    let (s, mut wallet, _, ordinary, kept) = with_kept_records().await;
    let written = s.w.dispatch.applied().len();
    let error = wallet.delete_record(&kept, vec![]).await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
    // Nothing was signed, kept or sent.
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert!(wallet.kept_batches().await.unwrap().is_empty());
    // An ordinary record is deleted as before, and the permanent one is still written to.
    let deleted = wallet.delete_record(&ordinary, vec![]).await.unwrap();
    assert_eq!(deleted.content, RecordContent::Deleted);
    let changed = wallet
        .put_record(&kept, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(changed.content.value()), vec!["a", "b"]);
}

#[tokio::test]
async fn test_permanent_delete_a_dispatch_applied_raises_the_alarm() {
    let (s, mut writer, mut phone, ordinary, kept) = with_kept_records().await;
    // A faulty Dispatch applies the writer's deletes without the shape check: the ordinary
    // one is taken, the permanent one, which its proof shows applied, is a rollback.
    for target in [&ordinary, &kept] {
        let (_, OpKind::RecordPut(mut put)) =
            writer.record_op(target, Some(b"{}"), vec![]).await.unwrap()
        else {
            unreachable!()
        };
        put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
            &s.w.alice.scope_key(1, "sample-a"),
            &s.w.alice.public(),
            1,
            "sample-a",
            &put.key,
            b"",
        )
        .unwrap();
        let delete = OpKind::RecordPut(put);
        s.w.dispatch.skip_next_shape_check();
        s.w.dispatch.app_op(&app_keys("wallet"), delete).unwrap();
        let _ = phone.receive(None).await;
        let key = phone.record_key(target).unwrap();
        if target == &ordinary {
            assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(held.content, RecordContent::Deleted);
        } else {
            assert!(
                matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
                "{:?}",
                phone.alarm()
            );
        }
    }
}

#[tokio::test]
async fn test_permanent_proved_zero_base_delete_raises_the_alarm() {
    let (s, mut writer, mut phone, _, kept) = with_kept_records().await;
    let (_, OpKind::RecordPut(mut put)) =
        writer.record_op(&kept, Some(b"{}"), vec![]).await.unwrap()
    else {
        panic!("expected an update")
    };
    s.w.dispatch.drop_record(&put.key).unwrap();
    put.expected_version = RecordVersion::NONE;
    assert!(put.check_address().is_ok());
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &s.w.alice.scope_key(1, "sample-a"),
        &s.w.alice.public(),
        1,
        "sample-a",
        &put.key,
        b"",
    )
    .unwrap();
    // The application is proved even though no compliant service accepts this shape.
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("wallet"),
                Some(writer.app_id()),
                OpKind::RecordPut(put),
            )
            .unwrap();
    let read = read_chained_record(&s, &mut phone, seq).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { reason })) if reason.contains("a delete at a permanent policy"))
    );
}

#[tokio::test]
async fn test_permanent_proved_recreate_precedes_the_create_grant() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut editor = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
    let created = creator
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    editor.read_record_fresh(&target).await.unwrap();
    let original = SignedOp::peek(&s.w.dispatch.record(&created.key).unwrap().op).unwrap();
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("phone"),
                Some(editor.app_id()),
                original.body().kind.clone(),
            )
            .unwrap();
    let read = read_chained_record(&s, &mut editor, seq).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { reason })) if reason.contains("a create over a permanent record"))
    );
}

#[tokio::test]
async fn test_permanent_absent_raises_the_alarm() {
    let (s, _, mut phone, ordinary, kept) = with_kept_records().await;
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&kept_items()).await.unwrap();
    let kept_key = tablet.record_key(&kept).unwrap();
    assert!(tablet.shared_record(&kept_key).await.unwrap().is_some());
    // An ordinary record the Dispatch no longer holds reads as not found.
    s.w.dispatch
        .drop_record(&phone.record_key(&ordinary).unwrap())
        .unwrap();
    let read = phone.read_record_fresh(&ordinary).await.unwrap();
    assert!(
        matches!(
            read,
            RecordRead::Kept {
                reason: KeptReason::NotFound,
                ..
            }
        ),
        "{read:?}"
    );
    assert!(phone.alarm().is_none());
    // A permanent one seen live in this generation is a rollback, at a read of the key and
    // at a listing that leaves it out.
    s.w.dispatch
        .drop_record(&phone.record_key(&kept).unwrap())
        .unwrap();
    assert!(phone.read_record_fresh(&kept).await.is_err());
    assert!(matches!(phone.alarm(), Some(Alarm::Rollback { .. })));
    assert!(tablet.list_collection(&kept_items()).await.is_err());
    assert!(matches!(tablet.alarm(), Some(Alarm::Rollback { .. })));
}

#[tokio::test]
async fn test_permanent_not_hosted_read_raises_no_alarm() {
    let (s, _, mut phone, _, kept) = with_kept_records().await;
    let key = phone.record_key(&kept).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    // The Dispatch lost the account with its mark: its signed `404` says it doesn't host the
    // identity, which says nothing of the record (Dispatch spec 12.7 step 5).
    s.w.dispatch.lose_account();
    s.w.dispatch.lose_mark();
    let read = phone.read_record_fresh(&kept).await;
    // The read keeps the copy, as for a Dispatch it couldn't reach: not a record not found.
    assert!(
        matches!(
            read,
            Ok(RecordRead::Kept {
                record: Some(_),
                reason: KeptReason::Unreachable(_),
            })
        ),
        "{read:?}"
    );
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    assert!(phone.shared_record(&key).await.unwrap().is_some());
}

/// A setup where the phone holds a permanent record live, its own create, and its next
/// read finds in the feed the wallet's later write of it, under a certificate the phone never
/// holds, which a renewal then reduced: the phone judges that write by the record's view
/// (Dispatch wire 6.2 "Accepting a write" step 1). The setup, the phone and the record's key.
async fn unheld_write_at_a_kept_record() -> (Setup, App, [u8; 32]) {
    let s = Setup::new();
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive_known(None).await.unwrap();
    let kept = RecordTarget::new(kept_items(), b"n1");
    put_items(&mut phone, &kept, &["a"]).await;
    let key = phone.record_key(&kept).unwrap();
    wallet.receive_known(None).await.unwrap();
    put_items(&mut wallet, &kept, &["a", "b"]).await;
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    (s, phone, key)
}

#[tokio::test]
async fn test_permanent_feed_write_judged_by_a_view_that_reads_absent_raises_the_alarm() {
    let (s, mut phone, key) = unheld_write_at_a_kept_record().await;
    // The Dispatch lets the record go after its feed showed the write: the view is a `404`
    // at an account it hosts.
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: serde_json::Value::Null,
    });
    let before = s.log().len();
    let read = phone.receive(None).await;
    assert!(read.is_err(), "{read:?}");
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    assert!(
        matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

#[tokio::test]
async fn test_permanent_feed_write_judged_by_a_not_hosted_view_raises_no_alarm() {
    let (s, mut phone, key) = unheld_write_at_a_kept_record().await;
    // The view answered with the `404` saying the Dispatch doesn't host the identity: the
    // Dispatch is unreachable, and the record isn't absent.
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    });
    let before = s.log().len();
    let read = phone.receive(None).await;
    assert!(
        matches!(&read, Err(AppError::Dispatch(error)) if error.is_not_hosted()),
        "{read:?}"
    );
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    assert!(phone.shared_record(&key).await.unwrap().is_some());
}

#[tokio::test]
async fn test_permanent_upload_reread_that_reads_absent_raises_the_alarm() {
    let (s, _, mut phone, _, kept) = with_kept_records().await;
    let key = phone.record_key(&kept).unwrap();
    let changes = pubky_dispatch_core::recovery::UploadChanges {
        records: [key].into(),
        ..Default::default()
    };
    s.w.dispatch
        .chain_upload([9; 16], changes.to_value())
        .unwrap();
    // The read again answered with the `404` saying the Dispatch doesn't host the identity:
    // unreachable, so the record stays marked and nothing is absent.
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    });
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    // The Dispatch lets the record go: the next read again is a `404` at an account it hosts.
    s.w.dispatch.drop_record(&key).unwrap();
    let before = s.log().len();
    let read = phone.receive(None).await;
    assert!(read.is_err(), "{read:?}");
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(
        matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

#[tokio::test]
async fn test_permanent_listing_of_another_collection_raises_no_alarm() {
    let (_, _, mut phone, _, kept) = with_kept_records().await;
    let key = phone.record_key(&kept).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    // A listing of the ordinary collection covers every key, and lists none of the
    // permanent collection's: that says nothing of them.
    let listed = phone.list_collection(&items()).await;
    assert!(listed.is_ok(), "{listed:?}");
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
}

#[tokio::test]
async fn test_permanent_listing_across_pages_judges_each_page_by_its_range() {
    let (s, mut wallet, mut phone, _, kept) = with_kept_records().await;
    let mut targets = vec![kept];
    for natural in [b"n2", b"n3"] {
        let target = RecordTarget::new(kept_items(), natural);
        put_items(&mut wallet, &target, &["a"]).await;
        targets.push(target);
    }
    phone.receive(None).await.unwrap();
    let mut keys: Vec<[u8; 32]> = targets
        .iter()
        .map(|target| phone.record_key(target).unwrap())
        .collect();
    keys.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
    // One record to a page: each page covers the keys after the one before it, through its
    // own, and the records of the other pages are outside its range, on either side.
    s.w.dispatch.lock().max_page_bytes = 1;
    let pages = s.w.dispatch.lock().shared.listings;
    let mut listed = 0;
    loop {
        let page = phone.list_collection(&kept_items()).await.unwrap();
        listed += page.records;
        if !page.more {
            break;
        }
    }
    assert_eq!(listed, 3);
    assert_eq!(s.w.dispatch.lock().shared.listings - pages, 3);
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    // The middle record gone: the page after the first covers its key without it.
    s.w.dispatch.drop_record(&keys[1]).unwrap();
    let mut outcome = Ok(());
    for _ in 0..3 {
        match phone.list_collection(&kept_items()).await {
            Ok(page) if page.more => {}
            Ok(_) => break,
            Err(error) => {
                outcome = Err(error);
                break;
            }
        }
    }
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(
        matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

/// A signer can narrow the reader before its next feed call. The filtered page
/// keeps the held key, and the pending listing can discover the renewal even
/// when an earlier inbox item belongs to the protocol that owes the listing.
#[tokio::test]
async fn test_permanent_listing_waits_for_the_service_reader_across_load() {
    let s = Setup::new();
    let family = Collection::with_sub_scopes(
        "sample.kept",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    put_items(&mut phone, &till, &["first"]).await;
    let key = phone.record_key(&till).unwrap();
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_some());
    let id = wallet.app_id();
    let at = wallet.cursor();
    let earlier = wallet.cert().clone();
    s.w.clock.advance_ms(HOUR);
    s.peer
        .send_to(
            &s.w.dispatch,
            s.peer.apps()[0].cert.app_id(),
            "sample.note",
            json!({ "text": "before renewal" }),
            &[id],
        )
        .unwrap();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.config.page_size = 1;
    let page = wallet.list_collection(&family).await.unwrap();
    assert!(page.more);
    assert_eq!(wallet.cursor(), at);
    assert!(wallet.alarm().is_none());
    let config = wallet.config.clone();
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), config, id)
        .await
        .unwrap();
    let mut done = false;
    for _ in 0..12 {
        if !wallet.list_collection(&family).await.unwrap().more {
            done = true;
            break;
        }
    }
    assert!(done);
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(wallet.cursor(), at);
    assert!(wallet.alarm().is_none());
    assert_eq!(held_ids(&wallet, &key).await, ["first"]);
}

/// The narrow reader has never seen the till record. Its old empty range cannot
/// complete the wider inventory or let the owner pass the pending listing.
#[tokio::test]
async fn test_wider_record_reader_lists_from_the_start_before_delivering_after_load() {
    let s = Setup::new();
    let family = Collection::with_sub_scopes(
        "sample.items",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    put_items(&mut phone, &till, &["sale"]).await;
    let key = phone.record_key(&till).unwrap();
    let empty = wallet.list_collection(&family).await.unwrap();
    assert_eq!(empty.records, 0);
    assert!(!empty.more);
    let calls = s.log().len();
    assert!(!wallet.list_collection(&family).await.unwrap().more);
    assert_eq!(
        s.log()[calls..]
            .iter()
            .filter(|call| call.contains("/directory"))
            .count(),
        0
    );
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    assert!(wallet.listing_owed().await.unwrap());
    let id = wallet.app_id();
    let at = wallet.cursor();
    let owner_at = wallet.told("sample");
    let earlier = wallet.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let missed = s.w.dispatch.push_missed(1, START, START);
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.config.page_size = 1;
    let config = wallet.config.clone();
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), config, id)
        .await
        .unwrap();
    assert!(wallet.list_collection(&family).await.unwrap().more);
    let blocked = wallet.receive_known(None).await.unwrap();
    assert!(blocked.more);
    assert_eq!(wallet.cursor(), at);
    assert_eq!(wallet.told("sample"), owner_at);
    assert!(
        wallet
            .current_collection(&family, &blocked)
            .await
            .unwrap()
            .is_none()
    );
    assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    for _ in 0..16 {
        if wallet.cert().hash() == renewed.hash() {
            break;
        }
        assert!(wallet.list_collection(&family).await.unwrap().more);
    }
    let published = s.w.dispatch.app(&id).record.unwrap();
    let reader = AppRecord::verify(&published, &s.w.alice.public()).unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(reader.accepts("sample.note"));
    assert_eq!(wallet.cursor(), at);
    assert_eq!(wallet.told("sample"), owner_at);
    assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    let (_, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            s.peer.apps()[0].cert.app_id(),
            "sample.note",
            json!({ "text": "after the miss" }),
            &[id],
        )
        .unwrap();
    let mut current = None;
    for _ in 0..32 {
        let report = wallet.receive_known(None).await.unwrap();
        current = wallet.current_collection(&family, &report).await.unwrap();
        if current.is_some() && wallet.cursor().seq >= missed && handed(&s, &note.msg_id) == 1 {
            break;
        }
    }
    let current = current.expect("the wider inventory reached the end");
    assert_eq!(
        current.live.iter().map(|r| r.key).collect::<Vec<_>>(),
        [key]
    );
    assert!(current.uncertain_keys.is_empty());
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(
        s.protocol
            .sample
            .missed
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.seq == missed)
            .count(),
        1
    );
    assert_eq!(handed(&s, &note.msg_id), 1);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1);
}

#[tokio::test]
async fn test_permanent_listing_after_a_narrowing_raises_no_alarm() {
    let s = Setup::new();
    let family = Collection::with_sub_scopes(
        "sample.kept",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    put_items(&mut phone, &till, &["a"]).await;
    let key = phone.record_key(&till).unwrap();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_some());
    // A renewal drops `sample-a:till`: the listing leaves the record out, as any record
    // the wallet can't read.
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk"]);
    store_parts_for(&s, &renewed);
    renewal_another_device_took(&s, &earlier, &renewed);
    for _ in 0..3 {
        wallet.receive(None).await.unwrap();
        if wallet.cert().hash() == renewed.hash() {
            break;
        }
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let listed = wallet.list_collection(&family).await;
    assert!(listed.is_ok(), "{listed:?}");
    assert!(wallet.alarm().is_none(), "{:?}", wallet.alarm());
}

#[tokio::test]
async fn test_permanent_create_over_a_record_seen_live_raises_the_alarm() {
    let (s, _, mut phone, ordinary, kept) = with_kept_records().await;
    let mut tablet = s.join("tablet").await;
    // A Dispatch that lets each record go takes another app's create at `{0, 0}` in its
    // place: taken for an ordinary record, a rollback for a permanent one seen live.
    for target in [&ordinary, &kept] {
        let key = phone.record_key(target).unwrap();
        s.w.dispatch.drop_record(&key).unwrap();
        put_items(&mut tablet, target, &["a", "b"]).await;
        let _ = phone.receive(None).await;
        if target == &ordinary {
            assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(ids(held.content.value()), vec!["a", "b"]);
        } else {
            assert!(
                matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
                "{:?}",
                phone.alarm()
            );
        }
    }
}
