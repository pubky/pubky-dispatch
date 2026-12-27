//! Records across certificate renewals, reductions and expiry.

use super::*;

async fn apply_renewal_with_unknown_save(s: &Setup, app: &mut App, spec: AppSpec) -> AppCert {
    let old = app.cert().clone();
    s.w.clock.advance_ms(1_000);
    let renewed = issue_cert(&s.w.alice, &app_keys("wallet"), &spec, s.w.clock.now_ms()).unwrap();
    let seq =
        s.w.dispatch
            .signer_op(OpKind::CertPut {
                target_app_id: app.app_id(),
                cert: renewed.signed().clone(),
            })
            .unwrap();
    s.w.next_doc(|body| list_renewal(body, &old, &renewed, None));
    app.refresh_identity().await.unwrap();
    app.fresh_service_time().await.unwrap();
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::FailAfter(1)));
    app.env.store = StoreHandle::inline(store);
    let at = (app.cursor().generation, seq);
    assert!(matches!(
        app.take_listed_renewal(renewed.clone(), at).await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));
    assert_eq!(app.cert(), &old);
    assert!(app.needs_reload());
    renewed
}

#[tokio::test]
async fn test_renewal_reload_added_permission_allows_keep() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[]).await;
    let spec = AppSpec::new(&["sample-a"]).with_permissions(&[Permission::ListsManage]);
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, spec).await;

    let peer = s.w.bob.public();
    app.keep_peer(&peer).await.unwrap();
    assert_eq!(app.cert(), &renewed);
    assert!(app.admits(&peer).await.unwrap());
}

#[tokio::test]
async fn test_renewal_reload_removed_permission_refuses_without_submission() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[Permission::ListsManage]).await;
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, AppSpec::new(&["sample-a"])).await;
    let requests = s.log();
    let peer = s.w.bob.public();
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    store.fail_scan(b"scope/", 0);
    app.env.store = StoreHandle::inline(store);

    assert!(matches!(
        app.keep_peer(&peer).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert!(app.needs_reload());
    assert!(matches!(
        app.keep_peer(&peer).await,
        Err(AppError::Refused(Refusal::Usage(reason))) if reason.contains("lists.manage")
    ));
    assert_eq!(app.cert(), &renewed);
    assert_eq!(s.log(), requests);
    assert!(app.kept_batches().await.unwrap().is_empty());
}

async fn check_unowned_member_after_renewal(before: &[&str], after: &[&str], keep: bool) {
    let s = Setup::new();
    let mut app = join_scoped(&s, "wallet", before).await;
    s.w.clock.advance_ms(1_000);
    let notes = json!({ "pinned": 3 }).as_object().unwrap().clone();
    let held = AppRecord::verify(app.record(), &app.identity()).unwrap();
    let mut body = held.body().clone();
    body.updated_at = s.w.clock.now_ms();
    body.protocols.insert("notes".into(), notes.clone());
    let other = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    s.w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: other.signed().clone(),
            },
        )
        .unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(app.record(), other.signed());

    let spec = AppSpec::new(after).with_permissions(&ALL_PERMISSIONS);
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, spec).await;
    app.ready_local().await.unwrap();
    let record = AppRecord::verify(app.record(), &app.identity()).unwrap();
    assert_eq!(record.cert(), &renewed);
    assert_eq!(
        record.body().protocol("notes"),
        keep.then_some(&notes),
        "{before:?} -> {after:?}"
    );
}

#[tokio::test]
async fn test_renewal_reload_scope_child_does_not_cover_root() {
    let root = &["sample-a"];
    let child = &["sample-a:kiosk"];
    check_unowned_member_after_renewal(root, child, false).await;
    check_unowned_member_after_renewal(child, root, true).await;
}

#[tokio::test]
async fn test_renewal_reload_scope_root_covers_all_children() {
    let children = &["sample-a:kiosk", "sample-a:till"];
    check_unowned_member_after_renewal(children, &["sample-a"], true).await;
    check_unowned_member_after_renewal(children, &["sample-a:kiosk"], false).await;
}

#[tokio::test]
async fn test_renewal_reload_readers_wait_for_local_state() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let read = app.begin_display_read().await.unwrap();
    let response = s.env().transport.send(read.request()).await.unwrap();
    let receipt = read.receipt(Some(response), s.w.clock.now_ms());
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::FailAfter(1)));
    app.env.store = StoreHandle::inline(store.clone());
    assert!(matches!(
        app.set_multi_device(true).await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));

    let requests = s.log();
    let refused = app.sign_message(s.note("hello")).unwrap_err();
    assert!(matches!(refused, AppError::Refused(Refusal::NotNow(_))));
    assert_eq!(app.peek().await.unwrap_err(), refused);
    assert_eq!(app.display_preview(&receipt).await.unwrap_err(), refused);
    store.fail_scan(b"scope/", 0);
    assert!(matches!(
        app.set_multi_device(false).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert_eq!(app.sign_message(s.note("hello")).unwrap_err(), refused);
    assert_eq!(s.log(), requests);
    app.set_multi_device(false).await.unwrap();
    assert!(app.display_preview(&receipt).await.unwrap().chain_verified);
    assert!(app.finish_display_read(&receipt).await.unwrap());
    assert!(app.sign_message(s.note("hello")).is_ok());
    assert!(app.peek().await.is_ok());
}

#[tokio::test]
async fn test_renewal_reload_collection_requires_current_read_scope() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let report = app.receive(None).await.unwrap();
    assert!(
        app.current_collection(&items(), &report)
            .await
            .unwrap()
            .is_some()
    );
    let spec = AppSpec::new(&["sample-c"]).with_permissions(&ALL_PERMISSIONS);
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, spec).await;

    assert!(
        app.current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(app.cert(), &renewed);
}

#[tokio::test]
async fn test_renewal_reload_record_op_seals_with_added_scope() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[]).await;
    let target = RecordTarget::new(
        Collection::new("sample.items", Policy::new("sample-a", &["sample-b"])),
        b"entry",
    );
    let content = value(&["one"]);
    assert!(matches!(
        app.record_op(&target, Some(&content), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    let renewed =
        apply_renewal_with_unknown_save(&s, &mut app, AppSpec::new(&["sample-a", "sample-b"]))
            .await;

    let (_, op) = app
        .record_op(&target, Some(&content), vec![])
        .await
        .unwrap();
    let OpKind::RecordPut(put) = op else {
        panic!("expected a record write")
    };
    assert_eq!(app.cert(), &renewed);
    let opened = put
        .value_sealed
        .open_with(&app.state.scope_keys, &app.identity(), &put.key)
        .unwrap();
    assert_eq!(
        opened,
        pubky_dispatch_core::sealed::RecordValue::Json(content)
    );
}

/// The scripted Dispatch keeps, with a record, the certificate it checked the write against,
/// and serves it in the record's views, by key and in a list, after a reduction that the
/// writer has followed (Dispatch wire 7.4.9).
#[tokio::test]
async fn test_scripted_record_view_keeps_the_certificate_the_write_was_checked_against() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(
        s.w.dispatch.app(&wallet.app_id()).cert.map(|c| c.hash()),
        Some(renewed.hash())
    );
    let view = phone.client.record(&key).await.unwrap().view;
    assert_eq!(view.cert, *earlier.signed());
    let id = items().id(&s.w.alice.public(), &s.w.alice.naming_key());
    let page = phone.client.records(&id, None, None).await.unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].cert, *earlier.signed());
}

/// A reduction (Dispatch wire 3.8 "Reductions"): the wallet's renewed certificate lacks the
/// collection's scope, and the earlier one closes at once. A record view carries the
/// certificate the write was checked against (Dispatch wire 7.4.9), and the write, dated
/// before `until`, is judged with it (Dispatch wire 6.2 "Accepting a write" step 4): the
/// phone, which held the record and has since kept the renewed certificate, takes it again,
/// and so does a tablet that joins afterwards.
#[tokio::test]
async fn test_records_write_before_a_reduction_is_kept_by_every_reader() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.flagged);

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    // The Dispatch keeps the certificate it checked the write against.
    let at_dispatch = s.w.dispatch.record(&key).unwrap();
    assert_eq!(at_dispatch.cert.as_ref(), Some(earlier.signed()));

    // (a) The phone keeps the renewed certificate from the wallet's record in its feed, and
    // reads the record again.
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let again = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!again.flagged);
    assert_eq!(again, held);

    // (b) A tablet that joins after the renewal lists the collection and reads the record.
    s.w.clock.advance_ms(HOUR);
    let mut tablet = s.join("tablet").await;
    assert_eq!(tablet.list_collection(&items()).await.unwrap().records, 1);
    let listed = tablet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(listed.content.value()), vec!["a"]);
    assert!(!listed.flagged);
    let read = tablet.read_record(&target).await.unwrap().unwrap();
    assert_eq!(ids(read.content.value()), vec!["a"]);
    let events = tablet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(tablet.flagged_writes().await.unwrap().is_empty());
    // The write is kept with the certificate it was made under, as its evidence.
    let evidence = tablet.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert_eq!(evidence.ops[0].cert, *earlier.signed());
}

/// The failure path: a write under the earlier certificate dated after its `until`. It
/// models a faulty ordering, which an honest Dispatch refuses: the signer publishes the
/// closed renewal before the Dispatch takes it, so the Dispatch still checks the wallet against
/// the earlier certificate and takes a write ten minutes past the cutoff. A compliant
/// Dispatch checks the wallet against the renewed certificate from the renewing delivery on
/// (Dispatch wire 3.8), so no write under the earlier one is dated past `until`. Once the
/// wallet published its record with the renewed certificate, which lacks the write scope,
/// every reader flags it (Dispatch wire 6.2 "Accepting a write" step 4), from the feed and
/// from the record view alike: the phone, and a tablet that joins afterwards.
#[tokio::test]
async fn test_records_write_after_a_reduction_closed_is_flagged_by_every_reader() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&earlier, &renewed, until);
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    let target = s.target("n2");
    put_items(&mut wallet, &target, &["late"]).await;
    let key = wallet.record_key(&target).unwrap();
    assert_eq!(
        s.w.dispatch.record(&key).unwrap().cert.as_ref(),
        Some(earlier.signed())
    );
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    // The phone, from its feed (no record view), then from the record view.
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    // The feed judges it with the certificate in force at its time, the renewed one, which
    // holds no write scope (step 5); the view with its `cert`, the earlier one (step 4).
    let report = phone.receive(None).await.unwrap();
    let from_feed = flagged_rules(&report.events);
    assert!(
        from_feed.iter().any(|rule| rule.contains("step 5")),
        "{from_feed:?}"
    );
    assert_refused_version(&phone, &key).await;
    phone.read_record(&target).await.unwrap();
    let from_view = flagged_rules(&phone.take_events());
    assert!(
        from_view.iter().any(|rule| rule.contains("step 4")),
        "{from_view:?}"
    );
    assert_refused_version(&phone, &key).await;

    // A tablet that joins afterwards, from the list, then from the record view.
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let from_list = flagged_rules(&tablet.take_events());
    assert!(
        from_list.iter().any(|rule| rule.contains("step 4")),
        "{from_list:?}"
    );
    tablet.read_record(&target).await.unwrap();
    assert_refused_version(&tablet, &key).await;
    let from_view = flagged_rules(&tablet.take_events());
    assert!(
        from_view.iter().any(|rule| rule.contains("step 4")),
        "{from_view:?}"
    );
}

/// A write read from the feed carries no certificate: the reader takes the one in force at
/// the write's time. The phone was away through a reduction, and knows both of the wallet's
/// certificates from its directory when it reads its feed: the write, dated before the
/// earlier certificate's `until`, is judged with it (Dispatch wire 6.2 "Accepting a write"
/// step 4) and taken.
#[tokio::test]
async fn test_records_feed_write_before_a_reduction_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    let events = report.events;
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged);
}

/// Of the certificates in force at a feed write's time that hold a write scope, the reader
/// takes the one in the best standing now, and keeps it with the write as its evidence: a
/// renewal that only adds a scope, still open, leaves both counting, and the listed one is
/// kept, which still authorizes the write when nothing dates it, as after an upload.
#[tokio::test]
async fn test_records_feed_write_keeps_the_best_standing_certificate_in_force() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    let evidence = phone.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert_eq!(evidence.ops[0].cert, *renewed.signed());
}

/// A certificate expired at a feed write's time isn't in force then: the wallet's
/// certificate expired, the signer renewed it, and the wallet writes under the renewed one
/// while the earlier is still in `renewed` with `until` `null`. The reader judges the write
/// with the renewed certificate (Dispatch wire 6.2 "Accepting a write" step 4) and takes it.
#[tokio::test]
async fn test_records_feed_write_after_an_expiry_renewal_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let earlier = wallet.cert().clone();
    s.w.clock.set_ms(earlier.expires_at() - HOUR);
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();

    s.w.clock.set_ms(earlier.expires_at() + 1);
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A closed renewal's earlier certificate isn't in force after its `until`: the wallet
/// writes under its renewed certificate once the renewal closed, a scope both hold, and the
/// reader judges the write with the renewed one (Dispatch wire 6.2 "Accepting a write" step 4)
/// and takes it.
#[tokio::test]
async fn test_records_feed_write_after_a_renewal_closed_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    s.w.clock.advance_ms(HOUR);
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A write from the feed under a scope a renewal added, made while the earlier certificate
/// still counts: of the certificates in force at the write's time, the reader takes one
/// that holds a write scope (Dispatch wire 6.2 "Accepting a write" steps 4 and 5).
#[tokio::test]
async fn test_records_feed_write_under_a_scope_a_renewal_added_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    let events = report.events;
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A renewal that adds a collection's read scope owes a listing: the writes there before it
/// showed as stubs in the app's feed, so only the next read's listing brings them (Dispatch
/// spec 8.3, Dispatch wire 7.4.9).
#[tokio::test]
async fn test_records_renewal_adding_a_read_scope_lists_the_collection() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_none());

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    // The renewal's part came before the document that lists it, and was skipped: the
    // signer stores the renewed certificate's keys again.
    store_parts_for(&s, &renewed);
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A renewal that adds a sub-scope to a family the app already read part of owes a
/// listing: the records under the new sub-scope were stubs in its feed.
#[tokio::test]
async fn test_records_renewal_adding_a_sub_scope_lists_its_records() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let target = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    // The key bundle came before the document listing the renewal and was skipped. The
    // cursor move that is due waits, so it is still there for the next read.
    let me = wallet.app_id();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![(1, 1)]);
    wallet.receive(None).await.unwrap();
    assert!(s.w.dispatch.app(&me).full_requested.is_none());
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![], "read and passed");
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// After a renewal taken whose key bundle isn't read yet, no write and no cursor move alone
/// passes that bundle, also when the fetch of it fails: the service would drop it (Dispatch
/// wire 6.2 `cursor.set`).
#[tokio::test]
async fn test_app_cursor_waits_for_the_key_bundle_of_a_renewal_taken() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let me = wallet.app_id();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/keys".into(),
        after: 0,
    });
    assert!(wallet.receive(None).await.is_err());

    let held = wallet.state.cursor;
    assert!(held.deferred_since_ms.is_some() && held.seq > held.at_service);
    let target = RecordTarget::new(family.sub_scope("kiosk").unwrap(), b"k1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![(1, 1)], "a write");
    wallet.flush_cursor().await.unwrap();
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![(1, 1)], "the move alone");

    wallet.receive(None).await.unwrap();
    assert!(wallet.scope_key(1, "sample-a:till").is_some());
    assert!(s.w.dispatch.app(&me).full_requested.is_none());
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![], "read and passed");
}

/// The signer takes a scope away, which leaves a certificate the app refuses, and gives it
/// back: the app takes the key bundle stored with the second renewal, though it asked for a
/// full one before it could, and needs nothing further from the signer (Dispatch spec 3.2,
/// wire 3.5 "Reading").
#[tokio::test]
async fn test_app_scopes_given_back_after_a_refused_renewal_bring_their_keys() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let earlier = wallet.cert().clone();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(1_000);
    // No registered protocol owns `news`.
    let refused = renewed_cert(&s, "wallet", &["news"]);
    s.w.next_doc(|body| {
        body.data_epoch = 2;
        list_renewal(body, &earlier, &refused, None);
    });
    for _ in 0..2 {
        wallet.receive(None).await.unwrap();
    }
    assert_eq!(wallet.cert().hash(), earlier.hash());
    assert!(wallet.state.bundle.full_requested_ms.is_some());

    s.w.clock.advance_ms(1_000);
    let back = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &back, None));
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), back.hash());
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::FullBundleRequested)),
        "{:?}",
        report.events
    );
    assert_eq!(wallet.keys_through(), 1);
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.keys_through(), 2);
    assert!(wallet.scope_key(2, "sample-a").is_some());
}

/// A renewal that adds no read scope of a collection owes no listing.
#[tokio::test]
async fn test_records_renewal_adding_no_read_scope_lists_nothing() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    wallet.receive(None).await.unwrap();
    let listings = s.w.dispatch.lock().shared.listings;

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(s.w.dispatch.lock().shared.listings, listings);
}

/// Whether `app` flagged nothing that names itself, in `events` or among its flagged writes,
/// and holds the record at `key` unflagged.
async fn no_self_flag(app: &App, events: &[AppEvent], key: &[u8; 32]) {
    let me = app.app_id();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { writer, .. } if *writer == me)),
        "{events:?}"
    );
    assert!(
        app.flagged_writes()
            .await
            .unwrap()
            .iter()
            .all(|flagged| flagged.writer != me)
    );
    let held = app.shared_record(key).await.unwrap().unwrap();
    assert!(!held.flagged);
}

/// An own write that nothing dates, as a record the next service took from a recovery
/// upload after a loss, under a certificate whose renewal has closed since: the app's own
/// key signed it, so it isn't flagged at the app, read from its view.
#[tokio::test]
async fn test_records_own_undated_write_after_its_renewal_closed_isnt_flagged() {
    let s = Setup::new();
    let (mut wallet, target, key, _) = own_write_under_a_closed_renewal(&s).await;
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.uploaded = Some(false);
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    no_self_flag(&wallet, &events, &key).await;
}

/// An own write under a certificate whose renewal entry the signer has since purged from
/// `identity.json`: it has no standing there, but the app's own key signed it, so it isn't
/// flagged at the app.
#[tokio::test]
async fn test_records_own_write_after_its_renewal_entry_is_purged_isnt_flagged() {
    let s = Setup::new();
    let (mut wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    wallet.refresh_identity().await.unwrap();
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    no_self_flag(&wallet, &events, &key).await;
}

/// The same write read by another own app, the renewed certificate holding the write scope
/// too: the write names no certificate, and the wallet's listed one counts for it (Dispatch
/// wire 6.2 "Accepting a write" steps 1 and 4), so it is taken, naming no app.
#[tokio::test]
async fn test_records_other_apps_write_after_its_renewal_entry_is_purged_is_taken() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert_eq!(held.writer, wallet.app_id());
}

/// The same write when the renewal dropped the write scope: no certificate of the wallet
/// counts for it, so the checks of what the writer may write fail as before, and it is
/// flagged there with no standing, naming the wallet.
#[tokio::test]
async fn test_records_other_apps_write_after_its_renewal_entry_is_purged_is_flagged() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (wallet, target, _key, earlier) = write_under_a_renewal_closed_to(&s, &["sample-c"]).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::WriteFlagged { writer, reason, .. }
                if *writer == wallet.app_id() && reason.contains("no standing")
        )),
        "{events:?}"
    );
}

/// The wallet's honest write under its earlier certificate, made before the renewal
/// closed, served without the proof that dates it: the service withheld the proof, so
/// nothing names the wallet.
#[tokio::test]
async fn test_records_write_under_a_closed_renewal_served_without_its_proof_names_no_app() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (_wallet, target, key, _) = own_write_under_a_closed_renewal(&s).await;
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .proof = None;
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// The wallet's write under its earlier certificate, before a reduction dropped the
/// record's write scope and closed, without a proof, as a recovery upload leaves it: the
/// phone doesn't take it and names no app, but follows its version, so it writes the record
/// over it.
#[tokio::test]
async fn test_records_upload_under_a_reduced_renewal_is_written_over() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    put_items(&mut wallet, &target, &["a", "b"]).await;
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&earlier, &renewed, until);
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.uploaded = Some(false);
    }
    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    // Read, the write isn't taken, names no app, and the record doesn't read as flagged.
    phone.read_record(&target).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let written = phone
        .update_record(&target, vec![], |_| Some(value(&["a", "c"])))
        .await;
    assert!(written.is_ok(), "{written:?}");
}

/// The wallet's write served with its earlier certificate, which a renewal closed, and no
/// proof: nothing dates it, so the phone doesn't take it, names nobody, is told so, and
/// builds on its version. A later write the phone takes ends that.
#[tokio::test]
async fn test_records_undated_write_under_a_closed_renewal_is_not_taken_until_one_is() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    let (cert, proof) = {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        let kept = (held.cert.clone(), held.proof.clone());
        held.cert = Some(earlier.signed().clone());
        held.proof = None;
        kept
    };
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    phone.take_events();
    phone.read_record(&target).await.unwrap();
    let told = phone
        .take_events()
        .iter()
        .filter(|e| matches!(e, AppEvent::WriteNotTaken { key: k } if *k == key))
        .count();
    assert_eq!(told, 1);
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(shared.not_taken && !shared.flagged, "{shared:?}");
    assert!(
        !shared.different_write_at_held_version,
        "the refused write is newer"
    );
    assert_eq!(ids(shared.content.value()), vec!["a"]);
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.cert = cert;
        held.proof = proof;
    }
    put_items(&mut wallet, &target, &["a", "b", "c"]).await;
    phone.read_record(&target).await.unwrap();
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!shared.not_taken, "{shared:?}");
    assert_eq!(ids(shared.content.value()), vec!["a", "b", "c"]);
}
