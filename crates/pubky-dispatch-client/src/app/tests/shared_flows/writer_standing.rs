//! Feed writes judged by the certificate and standing of their writer.

use super::*;

#[tokio::test]
async fn test_records_write_by_a_removed_app_after_distrust_is_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    phone.receive(None).await.unwrap();
    // The signer removes the wallet, distrusted from an hour ago, and publishes the document
    // before the Dispatch takes it: the wallet's write the Dispatch still accepts has no
    // standing for the phone, which read the document first.
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from: START - HOUR,
                })
            })
            .unwrap();
    put_items(&mut wallet, &target, &["a", "z"]).await;
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    s.w.dispatch.deliver_identity(&doc).unwrap();
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(held.flagged);
    let flagged = phone.flagged_writes().await.unwrap();
    assert!(
        flagged
            .iter()
            .any(|f| f.writer == me && f.reason.contains("distrust")),
        "{flagged:?}"
    );
}

/// A feed write under a certificate the reader never held: the phone joined after the
/// wallet and kept none of its certificates, the wallet wrote while the phone was away, and
/// a reduction dropped the record's scope. The newest `identity.json` names the earlier
/// certificate as in force at the write's time, so the phone reads the record's view and
/// judges the write with its `cert` (Dispatch wire 6.2 "Accepting a write" step 1, 7.4.9),
/// and takes it, as a reader that kept that certificate does.
#[tokio::test]
async fn test_records_feed_write_under_a_certificate_never_held_is_judged_by_its_view() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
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

    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let evidence = phone.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops[0].cert, *earlier.signed());
}

/// A feed write under a certificate the reader never held, whose view the Dispatch shows with
/// the renewed certificate, which lacks the write scope, as a faulty Dispatch would. The write
/// names no certificate, so the view's `cert` is only the Dispatch's pick, and the earlier
/// certificate the reader lacks was in force at the write: the write is neither taken nor
/// flagged (Dispatch wire 6.2 "Accepting a write" steps 1 and 5).
#[tokio::test]
async fn test_records_feed_write_whose_view_lacks_the_write_scope_names_no_app() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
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
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(renewed.signed().clone());

    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert!(rules.is_empty(), "{rules:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    let path = format!("/records/{}", pubky_dispatch_core::enc::b64(&key));
    assert!(
        s.log()[before..]
            .iter()
            .any(|line| line.starts_with("GET ") && line.ends_with(&path)),
        "{:?}",
        &s.log()[before..]
    );
}

/// A write nothing dates, read from a view whose `cert` isn't the writer's: of the
/// writer's certificates that count without a time (listed, or renewed with `until`
/// `null`), the reader takes one that holds a write scope (Dispatch wire 6.2 "Accepting a
/// write" steps 1, 4 and 5). The renewal drops the scope and is still open.
#[tokio::test]
async fn test_records_undated_write_is_judged_with_a_certificate_holding_a_write_scope() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    {
        let mut inner = s.w.dispatch.lock();
        inner.shared.records.get_mut(&key).unwrap().cert = Some(phone.cert().signed().clone());
        inner.shared.hide_proofs = true;
    }
    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// The wallet's record writes, after a reduction that dropped their scope and closed the
/// earlier certificate at once: `count` records written under the earlier certificate, a
/// day before the renewal, whose keys it returns. The phone joined before the writes and
/// keeps none of the wallet's certificates.
async fn writes_before_a_reduction(s: &Setup, count: usize) -> (App, App, Vec<[u8; 32]>, AppCert) {
    let mut wallet = join_scoped(s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive_known(None).await.unwrap();
    let mut keys = Vec::new();
    for n in 0..count {
        let target = s.target(&format!("n{n}"));
        put_items(&mut wallet, &target, &["a"]).await;
        keys.push(wallet.record_key(&target).unwrap());
    }
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    (wallet, phone, keys, renewed)
}

/// Feed writes under one certificate the reader never held: the first write's view gives
/// the certificate, kept with that write in the page, and it serves the page's other writes
/// without reading their views (Dispatch wire 6.2 "Accepting a write" step 1).
#[tokio::test]
async fn test_records_feed_writes_under_one_unheld_certificate_read_one_view() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 5).await;
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    for key in &keys {
        assert!(phone.shared_record(key).await.unwrap().is_some());
    }
    let reads = record_reads(&s.log()[before..]);
    assert_eq!(reads.len(), 1, "{reads:?}");
}

/// A view read that fails, for a feed write under a certificate the reader never held,
/// fails the read: nothing is committed and the cursor stays, so the next read judges the
/// write again.
#[tokio::test]
async fn test_records_failed_view_read_for_a_feed_write_fails_the_read() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 1).await;
    let cursor = phone.cursor();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/records/".into(),
        after: 0,
    });
    assert!(phone.receive(None).await.is_err());
    assert_eq!(phone.cursor(), cursor);
    assert!(phone.shared_record(&keys[0]).await.unwrap().is_none());
    let stored_chain = crate::app::chain::ChainView::load(&phone.reader())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(phone.backup().await.unwrap().chain, stored_chain.export().0);
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    assert!(phone.shared_record(&keys[0]).await.unwrap().is_some());
}

/// Feed writes whose views carry a certificate without the write scope, as a faulty Dispatch
/// shows them: a write left untaken keeps no certificate, so each write's view is read, and
/// none is flagged (Dispatch wire 6.2 "Accepting a write" steps 1 and 5).
#[tokio::test]
async fn test_records_feed_writes_whose_views_lack_the_write_scope_each_name_no_app() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, renewed) = writes_before_a_reduction(&s, 3).await;
    for key in &keys {
        s.w.dispatch
            .lock()
            .shared
            .records
            .get_mut(key)
            .unwrap()
            .cert = Some(renewed.signed().clone());
    }
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    assert_eq!(record_reads(&s.log()[before..]).len(), 3);
}

/// A feed write under a certificate the reader never held, whose view the Dispatch answers
/// `404` for, as for a record it forgot: no view decides, so the write is neither taken nor
/// flagged, and the cursor moves past it; a later read of the record takes it.
#[tokio::test]
async fn test_records_feed_write_whose_view_is_gone_is_left_unjudged() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 1).await;
    let key = keys[0];
    let cursor = phone.cursor();
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: serde_json::Value::Null,
    });
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.cursor().seq > cursor.seq);
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    phone.read_record(&s.target("n0")).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
}

/// A feed write judged by its record's view keeps what the feed gave it: the view of the
/// same operation, shown without its proof, is dated and versioned by the verified stub of
/// the feed (Dispatch wire 6.2 "Accepting a write" steps 2 and 6). The write, dated before the
/// earlier certificate's `until`, is taken with an authenticated version.
#[tokio::test]
async fn test_records_feed_write_judged_by_a_proofless_view_keeps_its_stub() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 1).await;
    let key = keys[0];
    let written = s.w.dispatch.record(&key).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.authenticated);
    assert!(!held.doubtful);
    assert_eq!(held.version, written.state.version);
}

/// The failure path of the same: a removed writer's write after its `distrust_from`, taken
/// by a faulty Dispatch that shows the record's view without its proof. The feed's stub dates
/// the write after the cutoff, so the reader that never held the writer's certificate flags
/// it, as one that held it does, instead of holding it as doubtful (Dispatch wire 6.2
/// "Accepting a write" step 4).
#[tokio::test]
async fn test_records_proofless_view_of_a_removed_writers_late_feed_write_is_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let mut tablet = s.join("tablet").await;
    tablet.receive(None).await.unwrap();
    tablet.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let distrust_from = s.w.clock.now_ms();
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from,
                })
            })
            .unwrap();
    s.w.clock.advance_ms(HOUR);
    let late = s.target("late");
    put_items(&mut wallet, &late, &["l"]).await;
    s.w.dispatch.deliver_identity(&doc).unwrap();
    let key = phone.record_key(&late).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;

    tablet.refresh_identity().await.unwrap();
    let report = tablet.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert!(
        rules.iter().any(|rule| rule.contains("distrust")),
        "{rules:?}"
    );
    assert_refused_version(&tablet, &key).await;
    phone.refresh_identity().await.unwrap();
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    let rules = flagged_rules(&report.events);
    assert!(
        rules.iter().any(|rule| rule.contains("distrust")),
        "{rules:?}"
    );
    assert_refused_version(&phone, &key).await;
}

/// A feed write whose record's view shows another, later write of the record: the view's
/// write is judged with the view's own evidence, and the feed write isn't judged at all, so
/// the feed's stub, which names the other operation, dates nothing of it (Dispatch wire 6.2
/// "Accepting a write" step 2). The Dispatch shows the earlier write in the feed while its
/// view already serves the later one.
#[tokio::test]
async fn test_records_feed_write_whose_view_is_of_a_later_write_judges_only_that_write() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    let first = s.w.dispatch.record(&key).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    let later = s.w.dispatch.record(&key).unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    {
        let mut shown = later.clone();
        shown.seq = first.seq;
        s.w.dispatch.lock().shared.records.insert(key, shown);
    }
    let report = phone.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|event| matches!(event, AppEvent::Alarm(_))),
        "{:?}",
        report.events
    );
    assert_no_flagged_rules(&report.events);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert_eq!(held.version, later.state.version);
    assert!(held.authenticated);
}

/// A feed write the reader holds every named certificate for reads no view: the wallet's
/// write after a reduction closed, under the dropped scope, which the phone, holding both
/// certificates, flags from its feed at step 5 (Dispatch wire 6.2 "Accepting a write"). The
/// signer publishes the renewal before the Dispatch takes it, a faulty ordering an honest
/// Dispatch refuses, as in the failure path above.
#[tokio::test]
async fn test_records_feed_write_under_held_certificates_reads_no_view() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&earlier, &renewed, until);
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    let target = s.target("n2");
    put_items(&mut wallet, &target, &["late"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert!(
        rules.iter().any(|rule| rule.contains("step 5")),
        "{rules:?}"
    );
    assert_refused_version(&phone, &key).await;
    assert!(record_reads(&s.log()[before..]).is_empty());
}

/// A removed writer's write, dated before its `distrust_from`, read from the feed by a
/// reader that never held its certificate: the directory lists only current apps, so it
/// gives none, and the record's view decides (Dispatch wire 6.2 "Accepting a write" steps 1
/// and 4). The reader takes the write, as one that held the certificate does from the same
/// feed and one that joins afterwards does from the list.
#[tokio::test]
async fn test_records_feed_write_by_a_removed_writer_never_held_is_judged_by_its_view() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let mut tablet = s.join("tablet").await;
    tablet.receive(None).await.unwrap();
    tablet.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.clock.advance_ms(HOUR);
    let me = wallet.app_id();
    let distrust_from = s.w.clock.now_ms();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from,
        })
    });

    let report = tablet.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    assert!(tablet.shared_record(&key).await.unwrap().is_some());
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let mut laptop = s.join("laptop").await;
    laptop.list_collection(&items()).await.unwrap();
    assert!(laptop.shared_record(&key).await.unwrap().is_some());
}

/// A feed write by a writer whose certificate the reader never held, while the directory
/// read fails: the record's view decides, so the write isn't passed with the cursor
/// unjudged (Dispatch wire 6.2 "Accepting a write" step 1).
#[tokio::test]
async fn test_records_feed_write_while_the_directory_fails_is_judged_by_its_view() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A removed writer's writes: one before `distrust_from` is taken and one after is flagged
/// (Dispatch wire 6.2 "Accepting a write" step 4), by a reader from its feed, again from the
/// views, and by a reader that joins after the removal from the list. The signer publishes
/// the removal before the Dispatch takes it, so the Dispatch takes the later write.
#[tokio::test]
async fn test_records_removed_writer_is_judged_by_distrust_from_by_every_reader() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let early = s.target("early");
    put_items(&mut wallet, &early, &["e"]).await;
    s.w.clock.advance_ms(HOUR);
    let distrust_from = s.w.clock.now_ms();
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from,
                })
            })
            .unwrap();
    s.w.clock.advance_ms(HOUR);
    let late = s.target("late");
    put_items(&mut wallet, &late, &["l"]).await;
    s.w.dispatch.deliver_identity(&doc).unwrap();
    let early_key = phone.record_key(&early).unwrap();
    let late_key = phone.record_key(&late).unwrap();

    phone.refresh_identity().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert!(rules[0].contains("distrust"), "{rules:?}");
    let held = phone.shared_record(&early_key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["e"]);
    assert_refused_version(&phone, &late_key).await;
    phone.read_record(&early).await.unwrap();
    assert!(flagged_rules(&phone.take_events()).is_empty());
    phone.read_record(&late).await.unwrap();
    let rules = flagged_rules(&phone.take_events());
    assert!(
        rules.iter().any(|rule| rule.contains("distrust")),
        "{rules:?}"
    );

    let mut tablet = s.join("tablet").await;
    assert_eq!(tablet.list_collection(&items()).await.unwrap().records, 2);
    let rules = flagged_rules(&tablet.take_events());
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert!(rules[0].contains("distrust"), "{rules:?}");
    assert!(tablet.shared_record(&early_key).await.unwrap().is_some());
    assert_refused_version(&tablet, &late_key).await;
}

/// An own write at a uniform policy is still subject to the removed certificate's
/// cutoffs. Another held certificate can meet them (Dispatch wire 6.2 step 4).
#[tokio::test]
async fn test_records_own_removed_write_selects_a_certificate_within_its_cutoffs() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("own");
    let cert = wallet.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let until = s.w.clock.now_ms();
    let other = renewal_of(&s, "wallet", &["sample-c"]);
    let mut tx = wallet.tx().unwrap();
    crate::app::records::store::keep_cert(&other, &mut tx).unwrap();
    wallet.commit(tx).await.unwrap();
    let key = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    let answer = wallet.client.record(&key).await.unwrap();
    s.w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != cert.app_id());
        body.removed.push(RemovedApp {
            app_id: cert.app_id(),
            distrust_from: until + 1,
        });
        body.renewed.push(RenewedCert {
            app_id: cert.app_id(),
            cert: cert.hash(),
            until: Some(until),
        });
    });
    wallet.refresh_identity().await.unwrap();
    read_record_answer(&mut wallet, &target, &answer).await;
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a"]);
    assert!(!held.doubtful);
    assert_eq!(
        stored_record(&wallet, &key).await["cert"],
        json!(other.signed())
    );
}

/// The feed dates each write with its original stub. A second reader has only the
/// record view and its proof (Dispatch wire 6.2 step 4).
#[tokio::test]
async fn test_records_removed_writer_proof_and_stub_apply_both_cutoffs() {
    for (closed, backdated) in [(true, false), (false, false), (true, true)] {
        Box::pin(read_removed_writes(closed, backdated)).await;
    }
}

/// A kept closed entry narrows only a dated write: with nothing dating it, a removed
/// writer's write under that certificate stays doubtful, and a proof clears the doubt
/// (Dispatch spec 10.3, wire 6.2 step 4).
#[tokio::test]
async fn test_records_removed_writer_undated_write_with_a_kept_closure_is_doubtful() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("tablet").await;
    let until = s.w.clock.now_ms() + HOUR;
    let target = s.target("undated");
    let key = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    let app_id = writer.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != app_id);
        body.removed.push(RemovedApp {
            app_id,
            distrust_from: until + HOUR,
        });
        body.renewed.push(RenewedCert {
            app_id,
            cert: writer.cert().hash(),
            until: Some(until),
        });
    });
    reader.refresh_identity().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record(&target).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(held.doubtful);
    assert_eq!(ids(held.content.value()), ["a"]);
    s.w.dispatch.lock().shared.hide_proofs = false;
    reader.read_record(&target).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.doubtful);
    assert_eq!(ids(held.content.value()), ["a"]);
}

async fn read_removed_writes(closed: bool, backdated: bool) {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut feed = s.join("phone").await;
    let mut views = s.join("tablet").await;
    feed.receive_known(None).await.unwrap();
    feed.refresh_own_apps().await.unwrap();
    let until = s.w.clock.now_ms() + HOUR;
    let distrust_from = if backdated {
        until - HOUR / 2
    } else {
        until + HOUR
    };
    let mut cases = [
        ("before", until - 1, !backdated),
        ("closed", until, !closed && !backdated),
        (
            "between",
            until.midpoint(distrust_from),
            !backdated && !closed,
        ),
        ("removed", distrust_from, !closed || backdated),
        ("after", distrust_from + 1, false),
    ];
    cases.sort_by_key(|&(_, at, _)| at);
    for (name, at, _) in cases {
        s.w.clock.set_ms(at);
        let put = writer
            .put_record(&s.target(name), &value(&["a"]), vec![])
            .await
            .unwrap();
        assert_eq!(put.written_at_ms, Some(at));
    }
    let app_id = writer.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != app_id);
        body.removed.push(RemovedApp {
            app_id,
            distrust_from,
        });
        if closed {
            body.renewed.push(RenewedCert {
                app_id,
                cert: writer.cert().hash(),
                until: Some(until),
            });
        }
    });
    feed.refresh_identity().await.unwrap();
    views.refresh_identity().await.unwrap();
    feed.receive_known(None).await.unwrap();
    for (name, at, counts) in cases {
        let target = s.target(name);
        let key = writer.record_key(&target).unwrap();
        views.read_record(&target).await.unwrap();
        for reader in [&feed, &views] {
            let held = reader.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(held.content.value().is_some(), counts, "{name}");
            assert_eq!(held.flagged, !counts, "{name}");
            if counts {
                assert_eq!(held.written_at_ms, Some(at));
                assert!(!held.doubtful);
            }
        }
    }
}

/// A write under the dropped scope dated after the renewing delivery but before `until`,
/// within the reduction's tolerance. It models a faulty ordering, which an honest Dispatch
/// refuses: the Dispatch takes the write under the earlier certificate before it takes the
/// renewal. The earlier certificate counts for a write dated before `until` (Dispatch wire
/// 6.2 "Accepting a write" step 4), so every reader takes it: the phone from its feed and
/// from the view, and a tablet that joins afterwards from the list.
#[tokio::test]
async fn test_records_write_within_a_reductions_tolerance_is_taken_by_every_reader() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&earlier, &renewed, until);
    s.w.clock.advance_ms(CLOCK_TOLERANCE_MS / 2);
    let target = s.target("n2");
    put_items(&mut wallet, &target, &["late"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert_no_flagged_rules(&report.events);
    phone.read_record(&target).await.unwrap();
    let from_view = flagged_rules(&phone.take_events());
    assert!(from_view.is_empty(), "{from_view:?}");
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let from_list = flagged_rules(&tablet.take_events());
    assert!(from_list.is_empty(), "{from_list:?}");
    assert!(tablet.shared_record(&key).await.unwrap().is_some());
}

/// A view whose `cert` is a certificate of the writer, signed by the identity and holding
/// the write scope, that no `identity.json` lists, on a write after the cutoff: it has no
/// standing (Dispatch wire 6.2 "Accepting a write" step 4), and every reader refuses the
/// write, from the feed, the view and the list, once the wallet published its record with
/// the renewed certificate, which lacks the write scope. The signer publishes the renewal
/// before the Dispatch takes it, as in the failure path above.
#[tokio::test]
async fn test_records_view_cert_no_identity_json_lists_is_refused() {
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
    let unlisted = renewal_of(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(unlisted.signed().clone());
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    wallet.receive(None).await.unwrap();

    phone.refresh_identity().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        !flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert_refused_version(&phone, &key).await;
    phone.read_record(&target).await.unwrap();
    let from_view = flagged_rules(&phone.take_events());
    assert!(
        from_view.iter().any(|rule| rule.contains("no standing")),
        "{from_view:?}"
    );
    assert_refused_version(&phone, &key).await;
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let from_list = flagged_rules(&tablet.take_events());
    assert!(
        from_list.iter().any(|rule| rule.contains("no standing")),
        "{from_list:?}"
    );
    assert_refused_version(&tablet, &key).await;
}

/// A write under the earlier certificate dated `before` milliseconds before its `until`,
/// which the Dispatch takes before it takes the closed renewal the signer published, as in
/// the failure path above: what a tablet that joins afterwards flags of it from the list.
async fn rules_for_a_write_before_until(before: u64) -> (Vec<String>, bool) {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&earlier, &renewed, until);
    s.w.clock.set_ms(until - before);
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    wallet.receive_known(None).await.unwrap();
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let rules = flagged_rules(&tablet.take_events());
    let held = tablet.shared_record(&key).await.unwrap().unwrap();
    if held.content.value().is_none() {
        assert_refused_version(&tablet, &key).await;
    }
    (rules, held.content.value().is_some())
}

/// A write dated exactly at the earlier certificate's `until` isn't before it: the
/// certificate doesn't count for it (Dispatch wire 6.2 "Accepting a write" step 4).
#[tokio::test]
async fn test_records_write_dated_at_until_is_flagged() {
    let (rules, held) = rules_for_a_write_before_until(0).await;
    assert!(
        rules.iter().any(|rule| rule.contains("step 4")),
        "{rules:?}"
    );
    assert!(!held);
}

/// A write dated a millisecond before the earlier certificate's `until` counts under it
/// (Dispatch wire 6.2 "Accepting a write" step 4).
#[tokio::test]
async fn test_records_write_dated_just_before_until_is_taken() {
    let (rules, held) = rules_for_a_write_before_until(1).await;
    assert!(rules.is_empty(), "{rules:?}");
    assert!(held);
}

/// The wallet and a second device of it, restored from its backup into a store of its own;
/// then the signer removes the wallet, distrusted from an hour later, and publishes that
/// before the Dispatch takes it, as after a lost device. Returns the wallet, the second
/// device, which has read the removal, and `distrust_from`.
async fn removed_app_and_its_second_device(s: &Setup) -> (App, App, u64) {
    let mut wallet = s.join("wallet").await;
    let backup = wallet.backup().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut device = App::restore(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    s.w.clock.advance_ms(HOUR);
    let distrust_from = s.w.clock.now_ms();
    let me = wallet.app_id();
    s.w.signer
        .sign_next(|body| {
            body.apps.retain(|app| app.app_id != me);
            body.removed.push(RemovedApp {
                app_id: me,
                distrust_from,
            })
        })
        .unwrap();
    device.refresh_identity().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    (wallet, device, distrust_from)
}

/// A write signed with the app's key, dated after the app's own `distrust_from`: the lost
/// device's, for all the identity can tell (Dispatch spec 3.1, 12.2 step 3). The app's other
/// device, which read its removal, doesn't take it as a trusted write of its own.
#[tokio::test]
async fn test_records_own_key_write_after_its_removal_cutoff_isnt_trusted() {
    let s = Setup::new();
    let (mut wallet, mut device, _) = removed_app_and_its_second_device(&s).await;
    let late = s.target("late");
    put_items(&mut wallet, &late, &["l"]).await;
    let key = wallet.record_key(&late).unwrap();
    device.read_record(&late).await.unwrap();
    let held = device.shared_record(&key).await.unwrap();
    assert!(held.as_ref().is_none_or(|held| held.doubtful), "{held:?}");
}

/// The same write with nothing dating it: a removed app's write without a time is doubtful
/// (Dispatch wire 6.2 "Accepting a write" step 4), at the app's other device too.
#[tokio::test]
async fn test_records_own_key_undated_write_after_its_removal_is_doubtful() {
    let s = Setup::new();
    let (mut wallet, mut device, _) = removed_app_and_its_second_device(&s).await;
    let late = s.target("late");
    put_items(&mut wallet, &late, &["l"]).await;
    let key = wallet.record_key(&late).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    device.read_record(&late).await.unwrap();
    let held = device.shared_record(&key).await.unwrap();
    assert!(held.as_ref().is_none_or(|held| held.doubtful), "{held:?}");
}

#[tokio::test]
async fn test_rule_signer_removal_undated() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator
        .put_record(&target, &value(&["original", "second"]), vec![])
        .await
        .unwrap()
        .key;
    remove_app(&s, creator.app_id());
    reader.refresh_identity().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record(&target).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(held.doubtful);
    assert_eq!(ids(held.content.value()), ["original", "second"]);
}

/// The wallet's honest write under its renewed certificate, after the earlier one's renewal
/// closed, served with that earlier certificate, which verifies the signature too since
/// the key is the same: the service picked the certificate, so nothing names the wallet.
#[tokio::test]
async fn test_records_write_served_with_an_earlier_cert_names_no_app() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, _, _, earlier) = own_write_under_a_closed_renewal(&s).await;
    let target = s.target("n2");
    put_items(&mut wallet, &target, &["b"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(earlier.signed().clone());
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// The wallet's honest write under its renewed certificate, served with the earlier one,
/// read by a phone that holds only the earlier one, and `phone` after it: the phone reads
/// the directory for the renewed certificate, which counts, and takes the write. With
/// `fail_first`, that directory read fails to connect first.
async fn earlier_cert_view_read_with_the_directory(fail_first: bool) -> (Setup, App, [u8; 32]) {
    let (s, mut phone, target, key) = earlier_cert_view().await;
    if fail_first {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/directory".into(),
            after: 0,
        });
        phone.read_record(&target).await.unwrap();
        assert!(phone.shared_record(&key).await.unwrap().is_none());
        s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
    }
    phone.read_record(&target).await.unwrap();
    (s, phone, key)
}

/// A healthy directory: the phone takes the wallet's write at its first read.
#[tokio::test]
async fn test_records_view_cert_settled_by_the_directory_is_taken() {
    let (_s, phone, key) = earlier_cert_view_read_with_the_directory(false).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// The directory read fails to connect at the first read: nothing marks the certificate
/// asked, and a later read, past the pacing, reads the directory again and takes the write.
#[tokio::test]
async fn test_records_failed_directory_read_is_tried_again_later() {
    let (_s, phone, key) = earlier_cert_view_read_with_the_directory(true).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// Another app's write with no standing, shown without its proof at a new version at each
/// read: the same write is one flagged write, at the version it was last shown at, however
/// often and at whatever version the service shows it.
#[tokio::test]
async fn test_records_one_write_shown_at_new_versions_is_flagged_once() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (wallet, target, key, earlier) = write_under_a_renewal_closed_to(&s, &["sample-c"]).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    phone.refresh_identity().await.unwrap();
    let mut last = None;
    for bump in 0..4 {
        {
            let mut dispatch = s.w.dispatch.lock();
            let held = dispatch.shared.records.get_mut(&key).unwrap();
            held.proof = None;
            held.state.version = RecordVersion::new(
                held.state.version.generation,
                held.state.version.version + bump,
            );
            last = Some(held.state.version);
        }
        phone.read_record(&target).await.unwrap();
    }
    let flagged = phone.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1, "{flagged:?}");
    assert_eq!(flagged[0].writer, wallet.app_id());
    assert_eq!(Some(flagged[0].version), last);
}

/// Ten writes of the phone, each dropping what the wallet saw, each read from the feed: each
/// is flagged, and the record keeps the eight shown at the highest versions.
#[tokio::test]
async fn test_records_flagged_writes_are_bounded_per_record() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    wallet.receive(None).await.unwrap();
    let mut versions = Vec::new();
    let mut flags = 0;
    for n in 0..10 {
        let item = format!("b{n}");
        phone
            .put_record(&target, &value(&[item.as_str()]), vec![])
            .await
            .unwrap();
        let key = phone.record_key(&target).unwrap();
        versions.push(s.w.dispatch.record(&key).unwrap().state.version);
        flags += flagged_rules(&wallet.receive(None).await.unwrap().events).len();
    }
    assert_eq!(flags, 10);
    let flagged = wallet.flagged_writes().await.unwrap();
    let mut kept: Vec<RecordVersion> = flagged.iter().map(|f| f.version).collect();
    kept.sort();
    assert_eq!(kept, versions[2..].to_vec());
    assert!(flagged.iter().all(|f| f.writer == phone.app_id()));
}

/// A view of the key read whose write, signed by the phone, names another collection: the
/// phone signed that collection, so the write is flagged naming the phone.
#[tokio::test]
async fn test_records_write_of_another_collection_at_the_key_read_is_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    let genuine = s.w.dispatch.lock().shared.records[&key].op.clone();
    let mut body = SignedOp::peek(&genuine).unwrap().body().clone();
    if let OpKind::RecordPut(put) = &mut body.kind {
        put.collection = [7; 32];
    }
    let resigned = SignedOp::sign(&app_keys("phone"), body).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.op = resigned.signed().clone();
        held.revision.item_hash = resigned.item_hash().unwrap();
        held.proof = None;
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::WriteFlagged { writer, .. } if *writer == phone.app_id()
        )),
        "{events:?}"
    );
}

fn directory_reads(s: &Setup) -> usize {
    s.log()
        .iter()
        .filter(|line| line.contains("/directory"))
        .count()
}

/// An answer without the listed certificate settles the lookup for that certificate,
/// even after the retry interval for failed reads (Dispatch wire 6.2 step 1).
#[tokio::test]
async fn test_records_answered_directory_lookup_is_not_repeated_for_the_same_certificate() {
    let (s, mut phone, target, key) = earlier_cert_view().await;
    s.w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([]),
    });
    let before = directory_reads(&s);
    phone.read_record(&target).await.unwrap();
    assert_eq!(directory_reads(&s) - before, 1);
    s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
    phone.read_record(&target).await.unwrap();
    assert_eq!(directory_reads(&s) - before, 1);
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// A directory that keeps failing, read for a writer's listed certificate: three reads of
/// the record within a minute send one directory request, and the write isn't taken.
#[tokio::test]
async fn test_records_failing_directory_is_asked_once_a_minute() {
    let (s, mut phone, target, key) = earlier_cert_view().await;
    for _ in 0..4 {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/directory".into(),
            after: 0,
        });
    }
    let before = directory_reads(&s);
    for _ in 0..3 {
        phone.read_record(&target).await.unwrap();
    }
    assert_eq!(directory_reads(&s) - before, 1);
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
    phone.read_record(&target).await.unwrap();
    assert_eq!(directory_reads(&s) - before, 2);
}

/// The wallet's honest write under its renewed certificate, served with the earlier one, a
/// proof that gives its version, and a view whose version the service raised, read by a
/// phone that holds only the earlier certificate while the directory fails: the write
/// names nobody, and the phone follows the version the proof gives, not the view's. The
/// record reads as not flagged, but as one whose current write the phone didn't take.
#[tokio::test]
async fn test_records_unnamed_write_follows_the_version_its_proof_gives() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let taken = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!taken.not_taken && !taken.flagged);
    put_items(&mut wallet, &target, &["a", "b"]).await;
    let proven = {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.cert = Some(earlier.signed().clone());
        let proven = held.state.version;
        held.state.version = RecordVersion::new(proven.generation, proven.version + 3);
        proven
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
    assert_eq!(told, 1, "the protocol is told once");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let held = phone.records().held_for(&key, None).await.unwrap().unwrap();
    assert_eq!(
        held.base(
            &key,
            phone.state.meta.generation,
            phone.state.own_doc.body().recovery_from,
        )
        .0,
        proven
    );
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(shared.content.value()), vec!["a"]);
    assert!(!shared.flagged);
    assert!(shared.not_taken);
}
