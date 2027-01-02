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

/// The item hash of the write the `unconf/` mark of `key` keeps for a re-read, if it has one.
pub(super) async fn marked_write(app: &App, key: &[u8; 32]) -> Option<[u8; 32]> {
    #[derive(serde::Deserialize)]
    struct Mark {
        item_hash: [u8; 32],
    }
    let path = format!("unconf/{}", pubky_dispatch_core::enc::b64(key));
    let mark = app.reader().get::<Mark>(&path).await.unwrap();
    mark.map(|mark| mark.item_hash)
}

/// Phone joins before `writer`; `writer` writes each target, then a checkpoint drops the
/// `identity.json` delivery while leaving `writer`'s records live. `phone` reads while the
/// Homeserver is silent, leaving unnamed `Unreadable(Unconfirmed)` records and `unconf/` marks.
async fn unconfirmed_new_writer(
    s: &Setup,
    writes: &[(&RecordTarget, &[&str])],
) -> (App, App, Vec<[u8; 32]>) {
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;
    let mut writer = s.join("writer").await;
    let mut keys = Vec::new();
    for (target, vals) in writes {
        put_items(&mut writer, target, vals).await;
        keys.push(writer.record_key(target).unwrap());
    }
    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    writer.keep_peer(&[0xaa; 32]).await.unwrap();
    writer.receive(None).await.unwrap();
    writer.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);

    s.w.homeserver.set_down(true);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    for key in &keys {
        let held = phone.shared_record(key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert!(!held.flagged && held.not_taken);
    }
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    (phone, writer, keys)
}

#[tokio::test]
async fn test_unconfirmed_writer_recovers_after_homeserver_returns() {
    // 1. Recovery via `receive()` after `DOC_CACHE_MS` without any re-write.
    {
        let s = Setup::new();
        let target = s.target("plain-receive");
        let (mut phone, _writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
        let key = keys[0];
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
        assert!(!held.flagged && !held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());
        let before = s.log().len();
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 1b. Update onto a record `phone` already holds recovers after Homeserver returns.
    {
        let s = Setup::new();
        let target = s.target("plain-already-held");
        let mut phone = s.join("phone").await;
        put_items(&mut phone, &target, &["a"]).await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let key = phone.record_key(&target).unwrap();

        let mut writer = s.join("writer").await;
        writer.receive(None).await.unwrap();
        put_items(&mut writer, &target, &["a", "b"]).await;
        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer.keep_peer(&[0xaa; 32]).await.unwrap();
        writer.receive(None).await.unwrap();
        writer.flush_cursor().await.unwrap();

        s.w.homeserver.set_down(true);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
        assert!(!held.flagged && held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());

        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a", "b"]);
        assert!(!held.flagged && !held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());
        let before = s.log().len();
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 2. Immediate recovery via explicit `refresh_identity()` before `DOC_CACHE_MS`.
    {
        let s = Setup::new();
        let target = s.target("plain-refresh");
        let (mut phone, _writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
        let key = keys[0];
        s.w.homeserver.set_down(false);
        assert!(matches!(
            phone.refresh_identity().await.unwrap(),
            IdentityRefresh::Newer { .. }
        ));
        phone.receive(None).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
        assert!(!held.flagged && !held.not_taken);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 3. Genuine unlisted writer confirmed `Current` is named and clears `unconf/`.
    {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let doc_before = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
        let mut writer = s.join("writer").await;
        let writer_id = writer.app_id();
        let target = s.target("unlisted");
        put_items(&mut writer, &target, &["a"]).await;
        let key = writer.record_key(&target).unwrap();
        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer.keep_peer(&[0xaa; 32]).await.unwrap();
        writer.receive(None).await.unwrap();
        writer.flush_cursor().await.unwrap();

        s.w.homeserver.publish(&doc_before).unwrap();
        s.w.homeserver.set_down(true);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        assert!(phone.flagged_writes().await.unwrap().is_empty());
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert!(!held.flagged && held.not_taken);

        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content, RecordContent::Unreadable(Unopened::Refused));
        assert!(held.flagged && !held.not_taken);
        assert!(
            phone
                .flagged_writes()
                .await
                .unwrap()
                .iter()
                .any(|f| f.writer == writer_id)
        );
        let before = s.log().len();
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 4. Undated write under a certificate renewed and closed since ends as `Unnamed` on
    //    re-read and clears `unconf/`, so later reads do not re-fetch the key.
    {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;

        let mut writer = s.join("writer").await;
        let earlier = writer.cert().clone();
        let target = s.target("unnamed-renewed-closed");
        put_items(&mut writer, &target, &["a"]).await;
        let key = writer.record_key(&target).unwrap();

        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer.keep_peer(&[0xaa; 32]).await.unwrap();
        writer.receive(None).await.unwrap();
        writer.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);

        s.w.dispatch.lock().shared.hide_proofs = true;
        s.w.homeserver.set_down(true);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert!(!held.flagged && held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());

        s.w.homeserver.set_down(false);
        let renewed = renewed_cert(&s, "writer", &["sample-c"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert_eq!(record_reads(&s.log()[before..]).len(), 1);
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert!(!held.flagged && held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());

        let after = s.log().len();
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[after..]).is_empty());
    }
}

/// A read that spent its whole time waiting on a quiet feed still looks once. Otherwise a host that
/// only waits for messages would never learn the write.
#[tokio::test]
async fn test_unconfirmed_writer_recovers_when_every_read_spends_its_time() {
    let s = Setup::new();
    let targets = [s.target("quiet-1"), s.target("quiet-2")];
    let (mut phone, _writer, keys) =
        unconfirmed_new_writer(&s, &[(&targets[0], &["v1"]), (&targets[1], &["v2"])]).await;
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.config.call_budget_ms = 0;
    let mut left = Vec::new();
    for _ in 0..2 {
        left.push(phone.receive(None).await.unwrap().more);
    }
    assert_eq!(left, [true, false]);
    for (key, expected) in keys.iter().zip(["v1", "v2"]) {
        let held = phone.shared_record(key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), [expected]);
        assert!(!held.flagged && !held.not_taken);
        assert_eq!(marked_write(&phone, key).await, None);
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_deleted_record_retained_and_forgotten() {
    // 1. Retained delete on a history collection takes the delete instead of keeping an
    //    unconfirmed refusal as a copy.
    {
        let s = Setup::new();
        s.protocol.has_history.store(true, SeqCst);
        let target = s.target("hist-del");
        let (mut phone, mut writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
        let key = keys[0];
        s.protocol.has_history.store(false, SeqCst);
        writer.delete_record(&target, vec![]).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);
        s.w.homeserver.set_down(false);
        phone.refresh_identity().await.unwrap();
        phone.receive(None).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content, RecordContent::Deleted);
        assert!(!held.deleted);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 2. Forgotten delete (404) after a newer chain item settles absence without a rollback
    //    alarm, even on a permanent collection.
    {
        let s = Setup::new();
        *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
        let target = RecordTarget::new(kept_items(), b"perm-gone");
        let other = s.target("other");
        let (mut phone, mut writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
        let key = keys[0];
        s.w.dispatch.drop_record(&key).unwrap();
        put_items(&mut writer, &other, &["b"]).await;
        s.w.homeserver.set_down(false);
        phone.refresh_identity().await.unwrap();
        phone.receive(None).await.unwrap();
        assert!(phone.alarm().is_none());
        assert_eq!(stored_record(&phone, &key).await["gone"], true);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 3. Unconfirmed history delete over a held copy that is later confirmed unlisted names its
    //    writer and clears the stored `follow.delete` payload instead of retaining dead bytes.
    {
        let s = Setup::new();
        s.protocol.has_history.store(true, SeqCst);
        let mut phone = s.join("phone").await;
        let target = s.target("hist-del-unlisted");
        put_items(&mut phone, &target, &["a"]).await;
        phone.receive(None).await.unwrap();
        let key = phone.record_key(&target).unwrap();
        let doc_before = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();

        let mut rogue = s.join("rogue").await;
        let rogue_id = rogue.app_id();
        rogue.receive(None).await.unwrap();
        s.protocol.has_history.store(false, SeqCst);
        rogue.delete_record(&target, vec![]).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);

        s.w.homeserver.publish(&doc_before).unwrap();
        s.w.homeserver.set_down(true);
        phone.read_record_fresh(&target).await.unwrap();

        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
        assert!(
            held.may_be_deleted && !held.flagged && !held.deleted,
            "{held:?}"
        );
        assert!(
            !stored_record(&phone, &key).await["follow"]["delete"].is_null(),
            "unconfirmed history delete keeps follow.delete while writer standing is unconfirmed"
        );
        assert!(marked_write(&phone, &key).await.is_some());

        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.read_record_fresh(&target).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
        assert!(
            held.flagged && !held.not_taken && !held.may_be_deleted && !held.deleted,
            "{held:?}"
        );
        assert!(
            phone
                .flagged_writes()
                .await
                .unwrap()
                .iter()
                .any(|f| f.writer == rogue_id)
        );
        assert!(
            stored_record(&phone, &key).await["follow"]["delete"].is_null(),
            "named follow must clear dead follow.delete bytes on disk"
        );
        assert_eq!(marked_write(&phone, &key).await, None);
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_recovers_after_restart() {
    let s = Setup::new();
    let target = s.target("restart");
    let (phone, _writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
    let key = keys[0];
    let phone_id = phone.app_id();
    drop(phone);

    s.w.homeserver.set_down(false);
    let mut phone = s.load(phone_id).await.unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged && !held.not_taken);
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert!(record_reads(&s.log()[before..]).is_empty());
}

#[tokio::test]
async fn test_unconfirmed_writer_superseded_by_newer_write() {
    let s = Setup::new();
    let target = s.target("superseded");
    let (mut phone, mut writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
    let key = keys[0];

    s.w.homeserver.set_down(false);
    phone.refresh_identity().await.unwrap();
    put_items(&mut writer, &target, &["a", "b"]).await;
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert!(!held.flagged && !held.not_taken);
    assert!(
        record_reads(&s.log()[before..]).is_empty(),
        "superseding feed write must clear unconf/ without a key fetch"
    );
}

#[tokio::test]
async fn test_unconfirmed_writer_recovers_or_clears_across_provider_loss() {
    // 1. Listed writer's permanent record recovers cleanly across provider loss without alarm.
    {
        let s = Setup::new();
        *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
        let kept_target = RecordTarget::new(kept_items(), b"loss-kept");
        let (mut phone, mut writer, keys) =
            unconfirmed_new_writer(&s, &[(&kept_target, &["a"])]).await;

        lose_service(&s, 1);
        s.w.homeserver.set_down(false);
        writer.refresh_identity().await.unwrap();
        writer.receive_known(None).await.unwrap();

        phone.refresh_identity().await.unwrap();
        phone.receive_known(None).await.unwrap();
        phone.receive_known(None).await.unwrap();
        assert!(phone.alarm().is_none());
        let kept = phone.shared_record(&keys[0]).await.unwrap().unwrap();
        assert_eq!(ids(kept.content.value()), vec!["a"]);
        assert!(!kept.flagged && !kept.not_taken);

        let before = s.log().len();
        phone.receive_known(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }

    // 2. Permanent record whose writer was distrusted before provider loss is not uploaded on
    //    the new service and clears `unconf/` cleanly as absent without a rollback alarm.
    {
        let s = Setup::new();
        *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
        let gone_target = RecordTarget::new(kept_items(), b"loss-gone");
        let (mut phone, writer, keys) = unconfirmed_new_writer(&s, &[(&gone_target, &["b"])]).await;
        let writer_id = writer.app_id();

        let prev = s.w.dispatch.identity_doc().unwrap().hash();
        let doc =
            s.w.signer
                .sign_next(|body| {
                    body.generation = 2;
                    body.recovery_from = Some(1);
                    body.apps.retain(|a| a.app_id != writer_id);
                    body.removed.push(RemovedApp {
                        app_id: writer_id,
                        distrust_from: START - HOUR,
                    });
                })
                .unwrap();
        s.w.dispatch.recover_in_place(&doc, prev).unwrap();
        s.w.homeserver.set_down(false);

        phone.refresh_identity().await.unwrap();
        phone.receive_known(None).await.unwrap();
        phone.receive_known(None).await.unwrap();
        assert!(phone.alarm().is_none());
        assert_eq!(stored_record(&phone, &keys[0]).await["gone"], true);

        let before = s.log().len();
        phone.receive_known(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_long_outage_sends_no_key_reads_and_paces_homeserver() {
    let s = Setup::new();
    let target = s.target("outage");
    let (mut phone, _writer, keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
    let key = keys[0];

    let before_log = s.log().len();
    let before_hs = s.w.homeserver.identity_reads(&s.w.alice.public());
    for _ in 0..3 {
        s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
        phone.receive(None).await.unwrap();
    }
    assert_eq!(
        s.w.homeserver.identity_reads(&s.w.alice.public()),
        before_hs,
        "receive() within DOC_CACHE_MS must not retry Homeserver"
    );
    assert!(record_reads(&s.log()[before_log..]).is_empty());

    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.receive(None).await.unwrap();
    phone.receive(None).await.unwrap();
    assert_eq!(
        s.w.homeserver.identity_reads(&s.w.alice.public()),
        before_hs + 1
    );
    assert!(record_reads(&s.log()[before_log..]).is_empty());

    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.receive(None).await.unwrap();
    assert_eq!(
        s.w.homeserver.identity_reads(&s.w.alice.public()),
        before_hs + 2
    );
    assert!(record_reads(&s.log()[before_log..]).is_empty());

    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before_log..]).len(), 1);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged && !held.not_taken);
}

#[tokio::test]
async fn test_unconfirmed_writer_reread_cancellation_does_not_leak_confirmation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::transport::{BoxFuture, Request, Response};
    use futures_util::FutureExt;

    struct PauseRecordGet {
        dispatch: Arc<ScriptedDispatch>,
        key_path: String,
        paused: Arc<AtomicBool>,
    }

    impl Transport for PauseRecordGet {
        fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }

        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            let match_key =
                request.method == "GET" && request.path_and_query.ends_with(&self.key_path);
            let dispatch = Arc::clone(&self.dispatch);
            let paused = Arc::clone(&self.paused);
            Box::pin(async move {
                if match_key {
                    paused.store(true, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                }
                dispatch.handle(&request)
            })
        }
    }

    let s = Setup::new();
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;
    let doc_before = s.w.dispatch.identity_doc().unwrap();

    let mut w1 = s.join("w1").await;
    let w1_id = w1.app_id();
    let target1 = s.target("cancel-unconfirmed-1");
    put_items(&mut w1, &target1, &["v1"]).await;
    let key1 = w1.record_key(&target1).unwrap();

    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    w1.keep_peer(&[0xaa; 32]).await.unwrap();
    w1.receive(None).await.unwrap();
    w1.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);

    // Keep w1 unlisted on the Homeserver and hold target1 unconfirmed while Homeserver is down.
    s.w.homeserver.publish(&doc_before).unwrap();
    s.w.homeserver.set_down(true);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    // Bring Homeserver up so reread_unconfirmed confirms identity.json (`Current`), then cancel
    // the receive() future while GET /records/<key1> is suspended.
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    let paused = Arc::new(AtomicBool::new(false));
    let key_path = format!("/records/{}", pubky_dispatch_core::enc::b64(&key1));
    s.router.add(
        ORIGIN,
        Arc::new(PauseRecordGet {
            dispatch: Arc::clone(&s.w.dispatch),
            key_path,
            paused: Arc::clone(&paused),
        }),
    );
    {
        let mut reading = Box::pin(phone.receive(None));
        assert!(reading.as_mut().now_or_never().is_none());
        assert!(
            paused.load(Ordering::SeqCst),
            "receive() must reach GET /records/<key1> after confirming identity.json"
        );
    }
    s.router.add_dispatch(ORIGIN, &s.w.dispatch);

    // A different newly enrolled writer writes target2 while Homeserver goes down again.
    // Reading target2 on the same App must NOT inherit the cancelled reread's confirmation.
    let mut w2 = s.join("w2").await;
    let target2 = s.target("cancel-unconfirmed-2");
    put_items(&mut w2, &target2, &["v2"]).await;
    let key2 = w2.record_key(&target2).unwrap();
    s.w.homeserver.set_down(true);

    phone.read_record_fresh(&target2).await.unwrap();
    assert!(
        phone.flagged_writes().await.unwrap().is_empty(),
        "cancelled reread must not leak confirmed=true to a different writer"
    );
    let held2 = phone.shared_record(&key2).await.unwrap().unwrap();
    assert!(!held2.flagged && held2.not_taken);

    // Once Homeserver recovers (listing w2 and w1), receive() accepts target2 cleanly.
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.receive(None).await.unwrap();
    let held2 = phone.shared_record(&key2).await.unwrap().unwrap();
    assert_eq!(ids(held2.content.value()), vec!["v2"]);
    assert!(!held2.flagged && !held2.not_taken);
    assert!(
        !phone
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .any(|f| f.writer != w1_id)
    );
}

#[tokio::test]
async fn test_unconfirmed_writer_reread_supersession_rechecks_identity() {
    use std::sync::Mutex;

    use crate::transport::{BoxFuture, Request, Response};

    type OnRecordGet = Box<dyn FnOnce() + Send>;

    struct InterceptRecordGet {
        dispatch: Arc<ScriptedDispatch>,
        key_path: String,
        hook: Mutex<Option<OnRecordGet>>,
    }

    impl Transport for InterceptRecordGet {
        fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }

        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            if request.method == "GET"
                && request.path_and_query.ends_with(&self.key_path)
                && let Some(hook) = self.hook.lock().unwrap().take()
            {
                hook();
            }
            let dispatch = Arc::clone(&self.dispatch);
            Box::pin(async move { dispatch.handle(&request) })
        }
    }

    for homeserver_up_for_superseding in [false, true] {
        let case = format!("homeserver_up_for_superseding={homeserver_up_for_superseding}");
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;
        let doc_before = s.w.dispatch.identity_doc().unwrap();

        let mut w1 = s.join("w1").await;
        let target = s.target("supersede-during-get");
        put_items(&mut w1, &target, &["v1"]).await;
        let key = w1.record_key(&target).unwrap();

        // Enroll w2 and build its superseding write over v1 without submitting it yet.
        let mut w2 = s.join("w2").await;
        let doc_with_w2 = s.w.dispatch.identity_doc().unwrap();
        w2.receive(None).await.unwrap();
        let (_, supersede_op) = w2
            .record_op(&target, Some(&value(&["v2"])), vec![])
            .await
            .unwrap();

        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        w1.keep_peer(&[0xaa; 32]).await.unwrap();
        w1.receive(None).await.unwrap();
        w1.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);

        // Publish doc_before (neither w1 nor w2 listed) and take Homeserver down so phone
        // holds w1's write unconfirmed.
        s.w.homeserver.publish(&doc_before).unwrap();
        s.w.homeserver.set_down(true);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        assert!(phone.flagged_writes().await.unwrap().is_empty(), "{case}");

        // Bring Homeserver up with doc_before so reread_unconfirmed confirms identity.json
        // for w1's item_hash, then supersede the record with w2's write right before GET.
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        let key_path = format!("/records/{}", pubky_dispatch_core::enc::b64(&key));
        let dispatch = Arc::clone(&s.w.dispatch);
        let homeserver = Arc::clone(&s.w.homeserver);
        let doc_with_w2_hook = doc_with_w2.clone();
        s.router.add(
            ORIGIN,
            Arc::new(InterceptRecordGet {
                dispatch: Arc::clone(&s.w.dispatch),
                key_path,
                hook: Mutex::new(Some(Box::new(move || {
                    dispatch
                        .app_op(&app_keys("w2"), supersede_op)
                        .expect("w2 supersedes target before GET");
                    if homeserver_up_for_superseding {
                        homeserver.publish(&doc_with_w2_hook).unwrap();
                    } else {
                        homeserver.set_down(true);
                    }
                }))),
            }),
        );

        phone.receive(None).await.unwrap();
        s.router.add_dispatch(ORIGIN, &s.w.dispatch);

        if homeserver_up_for_superseding {
            // Re-checking identity.json discovers w2 and accepts v2 immediately.
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(ids(held.content.value()), vec!["v2"], "{case}");
            assert!(!held.flagged && !held.not_taken, "{case}");
            assert!(phone.flagged_writes().await.unwrap().is_empty(), "{case}");
        } else {
            // Homeserver went down before GET: w2's superseding write must stay unconfirmed
            // rather than falsely refused under w1's earlier confirmation.
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert!(!held.flagged && held.not_taken, "{case}");
            assert!(phone.flagged_writes().await.unwrap().is_empty(), "{case}");

            s.w.homeserver.publish(&doc_with_w2).unwrap();
            s.w.homeserver.set_down(false);
            s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
            phone.receive(None).await.unwrap();
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(ids(held.content.value()), vec!["v2"], "{case}");
            assert!(!held.flagged && !held.not_taken, "{case}");
            assert!(phone.flagged_writes().await.unwrap().is_empty(), "{case}");
        }
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_host_refresh_identity_confirms_without_starving() {
    // 1. A host that calls `refresh_identity()` itself (confirmed `Current` for an unlisted
    //    writer, both proved and undated) must not starve `reread_unconfirmed` by resetting
    //    `own_doc_tried`, and `receive()` reuses that confirmation with no extra Homeserver read.
    for hide_proofs in [false, true] {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let doc_before = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
        let mut writer = s.join("writer").await;
        let writer_id = writer.app_id();
        let target = s.target("host-refresh-unlisted");
        put_items(&mut writer, &target, &["a"]).await;
        let key = writer.record_key(&target).unwrap();
        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer.keep_peer(&[0xaa; 32]).await.unwrap();
        writer.receive(None).await.unwrap();
        writer.flush_cursor().await.unwrap();

        s.w.dispatch.lock().shared.hide_proofs = hide_proofs;
        s.w.homeserver.publish(&doc_before).unwrap();
        s.w.homeserver.set_down(true);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed),
            "hide_proofs={hide_proofs}"
        );
        assert!(!held.flagged && held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());

        s.w.homeserver.set_down(false);
        assert!(matches!(
            phone.refresh_identity().await.unwrap(),
            IdentityRefresh::Current { .. }
        ));
        let hs_before = s.w.homeserver.identity_reads(&s.w.alice.public());
        let log_before = s.log().len();
        phone.receive(None).await.unwrap();
        assert_eq!(
            s.w.homeserver.identity_reads(&s.w.alice.public()),
            hs_before,
            "receive() must reuse the host's fresh confirmation without an extra Homeserver read"
        );
        assert_eq!(record_reads(&s.log()[log_before..]).len(), 1);
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Refused),
            "confirmed refusal must upgrade Unconfirmed to Refused (hide_proofs={hide_proofs})"
        );
        assert!(held.flagged && !held.not_taken);
        assert!(
            phone
                .flagged_writes()
                .await
                .unwrap()
                .iter()
                .any(|f| f.writer == writer_id)
        );
        let after = s.log().len();
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[after..]).is_empty());
    }

    // 2. A confirmation from before a failed look must NEVER count, even at the exact same
    //    clock millisecond.
    {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;
        let doc_before = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
        let mut writer = s.join("writer").await;
        let target = s.target("same-ms-prior-confirm");
        put_items(&mut writer, &target, &["a"]).await;
        let key = writer.record_key(&target).unwrap();
        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer.keep_peer(&[0xaa; 32]).await.unwrap();
        writer.receive(None).await.unwrap();
        writer.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);
        s.w.homeserver.publish(&doc_before).unwrap();

        // Confirm identity.json while Homeserver is up, then take Homeserver down at the
        // exact same millisecond before reading writer's record.
        assert!(matches!(
            phone.refresh_identity().await.unwrap(),
            IdentityRefresh::Current { .. }
        ));
        s.w.homeserver.set_down(true);
        phone.read_record_fresh(&target).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert!(!held.flagged && held.not_taken);
        assert!(phone.flagged_writes().await.unwrap().is_empty());

        // Subsequent receive() at the same millisecond must not treat the pre-failure
        // confirmation as valid.
        let before = s.log().len();
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        assert!(record_reads(&s.log()[before..]).is_empty());
        assert!(phone.flagged_writes().await.unwrap().is_empty());
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert!(!held.flagged && held.not_taken);
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_list_before_feed_keeps_mark_across_older_and_historical() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut known = s.join("known").await;
    let target = s.target("list-before-feed");
    let other = s.target("advance-head");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    let older_record =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    known.receive(None).await.unwrap();
    put_items(&mut known, &target, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;

    // Join `writer`, then checkpoint past `writer`'s identity.json delivery while leaving
    // subsequent writes on the feed.
    let mut writer = s.join("writer").await;
    // Cache `writer`'s certificate on `phone` (as a prior app record or directory read does
    // before `identity.json` catches up) so the feed item for H2 verifies `writer`'s signature
    // and reaches `accept_write`'s standing check directly without calling `/directory`.
    let mut tx = phone.tx().unwrap();
    crate::app::records::store::keep_cert(writer.cert(), &mut tx).unwrap();
    phone.commit(tx).await.unwrap();

    known.receive(None).await.unwrap();
    known.flush_cursor().await.unwrap();
    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    known.keep_peer(&[0xaa; 32]).await.unwrap();
    known.receive(None).await.unwrap();
    known.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);

    // Disable further retention drops so H2 (unconfirmed writer's write) stays on the feed
    // behind a later head.
    s.w.dispatch.set_retention(None);
    writer.receive(None).await.unwrap();
    put_items(&mut writer, &target, &["a", "b", "c"]).await;
    let current_record =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    put_items(&mut known, &other, &["x"]).await;

    // Homeserver is down when phone hits the checkpoint: list runs first at the later head
    // (marking H2 unconfirmed on phone's held copy ["a", "b"]), then the feed walks past H2
    // at its historical placement before the listing head.
    s.w.homeserver.set_down(true);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    assert!(
        phone.flagged_writes().await.unwrap().is_empty(),
        "historical feed item for marked H2 must not name writer"
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert!(!held.flagged && held.not_taken);

    // An older unauthenticated view (H0) of the same key shown while H2 is marked must also
    // leave the `unconf/` mark intact.
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch.lock().shared.records.insert(key, older_record);
    let older_read = phone.read_record_fresh(&target).await.unwrap();
    assert!(matches!(
        older_read,
        RecordRead::Kept {
            reason: KeptReason::Older(_),
            ..
        }
    ));
    s.w.dispatch.lock().shared.hide_proofs = false;
    s.w.dispatch
        .lock()
        .shared
        .records
        .insert(key, current_record);

    // Once Homeserver returns, the preserved `unconf/` mark triggers a key re-read and
    // accepts H2 cleanly.
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b", "c"]);
    assert!(!held.flagged && !held.not_taken);
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    let after = s.log().len();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.receive(None).await.unwrap();
    assert!(record_reads(&s.log()[after..]).is_empty());

    // 2. Taking an unconfirmed first write A at its older position (`!selects_base`) after a
    //    later write B replaced A's follow must preserve B's follow and next-write base.
    {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;

        let mut writer_a = s.join("writer-a").await;
        let mut writer_b = join_scoped(&s, "writer-b", &["sample-a", "sample-c"]).await;
        let earlier_b = writer_b.cert().clone();
        writer_b.receive(None).await.unwrap();
        writer_b.flush_cursor().await.unwrap();

        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer_b.keep_peer(&[0xaa; 32]).await.unwrap();
        writer_b.receive(None).await.unwrap();
        writer_b.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);
        s.w.dispatch.set_retention(None);

        let target = s.target("preserve-follow-b");
        put_items(&mut writer_a, &target, &["a"]).await;
        let key = writer_a.record_key(&target).unwrap();
        let (op_a, proof_a, env_a) = {
            let guard = s.w.dispatch.lock();
            match guard.items.last().expect("write A item") {
                crate::testing::Item::Chain {
                    stub, item, proof, ..
                } => (
                    pubky_dispatch_core::ops::SignedOp::peek(item).unwrap(),
                    proof.clone(),
                    pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap(),
                ),
                _ => panic!("expected chain item for write A"),
            }
        };

        // Hold A as `Unopened::Unconfirmed` while Homeserver is silent.
        s.w.homeserver.set_down(true);
        phone.read_record_fresh(&target).await.unwrap();
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert!(!held.flagged && held.not_taken);

        // B updates the record under `earlier_b`, which is then renewed and closed.
        writer_b.receive(None).await.unwrap();
        put_items(&mut writer_b, &target, &["a", "b"]).await;
        let seq_b = s.w.dispatch.lock().seq;
        let renewed_b = renewed_cert(&s, "writer-b", &["sample-c"]);
        let until_b = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.homeserver.set_down(false);
        s.w.next_doc(|body| list_renewal(body, &earlier_b, &renewed_b, Some(until_b)));
        phone.refresh_identity().await.unwrap();

        // Reading undated B replaces the followed write on `held` with B (unnamed) while
        // `held.content` remains `Unopened::Unconfirmed` (pointing to A).
        s.w.dispatch.lock().shared.hide_proofs = true;
        phone.read_record_fresh(&target).await.unwrap();
        s.w.dispatch.lock().shared.hide_proofs = false;
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert!(!held.flagged && held.not_taken);
        assert_eq!(
            phone
                .records()
                .held_for(&key, None)
                .await
                .unwrap()
                .unwrap()
                .base_application()
                .seq,
            seq_b
        );

        // Now the feed delivers A at its older position (`!selects_base`) while `identity.json`
        // lists `writer_a`: A's content is accepted AND B's follow/base stays preserved.
        let mut tx = phone.tx().unwrap();
        phone
            .feed_record_write(&op_a, proof_a.as_ref(), &env_a, s.w.clock.now_ms(), &mut tx)
            .await
            .unwrap();
        phone.commit(tx).await.unwrap();

        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
        assert!(
            held.not_taken && !held.flagged,
            "follow of later write B must not be dropped when taking A historically"
        );
        assert_eq!(
            phone
                .records()
                .held_for(&key, None)
                .await
                .unwrap()
                .unwrap()
                .base_application()
                .seq,
            seq_b,
            "next write must still build on followed write B, not A"
        );
    }
}

#[tokio::test]
async fn test_owed_deny_stop_still_flushes_deferred_cursor() {
    let s = Setup::new();
    let sample = Arc::new(SampleProtocol::default());
    let req_phone = s.approve(&app_keys("phone"), &ALL_PERMISSIONS);
    let mut phone = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        sample.clone(),
        World::config(),
        req_phone,
    )
    .await
    .unwrap();
    let mut manager = s.join("manager").await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();

    // Advance phone's local cursor without flushing it to Dispatch, then let the defer
    // window elapse so `flush_cursor_if_due` is ready.
    manager.deny(&[0x44; 32]).await.unwrap();
    phone.receive(None).await.unwrap();
    let before_seq = phone.cursor().seq;
    assert!(s.w.dispatch.app(&phone.app_id()).cursor < before_seq);
    s.w.clock.advance_ms(crate::app::MAX_CURSOR_DEFER_MS + 1);

    // An owed deny change stops the feed (`FeedEnd::Stopped`), which must still flush the
    // due deferred cursor just as on main.
    manager.deny(&[0x55; 32]).await.unwrap();
    *sample.failing_deny.lock().unwrap() = 1;
    let report = phone.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(
        s.w.dispatch.app(&phone.app_id()).cursor >= before_seq,
        "owed deny stop must still flush a due deferred cursor"
    );
}

#[tokio::test]
async fn test_unconfirmed_writer_stop_skips_post_feed_work() {
    let s = Setup::new();
    let target = s.target("stop-skips-tail");
    let (mut phone, _writer, _keys) = unconfirmed_new_writer(&s, &[(&target, &["a"])]).await;
    let phone_id = phone.app_id();

    // Publish a newer identity.json on Homeserver that revokes `phone` while Dispatch has
    // not yet received that document; leave a deferred cursor ready to flush.
    s.w.homeserver.set_down(false);
    let revoked_doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != phone_id);
                body.removed.push(RemovedApp {
                    app_id: phone_id,
                    distrust_from: START + 40 * DAY_MS,
                });
            })
            .unwrap();
    s.w.homeserver.publish(&revoked_doc).unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);

    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(report.events.iter().any(|e| matches!(e, AppEvent::Removed)));
    let after_feed = &s.log()[before..];
    assert!(
        record_reads(after_feed).is_empty(),
        "stopped turn must not re-read unconfirmed keys: {after_feed:?}"
    );
    assert!(
        !after_feed
            .iter()
            .any(|line| line.starts_with("POST ") && line.contains("/ops")),
        "stopped turn must not run post-feed cursor flush: {after_feed:?}"
    );
}

#[tokio::test]
async fn test_ordinary_record_reads_do_not_touch_unconfirmed_store_keys() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct UnconfWatcherStore {
        inner: MemoryStore,
        unconf_gets: AtomicUsize,
        unconf_writes: AtomicUsize,
    }

    impl UnconfWatcherStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(),
                unconf_gets: AtomicUsize::new(0),
                unconf_writes: AtomicUsize::new(0),
            }
        }

        fn count_batch(&self, batch: &crate::store::WriteBatch) {
            for write in batch.writes() {
                let key = match write {
                    crate::store::Write::Put { key, .. }
                    | crate::store::Write::Delete { key, .. }
                    | crate::store::Write::DeletePrefix { prefix: key, .. } => key.as_slice(),
                };
                if key.starts_with(b"unconf/") {
                    self.unconf_writes.fetch_add(1, Ordering::SeqCst);
                }
            }
        }

        fn reset(&self) {
            self.unconf_gets.store(0, Ordering::SeqCst);
            self.unconf_writes.store(0, Ordering::SeqCst);
        }
    }

    impl StateStore for UnconfWatcherStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, crate::error::StoreError> {
            if key.starts_with(b"unconf/") {
                self.unconf_gets.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.get(ns, key)
        }

        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<crate::store::KeyValue>, crate::error::StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }

        fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), crate::error::StoreError> {
            self.count_batch(&batch);
            self.inner.commit(batch)
        }

        fn acquire(
            &self,
            ns: &str,
            owner: crate::store::StoreOwner,
        ) -> Result<crate::store::AcquireOutcome, crate::error::StoreError> {
            self.inner.acquire(ns, owner)
        }

        fn commit_if(
            &self,
            ns: &str,
            owner: crate::store::StoreOwner,
            batch: crate::store::WriteBatch,
        ) -> Result<crate::store::CommitOutcome, crate::error::StoreError> {
            self.count_batch(&batch);
            self.inner.commit_if(ns, owner, batch)
        }
    }

    let s = Setup::new();
    let watched = Arc::new(UnconfWatcherStore::new());
    let req = s.approve(&app_keys("phone"), &ALL_PERMISSIONS);
    let mut phone = App::join(
        s.env_on(Arc::clone(&watched) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        req,
    )
    .await
    .unwrap();
    let mut peer = s.join("peer").await;
    phone.receive(None).await.unwrap();
    watched.reset();

    // 1. Ordinary accepted record read (feed + key read) and ordinary own write.
    let ordinary = s.target("ordinary-read");
    put_items(&mut peer, &ordinary, &["a"]).await;
    phone.receive(None).await.unwrap();
    phone.read_record_fresh(&ordinary).await.unwrap();
    put_items(&mut phone, &ordinary, &["a", "own"]).await;

    // 2. First write refused by protocol regression (`forbidden`, named) and by missing
    //    qualified proof (`qualify_items` + `hide_proofs`, unnamed) both stay
    //    `Unopened::Refused` with `flagged == true` (matching main) and touch no `unconf/`
    //    keys.
    let regressed = s.target("first-regression");
    *s.protocol.forbidden.lock().unwrap() = Some("bad".into());
    put_items(&mut peer, &regressed, &["bad"]).await;
    phone.read_record_fresh(&regressed).await.unwrap();
    *s.protocol.forbidden.lock().unwrap() = None;
    let reg_key = phone.record_key(&regressed).unwrap();
    let reg_held = phone.shared_record(&reg_key).await.unwrap().unwrap();
    assert_eq!(
        reg_held.content,
        RecordContent::Unreadable(Unopened::Refused)
    );
    assert!(reg_held.flagged && !reg_held.not_taken);

    let unqualified = s.target("first-unqualified");
    s.protocol.qualify_items.store(true, SeqCst);
    s.w.dispatch.lock().shared.hide_proofs = true;
    put_items(&mut peer, &unqualified, &["first-unqualified"]).await;
    phone.read_record_fresh(&unqualified).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = false;
    s.protocol.qualify_items.store(false, SeqCst);
    let unq_key = phone.record_key(&unqualified).unwrap();
    let unq_held = phone.shared_record(&unq_key).await.unwrap().unwrap();
    assert_eq!(
        unq_held.content,
        RecordContent::Unreadable(Unopened::Refused)
    );
    assert!(unq_held.flagged && unq_held.not_taken);

    // 3. Ordinary 404 key read touches no `unconf/` keys.
    let absent = s.target("ordinary-404");
    phone.read_record_fresh(&absent).await.unwrap();

    assert_eq!(watched.unconf_gets.load(Ordering::SeqCst), 0);
    assert_eq!(watched.unconf_writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn test_unconfirmed_writer_older_view_over_unconfirmed_keeps_mark_and_rereads() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut known = s.join("known").await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;

    let mut writer_a = s.join("writer-a").await;
    let mut writer_b = s.join("writer-b").await;
    let target = s.target("older-over-unconfirmed");
    let key = phone.record_key(&target).unwrap();
    writer_a.receive(None).await.unwrap();
    put_items(&mut writer_a, &target, &["a"]).await;
    let older_record =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    writer_b.receive(None).await.unwrap();
    put_items(&mut writer_b, &target, &["a", "b"]).await;
    let current_record =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();

    let current_item = current_record.revision.item_hash;

    // The checkpoint covers the writes, so the phone meets them only in the gap listing.
    known.receive(None).await.unwrap();
    known.flush_cursor().await.unwrap();
    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    known.keep_peer(&[0xaa; 32]).await.unwrap();
    known.receive(None).await.unwrap();
    known.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);
    s.w.dispatch.set_retention(None);

    // Hold W2 as `Unopened::Unconfirmed` while Homeserver is silent.
    s.w.homeserver.set_down(true);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::Unconfirmed)
    );
    assert!(!held.flagged && held.not_taken);

    // An older unauthenticated view W1 by an unlisted writer at current head must neither
    // flag W1 nor overwrite `unconf/<key>` (which tracks W2).
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch.lock().shared.records.insert(key, older_record);
    phone.read_record_fresh(&target).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = false;
    s.w.dispatch
        .lock()
        .shared
        .records
        .insert(key, current_record);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::Unconfirmed)
    );
    assert!(!held.flagged && held.not_taken);

    assert_eq!(marked_write(&phone, &key).await, Some(current_item));

    // Once Homeserver returns, one read by key takes W2 and its mark is gone.
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert_eq!(marked_write(&phone, &key).await, None);
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert!(record_reads(&s.log()[before..]).is_empty());
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert!(!held.flagged && !held.not_taken);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_unconfirmed_writer_same_version_upload_stays_unflagged_and_rereads() {
    for proved in [false, true] {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        let mut known = s.join("known").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;

        let mut writer_b = s.join("writer-b").await;
        let mut writer_a = s.join("writer-a").await;
        let target = s.target("same-version-upload");
        let key = phone.record_key(&target).unwrap();
        writer_b.receive(None).await.unwrap();
        put_items(&mut writer_b, &target, &["b"]).await;
        let mut record_b =
            s.w.dispatch
                .lock()
                .shared
                .records
                .get(&key)
                .cloned()
                .unwrap();
        if !proved {
            record_b.proof = None;
            record_b.uploaded = Some(false);
        }

        // Drop the record so `writer_a` creates a competing write, shown at the same version as
        // two recovery uploads can be.
        s.w.dispatch.drop_record(&key).unwrap();
        writer_a.receive(None).await.unwrap();
        put_items(&mut writer_a, &target, &["a"]).await;
        let mut record_a =
            s.w.dispatch
                .lock()
                .shared
                .records
                .get(&key)
                .cloned()
                .unwrap();
        record_a.proof = None;
        record_a.uploaded = Some(false);
        record_a.state.version = record_b.state.version;
        let item_a = record_a.revision.item_hash;
        assert!(record_a.revision.seq > record_b.revision.seq);

        // The checkpoint covers the writes, so the phone meets them only in the gap listing.
        known.receive(None).await.unwrap();
        known.flush_cursor().await.unwrap();
        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        known.keep_peer(&[0xaa; 32]).await.unwrap();
        known.receive(None).await.unwrap();
        known.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);
        s.w.dispatch.set_retention(None);

        // Hold upload W2 as `Unopened::Unconfirmed` while Homeserver is silent.
        s.w.homeserver.set_down(true);
        s.w.dispatch.lock().shared.records.insert(key, record_b);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(
            held.content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );
        assert_eq!(held.authenticated, proved);
        phone.take_events();

        // Competing same-version upload W1 shown as current must follow W1 with `named = false`
        // (`flagged == false`, no `FlaggedWrite`) and keep `unconf/` tracking W1.
        s.w.dispatch.lock().shared.records.insert(key, record_a);
        phone.read_record_fresh(&target).await.unwrap();
        let events = phone.take_events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
            "{events:?}"
        );
        assert!(phone.flagged_writes().await.unwrap().is_empty());
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert!(!held.flagged && held.not_taken);

        assert_eq!(marked_write(&phone, &key).await, Some(item_a));

        // Once Homeserver returns, one read by key settles W1: it is taken over an unproved W2, and
        // a proved W2 stays the newest write known.
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert_eq!(record_reads(&s.log()[before..]).len(), 1);
        assert_eq!(marked_write(&phone, &key).await, None);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        if proved {
            assert_eq!(
                held.content,
                RecordContent::Unreadable(Unopened::Unconfirmed)
            );
            assert!(!held.flagged && held.not_taken);
        } else {
            assert_eq!(ids(held.content.value()), vec!["a"]);
            assert!(!held.flagged && !held.not_taken);
        }
        assert!(phone.flagged_writes().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_refused_or_regressed_first_write_preserves_later_follow() {
    for confirmed_grant_refusal in [false, true] {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;

        let mut writer_a = s.join("writer-a").await;
        let writer_a_id = writer_a.app_id();
        let mut writer_b = join_scoped(&s, "writer-b", &["sample-a", "sample-c"]).await;
        let earlier_b = writer_b.cert().clone();
        writer_b.receive(None).await.unwrap();
        writer_b.flush_cursor().await.unwrap();

        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer_b.keep_peer(&[0xaa; 32]).await.unwrap();
        writer_b.receive(None).await.unwrap();
        writer_b.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);
        s.w.dispatch.set_retention(None);

        let target = s.target("preserve-follow-refused-a");
        put_items(&mut writer_a, &target, &["a"]).await;
        let key = writer_a.record_key(&target).unwrap();
        let record_a =
            s.w.dispatch
                .lock()
                .shared
                .records
                .get(&key)
                .cloned()
                .unwrap();
        let (op_a, proof_a, env_a) = {
            let guard = s.w.dispatch.lock();
            match guard.items.last().expect("write A item") {
                crate::testing::Item::Chain {
                    stub, item, proof, ..
                } => (
                    pubky_dispatch_core::ops::SignedOp::peek(item).unwrap(),
                    proof.clone(),
                    pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap(),
                ),
                _ => panic!("expected chain item for write A"),
            }
        };

        // Hold A as `Unopened::Unconfirmed` while Homeserver is silent.
        s.w.homeserver.set_down(true);
        phone.read_record_fresh(&target).await.unwrap();
        assert_eq!(
            phone.shared_record(&key).await.unwrap().unwrap().content,
            RecordContent::Unreadable(Unopened::Unconfirmed)
        );

        // B updates the record under `earlier_b`, which is renewed and closed.
        writer_b.receive(None).await.unwrap();
        put_items(&mut writer_b, &target, &["a", "b"]).await;
        let seq_b = s.w.dispatch.lock().seq;
        let renewed_b = renewed_cert(&s, "writer-b", &["sample-c"]);
        let until_b = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.homeserver.set_down(false);
        s.w.next_doc(|body| {
            list_renewal(body, &earlier_b, &renewed_b, Some(until_b));
            if confirmed_grant_refusal {
                body.apps.retain(|app| app.app_id != writer_a_id);
                body.removed.push(RemovedApp {
                    app_id: writer_a_id,
                    distrust_from: START,
                });
            }
        });
        phone.refresh_identity().await.unwrap();

        // Reading undated B sets `held.follow = Some(B)` while `held.content` stays
        // `Unopened::Unconfirmed` (A).
        s.w.dispatch.lock().shared.hide_proofs = true;
        phone.read_record_fresh(&target).await.unwrap();
        s.w.dispatch.lock().shared.hide_proofs = false;
        assert_eq!(
            phone
                .records()
                .held_for(&key, None)
                .await
                .unwrap()
                .unwrap()
                .base_application()
                .seq,
            seq_b
        );

        if confirmed_grant_refusal {
            // Older view of A failing confirmed grant check (`refused_version`) must not
            // replace `held.follow = Some(B)` with A.
            s.w.dispatch.lock().shared.hide_proofs = true;
            s.w.dispatch.lock().shared.records.insert(key, record_a);
            phone.read_record_fresh(&target).await.unwrap();
            s.w.dispatch.lock().shared.hide_proofs = false;
        } else {
            // Historical feed delivery of A failing `record_regression` (`take_write`
            // regression branch) must not replace `held.follow = Some(B)` with A.
            *s.protocol.forbidden.lock().unwrap() = Some("a".into());
            let mut tx = phone.tx().unwrap();
            phone
                .feed_record_write(&op_a, proof_a.as_ref(), &env_a, s.w.clock.now_ms(), &mut tx)
                .await
                .unwrap();
            phone.commit(tx).await.unwrap();
            *s.protocol.forbidden.lock().unwrap() = None;
        }

        assert_eq!(
            phone
                .records()
                .held_for(&key, None)
                .await
                .unwrap()
                .unwrap()
                .base_application()
                .seq,
            seq_b,
            "confirmed_grant_refusal={confirmed_grant_refusal}: later followed write B must stay the next-write base"
        );
    }

    // Sub-case 3: when competing unconfirmed write B is both followed and marked in
    // `unconf/`, re-evaluating original unconfirmed A through the regression branch
    // (`Taken::Flagged`) must neither overwrite `held.follow = B` nor clear B's `unconf/`
    // reread mark.
    {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        let mut known = s.join("known").await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;

        let mut writer_a = s.join("writer-a").await;
        let doc_with_a = s.w.dispatch.identity_doc().unwrap();
        let mut writer_b = s.join("writer-b").await;
        let doc_with_b = s.w.dispatch.identity_doc().unwrap();
        let target = s.target("preserve-marked-follow-b");
        let key = phone.record_key(&target).unwrap();
        writer_a.receive(None).await.unwrap();
        put_items(&mut writer_a, &target, &["a"]).await;
        let mut record_a =
            s.w.dispatch
                .lock()
                .shared
                .records
                .get(&key)
                .cloned()
                .unwrap();
        let (op_a, proof_a, env_a) = {
            let guard = s.w.dispatch.lock();
            match guard.items.last().expect("write A item") {
                crate::testing::Item::Chain {
                    stub, item, proof, ..
                } => (
                    pubky_dispatch_core::ops::SignedOp::peek(item).unwrap(),
                    proof.clone(),
                    pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap(),
                ),
                _ => panic!("expected chain item for write A"),
            }
        };
        record_a.proof = None;
        record_a.uploaded = Some(false);
        let version_a = record_a.state.version;

        s.w.dispatch.drop_record(&key).unwrap();
        writer_b.receive(None).await.unwrap();
        put_items(&mut writer_b, &target, &["b"]).await;
        let seq_b = s.w.dispatch.lock().seq;
        let mut record_b =
            s.w.dispatch
                .lock()
                .shared
                .records
                .get(&key)
                .cloned()
                .unwrap();
        record_b.proof = None;
        record_b.uploaded = Some(false);
        record_b.state.version = version_a;
        let item_b = record_b.revision.item_hash;

        // The checkpoint covers the writes, so the phone meets them only in the gap listing.
        known.receive(None).await.unwrap();
        known.flush_cursor().await.unwrap();
        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        known.keep_peer(&[0xaa; 32]).await.unwrap();
        known.receive(None).await.unwrap();
        known.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);
        s.w.dispatch.set_retention(None);

        // Hold A as `Unopened::Unconfirmed`, then follow competing same-version upload B so
        // `held.item_hash == A`, `held.follow == Some(B, !named)`, and `unconf/<key> == B`.
        s.w.homeserver.set_down(true);
        s.w.dispatch.lock().shared.records.insert(key, record_a);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        s.w.dispatch
            .lock()
            .shared
            .records
            .insert(key, record_b.clone());
        phone.read_record_fresh(&target).await.unwrap();

        // Publish `doc_with_a` (listing `writer_a`, not `writer_b`) and refresh phone, then
        // re-evaluate A through `take_write`'s regression branch (`Taken::Flagged`).
        s.w.homeserver.publish(&doc_with_a).unwrap();
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        phone.refresh_identity().await.unwrap();
        *s.protocol.forbidden.lock().unwrap() = Some("a".into());
        let mut tx = phone.tx().unwrap();
        phone
            .feed_record_write(&op_a, proof_a.as_ref(), &env_a, s.w.clock.now_ms(), &mut tx)
            .await
            .unwrap();
        phone.commit(tx).await.unwrap();
        *s.protocol.forbidden.lock().unwrap() = None;
        let flagged = phone.flagged_writes().await.unwrap();
        assert_eq!(flagged.len(), 1);
        assert_eq!(
            (flagged[0].key, flagged[0].writer),
            (key, app_keys("writer-a").app_id_bytes())
        );

        // B stays the followed next-write base AND its `unconf/` mark survives for reread.
        assert_eq!(
            phone
                .records()
                .held_for(&key, None)
                .await
                .unwrap()
                .unwrap()
                .base_application()
                .seq,
            seq_b
        );
        assert_eq!(marked_write(&phone, &key).await, Some(item_b));
        s.w.homeserver.publish(&doc_with_b).unwrap();
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert_eq!(record_reads(&s.log()[before..]).len(), 1);
        assert_eq!(marked_write(&phone, &key).await, None);
        let before = s.log().len();
        phone.receive(None).await.unwrap();
        assert!(record_reads(&s.log()[before..]).is_empty());
        let held = phone.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["b"]);
        assert!(!held.flagged && !held.not_taken);
    }
}

#[tokio::test]
async fn test_unconfirmed_writer_historical_write_while_homeserver_silent_is_not_flagged() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut known = s.join("known").await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;

    let mut writer = s.join("writer").await;
    let mut tx = phone.tx().unwrap();
    crate::app::records::store::keep_cert(writer.cert(), &mut tx).unwrap();
    phone.commit(tx).await.unwrap();

    known.receive(None).await.unwrap();
    known.flush_cursor().await.unwrap();
    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    known.keep_peer(&[0xaa; 32]).await.unwrap();
    known.receive(None).await.unwrap();
    known.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);
    s.w.dispatch.set_retention(None);

    // Unlisted `writer` writes W1, then `known` supersedes it with W2, and head moves past.
    let target = s.target("historical-silent-hs");
    let other = s.target("historical-silent-hs-head");
    let key = phone.record_key(&target).unwrap();
    writer.receive(None).await.unwrap();
    put_items(&mut writer, &target, &["a"]).await;
    known.receive(None).await.unwrap();
    put_items(&mut known, &target, &["a", "b"]).await;
    put_items(&mut known, &other, &["x"]).await;

    // With Homeserver silent, phone hits the checkpoint: gap listing sees W2 first, then the
    // feed walks W1 at its historical/overtaken position. Spec 8.2/10.3 forbids naming `writer`
    // while `identity.json` cannot be read.
    s.w.homeserver.set_down(true);
    let mut events = Vec::new();
    for _ in 0..4 {
        events.extend(phone.receive(None).await.unwrap().events);
    }
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "historical write while Homeserver silent must not emit WriteFlagged: {events:?}"
    );
    assert!(
        phone.flagged_writes().await.unwrap().is_empty(),
        "historical write while Homeserver silent must not record a FlaggedWrite"
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert!(!held.flagged && !held.not_taken);
}

#[tokio::test]
async fn test_unconfirmed_writer_rereads_past_inbox_entry_after_gap_listing() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Form {
        QualifiedMark,
        UndatedUpdate,
        DatedObserved,
    }

    for refresh_then_expire in [false, true] {
        for form in [
            Form::QualifiedMark,
            Form::UndatedUpdate,
            Form::DatedObserved,
        ] {
            let s = Setup::new();
            if form == Form::QualifiedMark {
                s.protocol.qualify_items.store(true, SeqCst);
            }
            if form == Form::DatedObserved {
                s.protocol.observe_values.store(true, SeqCst);
            }
            let mut phone = s.join("phone").await;
            let mut known = s.join("known").await;
            let target = s.target("n1");
            let key = phone.record_key(&target).unwrap();
            if form == Form::UndatedUpdate {
                put_items(&mut known, &target, &["n1"]).await;
            }
            phone.receive(None).await.unwrap();
            phone.flush_cursor().await.unwrap();
            let phone_seq = phone.cursor().seq;

            // Join unlisted `writer`, write `target`, and checkpoint past `writer`'s `identity.json`.
            let mut writer = s.join("writer").await;
            writer.receive(None).await.unwrap();
            let expected_items: Vec<&str> = match form {
                Form::QualifiedMark | Form::DatedObserved => vec!["n1"],
                Form::UndatedUpdate => vec!["n1", "n2"],
            };
            put_items(&mut writer, &target, &expected_items).await;
            if form == Form::UndatedUpdate {
                let mut guard = s.w.dispatch.lock();
                let stored = guard.shared.records.get_mut(&key).unwrap();
                stored.proof = None;
                stored.uploaded = Some(false);
            }
            known.receive(None).await.unwrap();
            known.flush_cursor().await.unwrap();
            s.w.clock.advance_ms(31 * DAY_MS);
            s.w.dispatch.set_retention(Some(crate::testing::Retention {
                checkpoint_behind: 1,
                ..crate::testing::Retention::default()
            }));
            known.keep_peer(&[0xaa; 32]).await.unwrap();
            known.receive(None).await.unwrap();
            known.flush_cursor().await.unwrap();
            assert!(s.w.dispatch.retained().1 > phone_seq, "{form:?}");
            s.w.dispatch.set_retention(None);

            // Append an inbox entry between the write and the gap listing so Dispatch `seq`
            // advances above chain `head.seq`.
            let head_seq = s.w.dispatch.lock().tip.seq;
            let (inbox_seq, _) = s.w.note(known.app_id(), "bump-seq");
            assert!(inbox_seq > head_seq, "{form:?}");
            assert_eq!(s.w.dispatch.lock().tip.seq, head_seq, "{form:?}");

            // Homeserver down: gap listing observes `target` at `page.seq == inbox_seq > head_seq`.
            s.w.homeserver.set_down(true);
            for _ in 0..4 {
                phone.receive(None).await.unwrap();
            }
            let held = phone.records().held_for(&key, None).await.unwrap().unwrap();
            assert_eq!(
                held.observed().seq,
                inbox_seq,
                "{form:?} refresh_then_expire={refresh_then_expire}"
            );
            let view = phone.shared_record(&key).await.unwrap().unwrap();
            assert!(!view.flagged && view.not_taken, "{form:?}");
            match form {
                Form::QualifiedMark | Form::DatedObserved => {
                    assert_eq!(
                        view.content,
                        RecordContent::Unreadable(Unopened::Unconfirmed),
                        "{form:?}"
                    );
                }
                Form::UndatedUpdate => {
                    assert_eq!(ids(view.content.value()), vec!["n1"], "{form:?}");
                }
            }
            if form == Form::DatedObserved {
                assert!(
                    phone
                        .protocol_get("sample", b"accepted-items")
                        .await
                        .unwrap()
                        .is_none(),
                    "{form:?}"
                );
            }

            // Homeserver returns: re-read at `KeyAtKnownTip(head_seq)` counts as observed at
            // `held.observed` (`inbox_seq`), taking the write, observing it, and clearing `unconf/`,
            // both when `receive()` refreshes itself and when an earlier `refresh_identity()` has
            // already moved `own_doc` ahead and `DOC_CACHE_MS` has since expired.
            s.w.homeserver.set_down(false);
            s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
            if refresh_then_expire {
                phone.refresh_identity().await.unwrap();
                s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
            }
            let before = s.log().len();
            let report = phone.receive(None).await.unwrap();
            assert_eq!(record_reads(&s.log()[before..]).len(), 1, "{form:?}");
            let view = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(ids(view.content.value()), expected_items, "{form:?}");
            assert!(!view.flagged && !view.not_taken, "{form:?}");
            assert!(phone.flagged_writes().await.unwrap().is_empty(), "{form:?}");
            if form != Form::UndatedUpdate {
                assert!(
                    phone
                        .records_needing_care(&items().name)
                        .await
                        .unwrap()
                        .is_empty(),
                    "{form:?}"
                );
            }
            if form == Form::DatedObserved {
                assert_eq!(
                    ids(phone
                        .protocol_get("sample", b"accepted-items")
                        .await
                        .unwrap()
                        .as_deref()),
                    vec!["n1"],
                    "{form:?}"
                );
                let current = phone
                    .current_collection(&items(), &report)
                    .await
                    .unwrap()
                    .expect("collection current after reread");
                assert!(current.uncertain_keys.is_empty(), "{form:?}");
                assert_eq!(current.live.len(), 1, "{form:?}");
            }

            // The mark is gone, so a subsequent `receive` sends no GET for the key.
            assert_eq!(marked_write(&phone, &key).await, None, "{form:?}");
            let before = s.log().len();
            phone.receive(None).await.unwrap();
            assert_eq!(
                record_reads(&s.log()[before..]).len(),
                0,
                "{form:?} refresh_then_expire={refresh_then_expire}"
            );
        }
    }
}

/// A write whose value doesn't open waits for its writer's standing like any other, and is
/// refused for its value once `identity.json` was read (Dispatch wire 6.2 steps 4 and 7).
#[tokio::test]
async fn test_unconfirmed_writer_unopenable_write_is_flagged_once_confirmed() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let mut wallet = s.join("wallet").await;
    let target = s.target("unopenable");
    let key = phone.record_key(&target).unwrap();
    super::record_reads::put_unopenable_record(&s, &mut wallet, &target).await;

    s.w.homeserver.set_down(true);
    phone.read_record_fresh(&target).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::Unconfirmed)
    );
    assert!(!held.flagged && held.not_taken);
    assert!(marked_write(&phone, &key).await.is_some());

    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.flagged && !held.not_taken, "{:?}", held.content);
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::DoesNotOpen)
    );
    let flagged = phone.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1);
    assert!(flagged[0].reason.starts_with("Dispatch wire 6.2 step 7"));
    assert_eq!(marked_write(&phone, &key).await, None);
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert!(record_reads(&s.log()[before..]).is_empty());
}

/// Helper reading the `at_version` recorded in `unconf/<key>`, if any.
async fn marked_version(app: &App, key: &[u8; 32]) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct Mark {
        at_version: u64,
    }
    let path = format!("unconf/{}", pubky_dispatch_core::enc::b64(key));
    app.reader()
        .get::<Mark>(&path)
        .await
        .unwrap()
        .map(|mark| mark.at_version)
}

/// When 16 newer-version unconfirmed marks fill a full `RECORD_REREADS_PER_READ` batch and a
/// same-version mark waits behind them while an identity look is allowed, `receive` keeps
/// `more = true` so the host's normal receive loop drains both groups on a quiet feed.
#[tokio::test]
async fn test_unconfirmed_writer_drains_same_version_after_full_newer_batch() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;
    let v1 =
        s.w.homeserver
            .identity_doc(&s.w.alice.public())
            .unwrap()
            .version();

    let mut writer_a = s.join("writer-a").await;
    let doc_v2 = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let v2 = doc_v2.version();
    assert!(v2 > v1);
    let mut newer_keys = Vec::new();
    for i in 0..crate::app::RECORD_REREADS_PER_READ {
        let target = s.target(&format!("newer-{i}"));
        put_items(&mut writer_a, &target, &[&format!("n{i}")]).await;
        newer_keys.push(writer_a.record_key(&target).unwrap());
    }

    let mut writer_b = s.join("writer-b").await;
    let doc_v3 = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let same_target = s.target("same-behind-16");
    put_items(&mut writer_b, &same_target, &["s0"]).await;
    let same_key = writer_b.record_key(&same_target).unwrap();

    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    writer_b.keep_peer(&[0xaa; 32]).await.unwrap();
    writer_b.receive(None).await.unwrap();
    writer_b.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);
    s.w.dispatch.set_retention(None);

    // Homeserver silent: phone crosses the gap listing, sits at the feed tip, and marks all
    // 17 writes at `at_version = v1`.
    s.w.homeserver.set_down(true);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    assert_eq!(phone.cursor().seq, s.w.dispatch.lock().seq);
    for key in newer_keys.iter().chain(std::iter::once(&same_key)) {
        assert_eq!(marked_version(&phone, key).await, Some(v1));
    }

    // Phone learns `doc_v2` (listing `writer_a`, not `writer_b`). Re-reading `same_target` by
    // key while Homeserver is down again renews its mark to `at_version = v2`, leaving 16
    // `newer` marks (`v1 < v2`) and 1 `same` mark (`v2 == v2`) on a quiet feed.
    s.w.homeserver.publish(&doc_v2).unwrap();
    s.w.homeserver.set_down(false);
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    s.w.homeserver.set_down(true);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.read_record_fresh(&same_target).await.unwrap();
    for key in &newer_keys {
        assert_eq!(marked_version(&phone, key).await, Some(v1));
    }
    assert_eq!(marked_version(&phone, &same_key).await, Some(v2));
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    // Homeserver returns with `doc_v3` on a quiet feed (after pacing expires):
    // normal host receive loop drains all 16 newer marks first (`more = true`, 0 Homeserver
    // reads), then refreshes and drains the same-version mark (`more = false`).
    s.w.homeserver.publish(&doc_v3).unwrap();
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    assert_eq!(phone.cursor().seq, s.w.dispatch.lock().seq);
    let hs_before = s.w.homeserver.identity_reads(&s.w.alice.public());
    let first = phone.receive(None).await.unwrap();
    assert!(
        first.more,
        "same-version mark left behind 16 newer marks must keep more = true"
    );
    assert_eq!(
        s.w.homeserver.identity_reads(&s.w.alice.public()),
        hs_before,
        "full newer batch must not query Homeserver before draining newer marks"
    );
    let second = phone.receive(None).await.unwrap();
    assert!(!second.more);

    for (i, key) in newer_keys.iter().enumerate() {
        let held = phone.shared_record(key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec![format!("n{i}")]);
        assert!(!held.flagged && !held.not_taken);
        assert_eq!(marked_write(&phone, key).await, None);
    }
    let held_same = phone.shared_record(&same_key).await.unwrap().unwrap();
    assert_eq!(ids(held_same.content.value()), vec!["s0"]);
    assert!(!held_same.flagged && !held_same.not_taken);
    assert_eq!(marked_write(&phone, &same_key).await, None);
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert!(record_reads(&s.log()[before..]).is_empty());
}

/// When a budget-limited batch fetches a newer-version mark whose response intentionally preserves
/// that mark unchanged (such as an older unauthenticated view), deferred same-version continuation
/// does not spin `more = true` without progress; once the current view returns, both groups drain
/// through the normal receive loop.
#[tokio::test]
async fn test_unconfirmed_writer_unchanged_older_view_does_not_spin_more() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut known = s.join("known").await;
    let target_a = s.target("older-no-spin");
    put_items(&mut phone, &target_a, &["a"]).await;
    let key_a = phone.record_key(&target_a).unwrap();
    let older_record =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key_a)
            .cloned()
            .unwrap();
    known.receive(None).await.unwrap();
    put_items(&mut known, &target_a, &["a", "b"]).await;
    phone.receive(None).await.unwrap();
    phone.flush_cursor().await.unwrap();
    let phone_seq = phone.cursor().seq;
    let v1 =
        s.w.homeserver
            .identity_doc(&s.w.alice.public())
            .unwrap()
            .version();

    let mut writer_a = s.join("writer-a").await;
    let doc_v2 = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let v2 = doc_v2.version();
    assert!(v2 > v1);
    writer_a.receive(None).await.unwrap();
    put_items(&mut writer_a, &target_a, &["a", "b", "c"]).await;
    let current_record =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key_a)
            .cloned()
            .unwrap();

    let mut writer_b = s.join("writer-b").await;
    let doc_v3 = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let target_b = s.target("same-after-older");
    put_items(&mut writer_b, &target_b, &["s0"]).await;
    let key_b = writer_b.record_key(&target_b).unwrap();

    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.dispatch.set_retention(Some(crate::testing::Retention {
        checkpoint_behind: 1,
        ..crate::testing::Retention::default()
    }));
    writer_b.keep_peer(&[0xaa; 32]).await.unwrap();
    writer_b.receive(None).await.unwrap();
    writer_b.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.retained().1 > phone_seq);
    s.w.dispatch.set_retention(None);

    // Homeserver silent: phone crosses the gap listing and marks both keys at `v1`.
    s.w.homeserver.set_down(true);
    for _ in 0..4 {
        phone.receive(None).await.unwrap();
    }
    assert_eq!(phone.cursor().seq, s.w.dispatch.lock().seq);
    assert_eq!(marked_version(&phone, &key_a).await, Some(v1));
    assert_eq!(marked_version(&phone, &key_b).await, Some(v1));

    // Phone learns `doc_v2` (listing `writer_a`, not `writer_b`) and renews `target_b` at `v2`.
    s.w.homeserver.publish(&doc_v2).unwrap();
    s.w.homeserver.set_down(false);
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    s.w.homeserver.set_down(true);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    phone.read_record_fresh(&target_b).await.unwrap();
    assert_eq!(marked_version(&phone, &key_a).await, Some(v1));
    assert_eq!(marked_version(&phone, &key_b).await, Some(v2));

    // Dispatch serves an older unauthenticated view for `key_a` that preserves `key_a`'s mark
    // unchanged without pacing Homeserver, while budget exhaustion stops scanning right at `key_b`.
    s.w.homeserver.publish(&doc_v3).unwrap();
    s.w.homeserver.set_down(false);
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch
        .lock()
        .shared
        .records
        .insert(key_a, older_record);
    phone.config.call_budget_ms = 0;

    let before = s.log().len();
    let stalled = phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(
        !stalled.more,
        "unchanged mark with zero progress must not spin more = true"
    );
    assert_eq!(marked_version(&phone, &key_a).await, Some(v1));
    assert_eq!(marked_version(&phone, &key_b).await, Some(v2));

    // Once Dispatch serves the current record again, the budget-stopped batch drains `key_a`
    // (`more = true` for deferred `key_b`) and the next normal receive drains `key_b`.
    s.w.dispatch.lock().shared.hide_proofs = false;
    s.w.dispatch
        .lock()
        .shared
        .records
        .insert(key_a, current_record);
    let first = phone.receive(None).await.unwrap();
    assert!(first.more);
    let second = phone.receive(None).await.unwrap();
    assert!(!second.more);

    let held_a = phone.shared_record(&key_a).await.unwrap().unwrap();
    assert_eq!(ids(held_a.content.value()), vec!["a", "b", "c"]);
    assert!(!held_a.flagged && !held_a.not_taken);
    assert_eq!(marked_write(&phone, &key_a).await, None);
    let held_b = phone.shared_record(&key_b).await.unwrap().unwrap();
    assert_eq!(ids(held_b.content.value()), vec!["s0"]);
    assert!(!held_b.flagged && !held_b.not_taken);
    assert_eq!(marked_write(&phone, &key_b).await, None);
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    // 2. When a same-version `Current` refresh newly acquires reusable confirmation without
    //    advancing `own_doc.version()`, an unchanged first mark still continues once so the next
    //    receive can reuse confirmation, then stops if the next already-confirmed turn also makes
    //    no progress.
    {
        let s = Setup::new();
        let mut phone = s.join("phone").await;
        let mut known = s.join("known").await;
        let mut target_a = s.target("same-confirm-a");
        let mut target_b = s.target("same-confirm-b");
        let mut key_a = phone.record_key(&target_a).unwrap();
        let mut key_b = phone.record_key(&target_b).unwrap();
        if pubky_dispatch_core::enc::b64(&key_a) > pubky_dispatch_core::enc::b64(&key_b) {
            std::mem::swap(&mut target_a, &mut target_b);
            std::mem::swap(&mut key_a, &mut key_b);
        }
        put_items(&mut phone, &target_a, &["a"]).await;
        let older_record =
            s.w.dispatch
                .lock()
                .shared
                .records
                .get(&key_a)
                .cloned()
                .unwrap();
        known.receive(None).await.unwrap();
        put_items(&mut known, &target_a, &["a", "b"]).await;
        phone.receive(None).await.unwrap();
        phone.flush_cursor().await.unwrap();
        let phone_seq = phone.cursor().seq;
        let doc_v1 = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
        let v1 = doc_v1.version();

        let mut writer = s.join("writer").await;
        writer.receive(None).await.unwrap();
        put_items(&mut writer, &target_a, &["a", "b", "c"]).await;
        put_items(&mut writer, &target_b, &["b1"]).await;

        s.w.clock.advance_ms(31 * DAY_MS);
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            ..crate::testing::Retention::default()
        }));
        writer.keep_peer(&[0xaa; 32]).await.unwrap();
        writer.receive(None).await.unwrap();
        writer.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.retained().1 > phone_seq);
        s.w.dispatch.set_retention(None);

        s.w.homeserver.publish(&doc_v1).unwrap();
        s.w.homeserver.set_down(true);
        for _ in 0..4 {
            phone.receive(None).await.unwrap();
        }
        assert_eq!(phone.cursor().seq, s.w.dispatch.lock().seq);
        assert_eq!(marked_version(&phone, &key_a).await, Some(v1));
        assert_eq!(marked_version(&phone, &key_b).await, Some(v1));

        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        s.w.dispatch.lock().shared.hide_proofs = true;
        s.w.dispatch
            .lock()
            .shared
            .records
            .insert(key_a, older_record);
        phone.config.call_budget_ms = 0;

        let first = phone.receive(None).await.unwrap();
        assert!(
            first.more,
            "newly acquired Current confirmation must count as progress once"
        );
        let hs_after_first = s.w.homeserver.identity_reads(&s.w.alice.public());
        let second = phone.receive(None).await.unwrap();
        assert_eq!(
            s.w.homeserver.identity_reads(&s.w.alice.public()),
            hs_after_first,
            "second receive must reuse the fresh confirmation without another Homeserver read"
        );
        assert!(
            !second.more,
            "already-confirmed turn with unchanged mark must stop instead of spinning"
        );
    }
}
