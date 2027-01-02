//! Restore: duties it carries, a reduced scope, and the receive key it rotates.

use super::*;

/// `app` tells `msg_id` given up, its delivery unknown, while its outbox still holds it.
async fn give_up_unknown(app: &mut App, msg_id: &str) {
    let mut tx = app.tx().unwrap();
    app.keep_duty(
        &mut tx,
        crate::app::events::Duty::DeliveryUnknown {
            msg_id: msg_id.to_owned(),
        },
    )
    .unwrap();
    app.commit(tx).await.unwrap();
}

fn told_unknown(events: &[AppEvent], msg_id: &str) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::DeliveryUnknown { msg_id: m, .. } if m == msg_id))
        .count()
}

#[tokio::test]
async fn test_restore_duties_carried_give_up_is_not_delivered_again() {
    // A give-up the backup carries as a duty event: the restored outbox doesn't deliver
    // the message, and tells it once (Dispatch spec 12.4).
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let msg_id = app.queue(s.note("given up")).await.unwrap();
    give_up_unknown(&mut app, &msg_id).await;
    let backup = app.backup().await.unwrap();
    assert!(backup.outbox.iter().any(|item| item.msg_id() == msg_id));
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    restored.flush_outbox().await.unwrap();
    assert!(s.peer.received().is_empty());
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(told_unknown(&events, &msg_id), 1, "{events:?}");
}

#[tokio::test]
async fn test_restore_duties_give_up_past_the_outbox_budget_is_not_named_left_out() {
    // A message past the carried outbox's budget whose give-up the backup carries isn't
    // also named left out: the restore tells it once, as the give-up it is.
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let text = "x".repeat(40_000);
    let mut last = String::new();
    loop {
        for _ in 0..10 {
            s.w.clock.advance_ms(1);
            last = app.queue(s.note(&text)).await.unwrap();
        }
        if !app.backup().await.unwrap().outbox_left_out.is_empty() {
            break;
        }
    }
    give_up_unknown(&mut app, &last).await;
    let backup = app.backup().await.unwrap();
    assert!(!backup.outbox_left_out.iter().any(|(id, _)| *id == last));
    assert!(!backup.outbox.iter().any(|item| item.msg_id() == last));
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(told_unknown(&events, &last), 1, "{events:?}");
}

#[tokio::test]
async fn test_scope_reduction_cuts_off_receive_key_and_triggers_immediate_rotation() {
    // A renewal removing any scope cuts off the app's earlier receive keys at the renewing
    // delivery, advances `apps_version`, answers pre-reduction envelopes with `409 stale_key`
    // (`not_current` until the app re-registers, `added_apps` with the updated record and new
    // receive key once it does), and makes the app rotate immediately upon taking the reduced
    // certificate without waiting for the rotation interval or an opened envelope (Dispatch
    // spec 3.2, 3.6, 12.2; wire 3.8, 6.2, 7.6).
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = join_scoped(&s, "phone", &["sample-a", "sample-c"]).await;
    let wallet_id = wallet.cert().app_id();
    let wallet_id_text = pubky_dispatch_core::enc::zbase32_encode(&wallet_id);

    // Note wallet's pre-reduction receive key (n = 0) and apps_version.
    let apps_version_before = s.w.dispatch.apps_version();
    let old_rk = wallet
        .backup()
        .await
        .unwrap()
        .receive_keys
        .into_iter()
        .find(|k| k.key.n == 0)
        .expect("initial receive key");

    // Deliver a scope-removing reduction for wallet (removes `sample-a`, keeps `sample-c`).
    // Advance only 1 second (well below the 24-hour rotation interval), and wallet has opened
    // zero envelopes.
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

    // 1. Immediately after the renewing delivery (before wallet comes online):
    //    `apps_version` advanced, wallet has no current receive key, and an envelope wrapped
    //    to wallet's pre-reduction kid gets `409 stale_key` with wallet in `not_current`.
    assert_eq!(s.w.dispatch.apps_version(), apps_version_before + 1);
    let phone_rk = phone
        .backup()
        .await
        .unwrap()
        .receive_keys
        .into_iter()
        .find(|k| k.key.n == 0)
        .expect("phone key");
    let stale_env = pubky_dispatch_core::envelope::seal(
        &s.w.alice.public(),
        &[
            pubky_dispatch_core::envelope::Recipient::new(old_rk.key.public),
            pubky_dispatch_core::envelope::Recipient::new(phone_rk.key.public),
        ],
        b"sealed-before-reduction",
        false,
    )
    .unwrap();
    let phone_client = crate::client::DispatchClient::new(
        crate::testing::DISPATCH_ORIGIN,
        s.w.alice.public(),
        crate::client::Credentials::App {
            identity: s.w.alice.public(),
            keys: app_keys("phone"),
            cert: phone.cert().clone(),
        },
        Some(s.w.dispatch.service_key()),
        s.env().transport,
        s.w.clock.clone(),
    )
    .unwrap();
    let err = phone_client
        .append(stale_env.clone(), apps_version_before, None)
        .await
        .unwrap_err();
    match err {
        crate::ClientError::Dispatch {
            code: pubky_dispatch_core::http::ErrorCode::StaleKey,
            current,
            ..
        } => {
            let not_current: Vec<&str> = current["not_current"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect();
            assert!(
                not_current.contains(&wallet_id_text.as_str()),
                "wallet must be in not_current before re-registering: {current}"
            );
            assert!(
                current["receive_keys"].as_array().unwrap().is_empty(),
                "cut-off app must not appear in receive_keys: {current}"
            );
        }
        other => panic!("expected 409 stale_key, got {other:?}"),
    }

    // 2. When wallet reads its feed (without advancing the 24h interval and with no opened
    //    envelopes), it takes the reduced certificate, delivers its updated `app.put`, and
    //    immediately rotates to receive key `n = 1`.
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Rotated { n: 1 })),
        "scope reduction must trigger immediate rotation: {:?}",
        report.events
    );
    assert_eq!(s.w.dispatch.apps_version(), apps_version_before + 2);

    // 3. After wallet re-registered `n = 1`, a stale sender still wrapping to pre-reduction
    //    `old_kid` at `apps_version_before` gets `409 stale_key` with wallet in `added_apps`
    //    (carrying its updated `app_record` with the reduced cert and new `receive_key`), NOT
    //    in `receive_keys`.
    let err_after = phone_client
        .append(stale_env, apps_version_before, None)
        .await
        .unwrap_err();
    match err_after {
        crate::ClientError::Dispatch {
            code: pubky_dispatch_core::http::ErrorCode::StaleKey,
            current,
            ..
        } => {
            assert!(
                current["receive_keys"].as_array().unwrap().is_empty(),
                "re-registered reduced app must appear in added_apps, not receive_keys: {current}"
            );
            let added = current["added_apps"].as_array().unwrap();
            let entry = added
                .iter()
                .find(|e| e["app_id"].as_str() == Some(wallet_id_text.as_str()))
                .expect("wallet in added_apps");
            let app_rec_doc: pubky_dispatch_core::sig::SignedDoc =
                serde_json::from_value(entry["app_record"].clone()).unwrap();
            let app_rec =
                pubky_dispatch_core::records::AppRecord::verify(&app_rec_doc, &s.w.alice.public())
                    .unwrap();
            assert_eq!(app_rec.cert().hash(), renewed.hash());
            let rk_doc: pubky_dispatch_core::sig::SignedDoc =
                serde_json::from_value(entry["record"].clone()).unwrap();
            let rk =
                pubky_dispatch_core::records::ReceiveKeyRecord::verify(&rk_doc, app_rec.cert())
                    .unwrap();
            assert_eq!(rk.n(), 1);
        }
        other => panic!("expected 409 stale_key with added_apps, got {other:?}"),
    }

    // 4. Reading past the `n = 1` registration deletes the retired pre-reduction key `n = 0`.
    wallet.receive(None).await.unwrap();
    let remaining_ns: Vec<u64> = wallet
        .backup()
        .await
        .unwrap()
        .receive_keys
        .into_iter()
        .map(|k| k.key.n)
        .collect();
    assert_eq!(remaining_ns, vec![1]);
}

#[tokio::test]
async fn test_restore_from_older_backup_after_scope_reduction_registers_above_the_cutoff() {
    // An app registers n = 0..3, a scope-removing renewal cuts off n = 3 (leaving no current
    // receive key in the directory), and the app is restored from an older backup holding only
    // n = 0 (Dispatch spec 3.6, 12.4; Dispatch wire 6.2). The restored app must discover the
    // cutoff floor (`current.highest_n = 3`), register n = 4 above it, take its earlier
    // registrations n = 1..3 as its own, and go on.
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    // Take a backup while the app only holds receive key n = 0.
    let old_backup = wallet.backup().await.unwrap();
    assert_eq!(
        old_backup
            .receive_keys
            .iter()
            .map(|k| k.key.n)
            .collect::<Vec<_>>(),
        vec![0]
    );

    // Rotate through n = 1, 2, 3 after the backup.
    for expected_n in 1..=3 {
        s.w.clock.advance_ms(1_000);
        assert!(wallet.rotate().await.unwrap());
        assert!(wallet.state.receive.keys.contains_key(&expected_n));
    }

    // Deliver a scope-removing renewal cutting off n = 3 while the app hasn't updated yet.
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    drop(wallet);

    // Restore from the older backup (holding only n = 0 and the pre-reduction certificate).
    let mut restored = s.restore_fresh(&old_backup).await.unwrap();

    // The first read finds the reduced certificate ahead in the feed, delivers app.put with
    // it, learns `highest_n = 3` from the 409 conflict, and registers n = 4; then it reads
    // the feed from the restored cursor.
    let report = restored.receive(None).await.unwrap();
    assert!(restored.alarm().is_none(), "alarm: {:?}", restored.alarm());
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert!(
        restored.state.receive.keys.contains_key(&4),
        "expected n = 4 registered above cutoff n = 3, got {:?}",
        restored.state.receive.keys.keys().collect::<Vec<_>>()
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Rotated { n: 4 })),
        "expected Rotated {{ n: 4 }}: {:?}",
        report.events
    );

    // The feed's registrations n = 1..3 from before key 4 are the app's own, told once.
    let second = restored.receive(None).await.unwrap();
    assert_eq!(restored.pause(), None);
    assert_eq!(taken(&restored), vec![1, 2, 3]);
    let mut told = elsewhere(&report.events);
    told.extend(elsewhere(&second.events));
    assert!(matches!(told[..], [(1, Some(_))]), "{told:?}");
}

#[tokio::test]
async fn test_restore_not_ended_by_a_key_of_its_backup_in_the_feed() {
    // The backup holds key 1 with its registration unanswered; the app registered key 2
    // after it, and a scope-removing renewal cut that off. The restored app takes its
    // certificate from the feed ahead, registers a key of its own, and then meets both keys
    // in the feed: key 1 isn't the restore's own, and key 2 is taken as the app's.
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    s.w.dispatch
        .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
    assert!(wallet.rotate().await.is_err());
    let backup = wallet.backup().await.unwrap();
    for _ in 0..2 {
        s.w.clock.advance_ms(1_000);
        assert!(wallet.rotate().await.unwrap());
    }
    assert_eq!(wallet.receive_key_numbers().last(), Some(&2));
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    drop(wallet);

    let mut restored = s.restore_fresh(&backup).await.unwrap();
    for _ in 0..2 {
        restored.receive(None).await.unwrap();
        assert_eq!(restored.pause(), None);
    }
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(restored.receive_key_numbers().last(), Some(&3));
    assert_eq!(taken(&restored), vec![2]);
    assert!(!restored.restore_key_open());
}

/// A wallet's backup, three notes sent to it since, and then a renewal that took a scope
/// from it, which cuts off its receive key: the earlier certificate no longer counts.
async fn backed_up_before_a_reduction(s: &Setup) -> (crate::app::AppBackup, Vec<u64>, AppCert) {
    let mut wallet = join_scoped(s, "wallet", &["sample-a", "sample-c"]).await;
    let backup = wallet.backup().await.unwrap();
    let me = wallet.app_id();
    let notes = (0..3).map(|_| s.w.note(me, "queued").0).collect();
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(s, "wallet", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    assert!(s.w.dispatch.app(&me).receive_key.is_none());
    (backup, notes, renewed)
}

fn one_item_a_page() -> AppConfig {
    AppConfig {
        page_size: 1,
        ..World::config()
    }
}

/// `backup` restored on `store`, reading one item a page.
async fn restored_on(
    s: &Setup,
    store: &Arc<dyn StateStore>,
    backup: &crate::app::AppBackup,
) -> App {
    let env = s.env_on(Arc::clone(store));
    App::restore(env, s.protocol.clone(), one_item_a_page(), backup)
        .await
        .unwrap()
}

/// `backup` restored on a store of its own, reading one item a page.
async fn restored_by_items(s: &Setup, backup: &crate::app::AppBackup) -> App {
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    restored_on(s, &store, backup).await
}

#[tokio::test]
async fn test_restore_after_a_scope_removal_hands_nothing_over_before_its_key() {
    // The service takes the restore's key only under the renewed certificate, which lies
    // ahead in the feed, behind notes of several pages: the app looks for it there, and
    // hands nothing over until its key is registered (Dispatch spec 12.4 "Receive keys").
    let s = Setup::new();
    let (backup, notes, renewed) = backed_up_before_a_reduction(&s).await;
    let mut restored = restored_by_items(&s, &backup).await;
    // One read's pages reach the certificate.
    restored.config.page_size = 2;
    let start = restored.cursor();
    // The key is refused, the record goes, and the key's second registration is lost.
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 2,
    });
    assert!(restored.receive_and_look_up(None).await.is_err());
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(restored.cursor(), start);
    assert!(restored.restore_key_open());
    assert!(restored.end_reconcile_for("sample").await.is_err());

    let mut events = Vec::new();
    loop {
        let report = restored.receive_and_look_up(None).await.unwrap();
        assert!(!restored.restore_key_open());
        events.extend(report.events);
        if !report.more {
            break;
        }
    }
    for seq in notes {
        // Its sender's document doesn't list the certificate here, so the check that names it
        // is what says that the note was handled.
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::MessageDropped { seq: at, .. } if *at == seq)),
            "{seq}: {events:?}"
        );
    }
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_restore_look_ahead_for_its_certificate_goes_on_at_the_next_read() {
    // Each call has time for one page: the look for the certificate goes on where the last
    // one stopped, so it comes to an end however long the feed is.
    let s = Setup::new();
    let (backup, notes, renewed) = backed_up_before_a_reduction(&s).await;
    let mut restored = restored_by_items(&s, &backup).await;
    restored.config.call_budget_ms = 0;
    let start = restored.cursor();
    let mut looks = 0;
    while restored.cert().hash() != renewed.hash() {
        assert_eq!(restored.cursor(), start);
        let _ = restored.receive(None).await;
        looks += 1;
        assert!(looks < 20, "the look never ends");
    }
    assert!(looks > notes.len());
    assert!(!restored.restore_key_open());
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
}

#[tokio::test]
async fn test_restore_after_a_scope_removal_delivers_the_record_its_backup_owed() {
    // The app had taken the renewed certificate, and its record under it hadn't reached the
    // service when the backup was taken: the restore delivers it before its key.
    let s = Setup::new();
    let (backup, _, renewed) = backed_up_before_a_reduction(&s).await;
    let mut wallet = restored_by_items(&s, &backup).await;
    wallet.config.page_size = 2;
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(wallet.receive(None).await.is_err());
    let backup = wallet.backup().await.unwrap();
    assert_eq!(backup.cert, *renewed.signed());
    let held = s.w.dispatch.app(&wallet.app_id()).record.unwrap();
    assert_ne!(held, backup.record);
    drop(wallet);

    let mut restored = restored_by_items(&s, &backup).await;
    restored.receive(None).await.unwrap();
    assert!(!restored.restore_key_open());
    assert_eq!(
        s.w.dispatch.app(&restored.app_id()).record.as_ref(),
        Some(restored.record())
    );
    assert_eq!(s.w.dispatch.app(&restored.app_id()).receive_n, Some(1));
}

/// How often `events` tell that the app took a certificate.
fn certificates_taken(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, AppEvent::CertificateTaken { .. }))
        .count()
}

#[tokio::test]
async fn test_restore_reads_a_reduction_the_homeserver_does_not_show_yet() {
    // The signer delivers a reduction to the service before it publishes it, after the
    // restore read its entry and before its key was registered. The service then refuses the
    // key, and the document the app holds is the one before: the app reads the directory
    // again, takes the renewal and goes on, also when it was loaded again in between
    // (Dispatch wire 3.8, Dispatch spec 12.4).
    for loaded in [false, true] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        let backup = wallet.backup().await.unwrap();
        let me = wallet.app_id();
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let mut restored = restored_on(&s, &store, &backup).await;
        s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
            path: "ops".into(),
            after: 0,
        });
        assert!(restored.receive(None).await.is_err());
        assert!(restored.state.restore.as_ref().unwrap().key_checked);

        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let published = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
        s.w.homeserver.publish(&published).unwrap();

        if loaded {
            drop(restored);
            let env = s.env_on(Arc::clone(&store));
            restored = App::load(env, s.protocol.clone(), one_item_a_page(), me)
                .await
                .unwrap();
        }
        let report = restored.receive(None).await.unwrap();
        assert!(!restored.state.provider.is_gone(), "{loaded}");
        assert!(!report.stopped);
        assert_eq!(restored.cert().hash(), renewed.hash());
        assert_eq!(certificates_taken(&report.events), 1);
        assert!(!restored.restore_key_open());
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(1));
    }
}

#[tokio::test]
async fn test_restore_finds_its_certificate_behind_its_cursor() {
    // The backup was made after the app read its renewal's `cert.put` and before the own
    // `identity.json` listed it: only the feed up to the backup's cursor holds it, so the
    // look goes on from the feed's start once it met the end, one page a call at worst.
    let mut looked = Vec::new();
    for budget_ms in [None, Some(0)] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        let me = wallet.app_id();
        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        wallet.receive(None).await.unwrap();
        let backup = wallet.backup().await.unwrap();
        assert_eq!(backup.cert, *earlier.signed());
        s.w.note(me, "after the backup");
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

        let mut restored = restored_by_items(&s, &backup).await;
        let start = restored.cursor();
        if let Some(budget_ms) = budget_ms {
            restored.config.call_budget_ms = budget_ms;
        }
        let mut looks = 0;
        while restored.restore_key_open() {
            assert_eq!(restored.cursor(), start);
            let _ = restored.receive(None).await;
            looks += 1;
            assert!(looks < 40, "the look never ends");
        }
        looked.push(looks);
        assert_eq!(restored.cert().hash(), renewed.hash());
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(1));
    }
    assert!(looked[0] < looked[1], "{looked:?}");
}

#[tokio::test]
async fn test_app_refused_for_a_renewal_not_published_yet_is_not_gone() {
    // The signer delivers a renewal to the service before it publishes it, and a record the
    // app kept under the earlier certificate goes before its feed: the refusal isn't final
    // while the service's own document lists the renewal (Dispatch wire 3.8, 7.2).
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    wallet.receive(None).await.unwrap();
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let mut member = serde_json::Map::new();
    member.insert("v".into(), serde_json::json!(1));
    let _ = wallet
        .set_protocol_member("sample", Some(member), None)
        .await;
    assert!(wallet.state.pending_record.is_some());
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let published = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    s.w.homeserver.publish(&published).unwrap();
    // The refusal; then the feed, the record waiting for its certificate; then the renewal.
    assert!(wallet.receive(None).await.is_err());
    assert!(!wallet.state.provider.is_gone());
    for _ in 0..2 {
        assert!(!wallet.receive(None).await.unwrap().stopped);
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(wallet.state.pending_record.is_none());
}

#[tokio::test]
async fn test_restore_delivers_the_record_its_backup_owed_as_it_is() {
    // The backup holds the listed certificate and its record: the restore sends that very
    // record, again after a lost request, and tells no certificate taken.
    let s = Setup::new();
    let (backup, _, renewed) = backed_up_before_a_reduction(&s).await;
    let mut wallet = restored_by_items(&s, &backup).await;
    wallet.config.page_size = 2;
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(wallet.receive(None).await.is_err());
    let backup = wallet.backup().await.unwrap();
    assert_eq!(backup.cert, *renewed.signed());
    drop(wallet);

    let mut restored = restored_by_items(&s, &backup).await;
    let me = restored.app_id();
    s.w.clock.advance_ms(1_000);
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(restored.receive(None).await.is_err());
    s.w.clock.advance_ms(1_000);
    let mut events = restored.receive(None).await.unwrap().events;
    events.extend(restored.take_events());
    assert_eq!(certificates_taken(&events), 0, "{events:?}");
    assert_eq!(s.w.dispatch.app(&me).record, Some(backup.record));
    assert!(!restored.restore_key_open());
}

#[tokio::test]
async fn test_restore_keeps_its_unanswered_key_when_a_reduction_cut_it_off() {
    // The service took the restore's key 1 and its answer was lost; a sender sealed to it,
    // and then a reduction cut it off. The app comes back once the service dropped the
    // answer, or the batch altogether (Dispatch wire 6.4 step 5): the refusal then names no
    // number, or 1 as the highest one registered. Either way the app registers above it, and
    // keeps key 1 until the read passes that registration.
    for batch_dropped in [false, true] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        let backup = wallet.backup().await.unwrap();
        let me = wallet.app_id();
        let mut restored = restored_by_items(&s, &backup).await;
        s.w.dispatch
            .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
        assert!(restored.receive_and_look_up(None).await.is_err());
        let own = restored.state.receive.keys[&1].key.kid;
        s.w.note(me, "to the restore's first key");
        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
        if batch_dropped {
            s.w.dispatch.lock().batches.clear();
        } else {
            s.w.clock
                .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
            assert!(restored.receive_and_look_up(None).await.is_err());
        }

        let mut more = restored.receive_and_look_up(None).await.unwrap().more;
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(2), "{batch_dropped}");
        assert_eq!(restored.state.receive.keys[&1].key.kid, own);
        while more {
            let report = restored.receive_and_look_up(None).await.unwrap();
            let unopened = |event: &AppEvent| matches!(event, AppEvent::Unopenable { .. });
            assert!(!report.events.iter().any(unopened));
            more = report.more;
        }
        assert_eq!(restored.receive_key_numbers(), [2]);
        assert_eq!(restored.pause(), None);
    }
}

#[tokio::test]
async fn test_restore_of_a_key_never_sent_still_rotates_after_a_reduction() {
    // The backup holds key 1, which never reached the service, and a reduction cut key 0 off:
    // the refusal of key 2 only says that 0 was the highest number, which doesn't prove
    // anything of key 2. That the service then registers key 1 does.
    for multi_device in [false, true] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        wallet.set_multi_device(multi_device).await.unwrap();
        let me = wallet.app_id();
        wallet.new_key(1).await.unwrap();
        let backup = wallet.backup().await.unwrap();
        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

        let mut restored = restored_by_items(&s, &backup).await;
        restored.receive(None).await.unwrap();
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(1));
        assert_eq!(restored.receive_key_numbers().last(), Some(&1));
        assert!(restored.rotate().await.unwrap());
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(2));
    }
}

#[tokio::test]
async fn test_rotation_answered_too_late_goes_above_a_key_cut_off() {
    // A rotation's answer was lost, a reduction cut its key off, and the app comes back once
    // the service dropped the answer: no key is current, and no refusal names a number.
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let me = wallet.app_id();
    s.w.dispatch
        .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
    assert!(wallet.rotate().await.is_err());
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    s.w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    assert!(!wallet.rotate().await.unwrap());
    for _ in 0..2 {
        wallet.receive(None).await.unwrap();
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(s.w.dispatch.app(&me).receive_n, Some(2));
    assert_eq!(wallet.receive_key_numbers().last(), Some(&2));
}

#[tokio::test]
async fn test_rotate_before_first_read_after_restore_does_not_mark_key_checked() {
    // Calling `rotate()` on a fresh restore before the first `receive()` must not mark the
    // restore's key check done or allow record changes to overwrite a newer published app
    // record before the directory is read (Dispatch spec 12.4).
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let backup = wallet.backup().await.unwrap();

    // Publish a newer app record after the backup.
    let mut member = serde_json::Map::new();
    member.insert("v".into(), serde_json::json!(1));
    wallet
        .set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    drop(wallet);

    // Restore from the older backup and rotate before the first read.
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    assert!(restored.rotate().await.unwrap());

    // The restore key check is still pending, so record changes stay refused until receive().
    let state = restored.state.restore.as_ref().expect("restore state");
    assert!(
        !state.key_checked,
        "rotate() before first read must not set key_checked"
    );
    assert!(!state.key_open && !state.key_current);

    let mut second_member = serde_json::Map::new();
    second_member.insert("v".into(), serde_json::json!(2));
    assert!(matches!(
        restored
            .set_protocol_member("sample", Some(second_member.clone()), None)
            .await
            .unwrap_err(),
        AppError::Refused(Refusal::NotNow(_))
    ));

    // After the first read, the directory is checked and the newer published app record was
    // read; the restore's own key was registered already, so no other one is. The entry shows
    // that key, which says nothing of the backup's.
    restored.receive(None).await.unwrap();
    let state = restored.state.restore.as_ref().expect("restore state");
    assert!(state.key_checked && !state.key_current);
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
    let listed_record =
        pubky_dispatch_core::records::AppRecord::verify(restored.record(), &s.w.alice.public())
            .unwrap();
    let listed = listed_record
        .body()
        .protocol("sample")
        .and_then(|m| m.get("v"))
        .and_then(|v| v.as_i64());
    assert_eq!(listed, Some(1));
}
