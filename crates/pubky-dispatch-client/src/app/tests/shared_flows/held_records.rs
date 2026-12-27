//! Records held until their keys arrive, reopening them, and missed items.

use super::*;

#[tokio::test]
async fn test_records_missed_item_lists_the_collections_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    let listings = |s: &Setup| {
        s.log()
            .iter()
            .filter(|l| l.contains("records?collection"))
            .count()
    };
    let before = listings(&s);
    app.receive(None).await.unwrap();
    assert_eq!(listings(&s), before);
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(listings(&s), before + 1);
}

// -------------------------------------------------------------------------------------
// Records held unreadable until their keys arrive (Dispatch spec 3.5)

/// A listing a widening renewal owes waits for the keys of the scope it added: listed
/// before them, the record would be held `Unreadable`.
#[tokio::test]
async fn test_records_listing_after_a_widening_waits_for_the_keys() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let key =
        pubky_dispatch_core::enc::unb64_array::<32>(&phone_record(&s, &mut phone).await).unwrap();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert_alone(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    // The key of sample-a is missing, so the listing waits.
    let listings = s.w.dispatch.lock().shared.listings;
    wallet.receive(None).await.unwrap();
    assert_eq!(
        s.w.dispatch.lock().shared.listings,
        listings,
        "no listing yet"
    );
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    // Once the keys arrive, the next read lists, and the record opens.
    store_parts_for(&s, &renewed);
    wallet.receive(None).await.unwrap();
    wallet.receive(None).await.unwrap();
    assert!(s.w.dispatch.lock().shared.listings > listings);
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A record written at a new data epoch whose key reaches the app late is held
/// `Unreadable`, then opened when the key arrives, without a listing.
#[tokio::test]
async fn test_records_held_unreadable_opens_once_its_key_arrives() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
        "for now"
    );
    let listings = s.w.dispatch.lock().shared.listings;
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(s.w.dispatch.lock().shared.listings, listings, "no listing");
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::RecordChanged { key: k } if *k == key)),
        "{:?}",
        report.events
    );
}

/// A store whose commits that end an owed reopening fail, as many times as `failing` says.
struct FailingReopen {
    inner: MemoryStore,
    failing: std::sync::Mutex<u32>,
}

impl StateStore for FailingReopen {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, crate::error::StoreError> {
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
        let ends_reopen = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Delete { key, .. } if key.as_slice() == b"reopen")
        });
        let fails = ends_reopen && {
            let mut left = self.failing.lock().unwrap();
            let fails = *left > 0;
            *left = left.saturating_sub(1);
            fails
        };
        if fails {
            return Err(crate::error::StoreError::Unavailable);
        }
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
    ) -> Result<crate::store::AcquireOutcome, crate::store::StoreError> {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
        batch: crate::store::WriteBatch,
    ) -> Result<crate::store::CommitOutcome, crate::store::StoreError> {
        let ends_reopen = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Delete { key, .. } if key.as_slice() == b"reopen")
        });
        let fails = ends_reopen && {
            let mut left = self.failing.lock().unwrap();
            let fails = *left > 0;
            *left = left.saturating_sub(1);
            fails
        };
        if fails {
            return Err(crate::error::StoreError::Unavailable);
        }
        self.inner.commit_if(ns, owner, batch)
    }
}

/// The reopening a key owes is kept with the key: when its own commit fails after the key
/// was taken, the read goes on and reports it, and the next read reopens the record held
/// `Unreadable`, though no fetch takes a key again.
#[tokio::test]
async fn test_records_reopening_that_fails_is_made_at_the_next_read() {
    let s = Setup::new();
    let store = Arc::new(FailingReopen {
        inner: MemoryStore::new(),
        failing: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
    );
    // The key arrives, and the reopening's commit fails at each try of that read: after
    // the page, and at the read's end.
    *store.failing.lock().unwrap() = 2;
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ReopeningOwed { .. })),
        "{:?}",
        report.events
    );
    assert!(
        wallet.scope_key(2, "sample-a").is_some(),
        "the key was taken"
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert!(held.content.value().is_none(), "not reopened yet");
    // The next read reopens it.
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let ns = crate::store::client_namespace(&wallet.app_id());
    assert!(
        store.get(&ns, b"reopen").unwrap().is_none(),
        "nothing owed after"
    );
}

/// An explicit listing of a record held `Unreadable` opens it once its key is held: the
/// same write, by its item hash, is taken as opened.
#[tokio::test]
async fn test_records_relist_opens_a_record_held_unreadable() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.list_collection(&items()).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
        "for now"
    );
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive(None).await.unwrap();
    wallet.list_collection(&items()).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A record whose value doesn't open with its key held stays `Unreadable`: tried again
/// once, when the key arrives, and flagged then; a later read doesn't try it again.
#[tokio::test]
async fn test_records_unopenable_with_its_key_held_is_tried_once() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    // The phone writes a value sealed under a key that isn't epoch 2's.
    let target = s.target("n1");
    let (_, kind) = phone
        .record_op(&target, Some(&value(&["a"])), vec![])
        .await
        .unwrap();
    let OpKind::RecordPut(mut put) = kind else {
        unreachable!("a record op");
    };
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &[3; 32],
        &s.w.alice.public(),
        2,
        "sample-a",
        &put.key,
        &value(&["a"]),
    )
    .unwrap();
    let key = put.key;
    s.w.dispatch
        .app_op(&app_keys("phone"), OpKind::RecordPut(put))
        .unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
        "for now"
    );
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(
        flagged_rules(&report.events).len(),
        1,
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::DoesNotOpen),
        "for good"
    );
    // Not tried at every read, nor at a fetch that takes no key.
    for _ in 0..2 {
        let report = wallet.receive(None).await.unwrap();
        assert_no_flagged_rules(&report.events);
    }
    wallet.fetch_key_bundle().await.unwrap();
    assert!(flagged_rules(&wallet.take_events()).is_empty());
    // Nor at a later key's arrival: it won't open.
    s.w.next_doc(|body| body.data_epoch = 3);
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert!(wallet.scope_key(3, "sample-a").is_some());
    assert_no_flagged_rules(&report.events);
}

/// The wallet holding `n1` sealed at epoch 2, whose key it lacks, and the key of epoch 3,
/// the current one, so it could write.
async fn record_waiting_for_an_older_key(
    s: &Setup,
    wallet: &mut App,
    phone: &mut App,
) -> RecordTarget {
    record_at_a_new_epoch(s, wallet, phone).await;
    s.w.next_doc(|body| body.data_epoch = 3);
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    let cert = wallet.cert().clone();
    for part in seal_bundle_parts(&s.w.alice, &cert, 3, 3, &has_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: cert.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    wallet.receive_known(None).await.unwrap();
    assert!(wallet.scope_key(3, "sample-a").is_some());
    assert!(wallet.scope_key(2, "sample-a").is_none());
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    assert_eq!(
        wallet.shared_record(&key).await.unwrap().unwrap().content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 })
    );
    target
}

/// A value the app can't open yet isn't overwritten by an update built on nothing.
#[tokio::test]
async fn test_records_update_waits_for_the_key_of_a_held_value() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = record_waiting_for_an_older_key(&s, &mut wallet, &mut phone).await;
    let key = wallet.record_key(&target).unwrap();
    let held = s.w.dispatch.record(&key).unwrap().state.version;
    let error = wallet
        .update_record(&target, vec![], |_| Some(value(&["mine"])))
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert_eq!(s.w.dispatch.record(&key).unwrap().state.version, held);
}

/// An explicit write overwrites a value held unopened for want of its key: the caller saw
/// it in `content` and chose to, and the write builds on the version held.
#[tokio::test]
async fn test_records_explicit_write_overwrites_a_value_waiting_for_its_key() {
    for delete in [false, true] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = record_waiting_for_an_older_key(&s, &mut wallet, &mut phone).await;
        let key = wallet.record_key(&target).unwrap();
        let held = s.w.dispatch.record(&key).unwrap().state.version;
        let written = if delete {
            wallet.delete_record(&target, vec![]).await.unwrap()
        } else {
            wallet
                .put_record(&target, &value(&["mine"]), vec![])
                .await
                .unwrap()
        };
        let expected: Vec<&str> = if delete { vec![] } else { vec!["mine"] };
        assert_eq!(ids(written.content.value()), expected, "delete: {delete}");
        assert!(s.w.dispatch.record(&key).unwrap().state.version > held);
    }
}

/// The position in the request log of the last request matching `what`.
fn last_request(s: &Setup, what: impl Fn(&str) -> bool) -> Option<usize> {
    s.log().iter().rposition(|line| what(line))
}

/// Dispatch wire 7.4.4: after a `missed` item the app lists its collections before it hands
/// any later item of the read to its protocol, so an entry behind the item is never judged
/// on records the listing would change. Here the note's effect batch follows the listing.
#[tokio::test]
async fn test_records_missed_item_lists_before_a_later_entry_in_the_same_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let missed = s.w.dispatch.push_missed(3, START, START + 1);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s.send_shop_note(shop, app.app_id(), "after the miss");
    assert!(seq > missed);
    let report = app.receive_known(None).await.unwrap();
    assert!(super::moves::has(&report.events, |e| matches!(
        e,
        AppEvent::Missed { .. }
    )));
    // The read stopped at the item, listed, and read on from it: the note came after.
    let listed = last_request(&s, |l| l.contains("records?collection")).unwrap();
    let from_item = format!("feed?after=1:{missed}&");
    let read_on = last_request(&s, |l| l.contains(&from_item)).unwrap();
    assert!(listed < read_on, "{:?}", s.log());
    // Processed once, in that read.
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
    app.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1);
}

/// A listing a `missed` item owes that fails ends the read at the item: nothing after it
/// is handed over or passed, and the next read lists first, then processes the entry once.
#[tokio::test]
async fn test_records_missed_item_listing_failure_consumes_nothing_after_it() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let missed = s.w.dispatch.push_missed(3, START, START + 1);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s.send_shop_note(shop, app.app_id(), "after the miss");
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "records?collection".into(),
        after: 0,
    });
    app.receive_known(None).await.unwrap_err();
    assert_eq!(handed(&s, &note.msg_id), 0);
    assert!(app.cursor().seq >= missed && app.cursor().seq < seq);
    // Neither the owed listing nor the re-send notice is lost: the notice's writes are
    // committed with the item, and the listing stays owed.
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 1);
    assert!(
        app.protocol_get("sample", format!("missed/{missed}").as_bytes())
            .await
            .unwrap()
            .is_some()
    );
    let ns = crate::store::client_namespace(&app.app_id());
    assert!(s.w.store.get(&ns, b"list_due").unwrap().is_some());
    app.receive_known(None).await.unwrap();
    // The protocol was told of the miss once; the note handed over once, after the listing
    // the next read made first.
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 1);
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
    let listed = last_request(&s, |l| l.contains("records?collection")).unwrap();
    let read_on = last_request(&s, |l| l.contains("/feed?")).unwrap();
    assert!(listed < read_on, "{:?}", s.log());
}

/// A Dispatch that shows one `missed` item after another can't make a read list again and
/// again: each read lists at most once, a later item that owes a listing ends the read
/// there, and the next read lists first. Every entry is still handed over once.
#[tokio::test]
async fn test_records_missed_items_in_a_row_list_once_a_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let mut notes = Vec::new();
    for text in ["one", "two", "three"] {
        s.w.dispatch.push_missed(3, START, START + 1);
        let (_, note) = s
            .peer
            .send_to(
                &s.w.dispatch,
                shop,
                "sample.note",
                json!({ "text": text }),
                &[app.app_id()],
            )
            .unwrap();
        notes.push(note);
    }
    let listings = |s: &Setup| {
        s.log()
            .iter()
            .filter(|l| l.contains("records?collection"))
            .count()
    };
    for read in 0..3 {
        let before = listings(&s);
        app.receive_known(None).await.unwrap();
        assert_eq!(listings(&s), before + 1, "read {read}");
        assert_eq!(handed(&s, &notes[read].msg_id), 1, "read {read}");
        if let Some(next) = notes.get(read + 1) {
            assert_eq!(handed(&s, &next.msg_id), 0, "read {read}");
        }
    }
    let before = listings(&s);
    app.receive_known(None).await.unwrap();
    assert_eq!(listings(&s), before);
    assert!(notes.iter().all(|note| handed(&s, &note.msg_id) == 1));
}

/// `missed` items in a row owe one listing, made after the last of them and before the
/// entry behind them, in one read.
#[tokio::test]
async fn test_records_missed_items_side_by_side_share_one_listing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let mut last = 0;
    for _ in 0..3 {
        last = s.w.dispatch.push_missed(3, START, START + 1);
    }
    let (seq, note) = s.send_shop_note(shop, app.app_id(), "behind them");
    let listings = |s: &Setup| {
        s.log()
            .iter()
            .filter(|l| l.contains("records?collection"))
            .count()
    };
    let before = listings(&s);
    app.receive_known(None).await.unwrap();
    assert_eq!(listings(&s), before + 1);
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 3);
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
    let from_last = format!("feed?after=1:{last}&");
    assert!(
        s.log().iter().any(|l| l.contains(&from_last)),
        "{:?}",
        s.log()
    );
}

/// Dispatch spec 8.2, wire 7.4.4: a `missed` item whose times don't parse asks for no
/// re-send, but still owes the listing, made before the entry behind it.
#[tokio::test]
async fn test_records_missed_item_with_unparsable_times_still_owes_the_listing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let missed = s.w.dispatch.push_missed_unparsable(3);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s.send_shop_note(shop, app.app_id(), "behind it");
    app.receive_known(None).await.unwrap();
    assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    let listed = last_request(&s, |l| l.contains("records?collection")).unwrap();
    let from_item = format!("feed?after=1:{missed}&");
    let read_on = last_request(&s, |l| l.contains(&from_item)).unwrap();
    assert!(listed < read_on, "{:?}", s.log());
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
}

/// While a listing is owed and fails, no owed call of the protocol is made again before
/// it: the read ends at the listing (Dispatch spec 8.2). Once it succeeds, the owed call is
/// made.
#[tokio::test]
async fn test_records_owed_listing_goes_before_the_protocols_owed_calls() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    // The protocol fails its missed-entries call once: the call is owed.
    *s.protocol.sample.failing.lock().unwrap() = 1;
    s.w.dispatch.push_missed(3, START, START + 1);
    // The read that fails the call stops after the item, the listing owed.
    assert!(app.receive(None).await.unwrap().stopped);
    for _ in 0..2 {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "records?collection".into(),
            after: 0,
        });
        app.receive(None).await.unwrap_err();
        assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    }
    app.receive(None).await.unwrap();
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 1);
}

/// A listing that can't be made yet, for want of the scope key of a collection's read
/// scope, stops the read before any entry is handed over; receiving waits for the key, and
/// nothing is passed or lost meanwhile.
#[tokio::test]
async fn test_records_owed_listing_waiting_for_a_key_hands_nothing_over() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    // The app lacks the key of its read scope at the current epoch.
    let held = app.state.scope_keys.keys.clone();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    let missed = s.w.dispatch.push_missed(3, START, START + 1);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s.send_shop_note(shop, app.app_id(), "behind it");
    for _ in 0..2 {
        app.receive_known(None).await.unwrap();
        assert_eq!(handed(&s, &note.msg_id), 0);
        assert!(app.cursor().seq >= missed && app.cursor().seq < seq);
    }
    // The key comes back: the next read lists, then hands the entry over once.
    let mut tx = app.tx().unwrap();
    for key in &held {
        tx.put(
            &crate::app::state::key::scope(key.data_epoch, &key.scope),
            key,
        )
        .unwrap();
    }
    app.commit(tx).await.unwrap();
    app.state.scope_keys.keys = held;
    app.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
}

/// `listing_owed` is true from a join, a restore and a `missed` item until a listing runs:
/// while it is, a record's absence from the copy decides nothing.
#[tokio::test]
async fn test_records_listing_owed_until_a_listing_runs() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    assert!(app.listing_owed().await.unwrap(), "after joining");
    app.receive(None).await.unwrap();
    assert!(
        !app.listing_owed().await.unwrap(),
        "after the first read's listing"
    );
    // A missed item whose listing fails: still owed.
    s.w.dispatch.push_missed(3, START, START + 1);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "records?collection".into(),
        after: 0,
    });
    app.receive(None).await.unwrap_err();
    assert!(app.listing_owed().await.unwrap(), "after a missed item");
    app.receive(None).await.unwrap();
    assert!(!app.listing_owed().await.unwrap(), "after the listing ran");
    // A restore owes one too.
    let backup = app.backup().await.unwrap();
    let restored = s.restore_fresh(&backup).await.unwrap();
    assert!(restored.listing_owed().await.unwrap(), "after a restore");
}

/// A listing that waits for a scope key reads no feed, so the part that answers a
/// full-bundle request never shows there: the app asks again once `KEY_REQUEST_RETRY_MS`
/// has passed. The signer's first answer still lacks the key; its second has it, and the
/// read after lists and hands the entry over. Each waiting read says why nothing arrives,
/// and rotates its receive key when due.
#[tokio::test]
async fn test_records_owed_listing_waiting_for_a_key_asks_again() {
    use crate::app::keys::KEY_REQUEST_RETRY_MS;
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    let shop = s.peer.apps()[0].cert.app_id();
    // A note opened, so a rotation comes due with time.
    s.send_shop_note(shop, me, "first");
    app.receive_known(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    let (_, note) = s.send_shop_note(shop, me, "behind it");
    let asked = |events: &[AppEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::FullBundleRequested))
            .count()
    };
    let waits = |events: &[AppEvent]| {
        events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey))
    };
    // The read that passes the missed item asks once.
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(asked(&report.events), 1, "{:?}", report.events);
    // The signer answers with a part that lacks the key: no request again yet.
    let no_keys = |_: &str| false;
    let epoch = s.w.dispatch.identity_doc().unwrap().data_epoch();
    for part in seal_bundle_parts(&s.w.alice, &cert, 1, epoch, &no_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    let report = app.receive_known(None).await.unwrap();
    assert!(waits(&report.events), "{:?}", report.events);
    assert_eq!(asked(&report.events), 0);
    assert_eq!(handed(&s, &note.msg_id), 0);
    // Past the interval, and a day on so a rotation is due: asked again, and rotated.
    let keys = app.receive_key_numbers();
    s.w.clock.advance_ms(KEY_REQUEST_RETRY_MS.max(DAY_MS));
    let report = app.receive_known(None).await.unwrap();
    assert!(waits(&report.events), "{:?}", report.events);
    assert_eq!(asked(&report.events), 1, "{:?}", report.events);
    assert!(app.receive_key_numbers().len() > keys.len());
    assert_eq!(handed(&s, &note.msg_id), 0);
    // The second answer has the key: the next read lists, then hands the entry over.
    store_parts_for(&s, &cert);
    let report = app.receive_known(None).await.unwrap();
    assert!(!waits(&report.events), "{:?}", report.events);
    assert_eq!(handed(&s, &note.msg_id), 1);
}

/// A `missed` item met mid-read owes a listing that waits for a key no read fetches at its
/// start, a full-bundle request being outstanding: the read fetches the bundle at the item,
/// takes the key the signer stored since, lists, and hands the entry behind it over in the
/// same read.
#[tokio::test]
async fn test_records_listing_at_a_missed_item_fetches_the_key_and_reads_on() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    app.receive_known(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    app.state.bundle.full_requested_ms = Some(s.w.clock.now_ms());
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    tx.put(crate::app::state::key::BUNDLE, &app.state.bundle)
        .unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    store_parts_for(&s, &cert);
    let shop = s.peer.apps()[0].cert.app_id();
    let (_, note) = s.send_shop_note(shop, me, "behind it");
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1, "{:?}", report.events);
    assert!(!app.listing_owed().await.unwrap());
}

/// Records held `Unreadable` whose reopened writes together pass one commit's size: the
/// reopening owed once their key arrives must not keep every later read from the feed.
#[tokio::test]
async fn test_records_reopening_too_large_for_one_commit_keeps_reads_going() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive_and_look_up(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive_and_look_up(None).await.unwrap();
    let pad = "x".repeat(200 * 1024);
    let mut keys = Vec::new();
    for n in 0..80 {
        let target = s.target(&format!("big{n}"));
        let big = json!({ "items": ["a"], "pad": pad })
            .to_string()
            .into_bytes();
        phone.put_record(&target, &big, vec![]).await.unwrap();
        keys.push(phone.record_key(&target).unwrap());
    }
    // The records take more pages than one read's budget: reads go on while it says so.
    for _ in 0..8 {
        if !wallet.receive_and_look_up(None).await.unwrap().more {
            break;
        }
    }
    for key in &keys {
        let held = wallet.shared_record(key).await.unwrap().unwrap();
        assert!(held.content.value().is_none(), "held unreadable for now");
    }
    store_parts_for(&s, &wallet.cert().clone());
    let first = wallet.receive_and_look_up(None).await;
    // A note sent after the key: a read that gets to the feed takes it.
    let (seq, _) = s.w.note(wallet.app_id(), "after the key");
    let mut results = Vec::new();
    for _ in 0..3 {
        results.push(wallet.receive_and_look_up(None).await.map(|_| ()));
    }
    assert!(
        results.iter().all(Result::is_ok),
        "the first read after the key: {first:?}; later reads: {results:?}"
    );
    assert!(wallet.cursor().seq >= seq, "the feed is read on");
    for key in &keys {
        let held = wallet.shared_record(key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
    }
}

/// A reopening of more records than one commit takes that fails after its first commit:
/// the mark stays, since only the last commit clears it, and the rest open at the next
/// try.
#[tokio::test]
async fn test_records_reopening_cut_short_keeps_the_rest_owed() {
    let s = Setup::new();
    let store = Arc::new(FailingRecordCommit {
        inner: MemoryStore::new(),
        armed: std::sync::Mutex::new(None),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    let pad = "x".repeat(200 * 1024);
    let mut keys = Vec::new();
    for n in 0..80 {
        let target = s.target(&format!("big{n}"));
        let big = json!({ "items": ["a"], "pad": pad })
            .to_string()
            .into_bytes();
        phone.put_record(&target, &big, vec![]).await.unwrap();
        keys.push(phone.record_key(&target).unwrap());
    }
    wallet.receive(None).await.unwrap();
    // The key arrives; the reopening's first commit goes through and its second fails.
    *store.armed.lock().unwrap() = Some(1);
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert!(
        store.armed.lock().unwrap().is_none(),
        "the second commit failed"
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ReopeningOwed { .. })),
        "{:?}",
        report.events
    );
    wallet.receive(None).await.unwrap();
    for key in &keys {
        let held = wallet.shared_record(key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
    }
    let ns = crate::store::client_namespace(&wallet.app_id());
    assert!(store.get(&ns, b"reopen").unwrap().is_none());
}

/// [`ItemsProtocol`], whose receive step reads the record `shared`: held not open for want
/// of a key, it waits for that key; open, it writes the note's own record.
struct SharedReader {
    items: ItemsProtocol,
    runs: std::sync::Mutex<usize>,
}

impl Protocol for SharedReader {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.items.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.items.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.items.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.items.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.items.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        *self.runs.lock().unwrap() += 1;
        let shared = RecordTarget::new(items(), b"shared");
        match cx
            .record(&shared)
            .ok()
            .flatten()
            .map(|record| record.content)
        {
            Some(RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch })) => {
                Outcome::AwaitKey { data_epoch }
            }
            _ => {
                let own = RecordTarget::new(items(), message.message.msg_id.as_bytes());
                let _ = cx.put_record(&own, &value(&["seen"]), vec![]);
                Outcome::Apply(Effect::default())
            }
        }
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.items.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.items.missed(missed)
    }

    fn collections(&self) -> Vec<Collection> {
        vec![items()]
    }
}

/// alice's wallet on a store whose reopening commits fail, with [`SharedReader`], and a note
/// waiting for the epoch-2 key that opens the record `shared`: the wallet, its store, the
/// protocol and the note's `seq`.
async fn waiting_on_shared(s: &Setup) -> (App, Arc<FailingReopen>, Arc<SharedReader>, u64) {
    let store = Arc::new(FailingReopen {
        inner: MemoryStore::new(),
        failing: std::sync::Mutex::new(0),
    });
    let protocol = Arc::new(SharedReader {
        items: ItemsProtocol::default(),
        runs: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    record_at_a_new_epoch(s, &mut wallet, &mut phone).await;
    phone
        .put_record(
            &RecordTarget::new(items(), b"shared"),
            &value(&["a"]),
            vec![],
        )
        .await
        .unwrap();
    wallet.receive_known(None).await.unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, _) = s.send_shop_note(shop, wallet.app_id(), "reads shared");
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*protocol.runs.lock().unwrap(), 1);
    assert!(wallet.stored_at(seq).is_some(), "waits for the key");
    (wallet, store, protocol, seq)
}

/// An entry waiting for a key reads a record the key opens. The key arrives in a read whose
/// reopening fails at both its tries: the entry isn't run on the record still held not
/// open. The next read reopens at its start and takes the entry there, before the feed.
#[tokio::test]
async fn test_records_waiting_entry_waits_for_an_owed_reopening() {
    let s = Setup::new();
    let (mut wallet, store, protocol, seq) = waiting_on_shared(&s).await;
    // The key comes; both tries of that read's reopening fail.
    *store.failing.lock().unwrap() = 2;
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert_eq!(
        *protocol.runs.lock().unwrap(),
        1,
        "not run on a record still not open"
    );
    // The next read reopens, then takes the entry before it reads the feed.
    let from = s.log().len();
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*protocol.runs.lock().unwrap(), 2);
    assert!(wallet.stored_at(seq).is_none());
    let log = s.log();
    let read = &log[from..];
    let effect = read.iter().position(|line| line.contains("/ops")).unwrap();
    // The read of a page with no items that verifies a service time before the effect is
    // sent isn't the feed's (Dispatch spec 10.1).
    let feed = read
        .iter()
        .position(|line| line.contains("/feed") && !line.ends_with("limit=0"))
        .unwrap();
    assert!(effect < feed, "{read:?}");
}

/// The same, with the next read's reopening at its start failing too: the retries there
/// pass the entry over, and it is taken at the read's end, once the reopening after the
/// page went through.
#[tokio::test]
async fn test_records_waiting_entry_passed_over_while_the_start_reopening_fails() {
    let s = Setup::new();
    let (mut wallet, store, protocol, seq) = waiting_on_shared(&s).await;
    *store.failing.lock().unwrap() = 3;
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*protocol.runs.lock().unwrap(), 1);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert!(
        wallet.stored_at(seq).is_none(),
        "taken once the records opened"
    );
    assert_eq!(*protocol.runs.lock().unwrap(), 2);
}

/// A new entry read after the key bundle part on the same page, whose step reads a record
/// held `Unreadable` that the key opens: the reopening waits for the page's end, so the
/// step still finds the record not open and waits for a key the app now holds. Once the
/// record opens the entry is taken.
#[tokio::test]
async fn test_records_entry_after_the_key_on_its_page_is_taken_once_the_record_opens() {
    let s = Setup::new();
    let protocol = Arc::new(SharedReader {
        items: ItemsProtocol::default(),
        runs: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(s.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let mut phone = s.join("phone").await;
    record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    let shared = RecordTarget::new(items(), b"shared");
    put_items(&mut phone, &shared, &["a"]).await;
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&shared).unwrap();
    assert!(
        wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()
            .is_none(),
        "held unreadable for now"
    );
    // The key's part, then a note, both unread: one page.
    store_parts_for(&s, &wallet.cert().clone());
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, _) = s.send_shop_note(shop, wallet.app_id(), "after the key");
    let mut events = Vec::new();
    for _ in 0..4 {
        s.w.clock.advance_ms(crate::app::MAX_CURSOR_DEFER_MS + 1);
        events.extend(wallet.receive(None).await.unwrap().events);
    }
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        vec!["a"],
        "the record opened"
    );
    assert!(
        wallet.stored_at(seq).is_none(),
        "still stored as {:?} after {} runs; {:?}",
        wallet.stored_at(seq).map(|stored| stored.reason),
        *protocol.runs.lock().unwrap(),
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::Parked { .. } | AppEvent::AwaitingKeys { .. }))
            .collect::<Vec<_>>()
    );
}

/// The same with the key taken by the step's own fetch. The wallet read `shared`, sealed
/// at a data epoch it doesn't know yet, from the Dispatch: held `Unreadable`, and no key is
/// missing for the epoch it knows, so no full bundle is asked for. The feed then shows the
/// epoch rise, then a note whose step reads `shared` and fetches the key bundle, whose part
/// the feed shows only after the note. The step runs again on the record still not open, as
/// the reopening waits for the page's end; once the record opens the entry is taken in the
/// same read.
#[tokio::test]
async fn test_records_entry_whose_own_fetch_takes_the_key_is_taken_once_the_record_opens() {
    let s = Setup::new();
    let protocol = Arc::new(SharedReader {
        items: ItemsProtocol::default(),
        runs: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(s.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    let shared = RecordTarget::new(items(), b"shared");
    put_items(&mut phone, &shared, &["a"]).await;
    let held = wallet.read_record(&shared).await.unwrap().unwrap();
    assert!(held.content.value().is_none(), "{:?}", held.content);
    let key = wallet.record_key(&shared).unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, _) = s.send_shop_note(shop, wallet.app_id(), "reads shared");
    // The wallet's part is stored after the note: the feed shows it after the note, and
    // a fetch made at the note reads it.
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        vec!["a"],
        "the record opened"
    );
    assert!(
        wallet.stored_at(seq).is_none(),
        "still stored as {:?} after {} runs; {:?}",
        wallet.stored_at(seq).map(|stored| stored.reason),
        *protocol.runs.lock().unwrap(),
        report.events
    );
}

/// An alarm raised in the reopening at a read's start ends the read: nothing is handed to
/// the protocol after it, and no feed is read and nothing sent. Here a held record's proof
/// is another write's, which the reopening judges a rollback (Dispatch wire 6.2 step 2).
#[tokio::test]
async fn test_records_alarm_in_the_reopening_ends_the_read() {
    let s = Setup::new();
    let (mut wallet, store, protocol, _) = waiting_on_shared(&s).await;
    // The key comes; the reopening fails at both tries of that read, and stays owed.
    *store.failing.lock().unwrap() = 2;
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive_known(None).await.unwrap();
    assert!(
        wallet
            .reader()
            .exists(crate::app::records::REOPEN_DUE)
            .await
            .unwrap()
    );
    // `n1`, held `Unreadable`, now carries the proof of `shared`'s write.
    let n1 = crate::app::records::record_key_of(&wallet.record_key(&s.target("n1")).unwrap());
    let shared = crate::app::records::record_key_of(
        &wallet
            .record_key(&RecordTarget::new(items(), b"shared"))
            .unwrap(),
    );
    let mut held: serde_json::Value = wallet.reader().get(&n1).await.unwrap().unwrap();
    let other: serde_json::Value = wallet.reader().get(&shared).await.unwrap().unwrap();
    assert!(
        other["proof"].is_object() || other["proof"].is_string(),
        "{other}"
    );
    held["proof"] = other["proof"].clone();
    let mut tx = wallet.tx().unwrap();
    tx.put(&n1, &held).unwrap();
    wallet.commit(tx).await.unwrap();
    // A new note in the feed, whose step would run once the read reached it.
    let shop = s.peer.apps()[0].cert.app_id();
    s.send_shop_note(shop, wallet.app_id(), "after the alarm");
    let runs = *protocol.runs.lock().unwrap();
    let from = s.log().len();
    let (error, events) = match wallet.receive_known(None).await {
        Ok(report) => (None, report.events),
        Err(error) => (Some(error), wallet.take_events()),
    };
    let alarm = events
        .iter()
        .position(|e| matches!(e, AppEvent::Alarm(Alarm::Rollback { .. })));
    assert!(alarm.is_some(), "{error:?} {events:?}");
    assert!(
        matches!(error, Some(AppError::Alarm(Alarm::Rollback { .. }))),
        "{error:?} {events:?}"
    );
    assert_eq!(
        *protocol.runs.lock().unwrap(),
        runs,
        "nothing handed over: {events:?}"
    );
    let after: Vec<&AppEvent> = events[alarm.unwrap()..]
        .iter()
        .filter(|e| {
            matches!(
                e,
                AppEvent::MessageReceived { .. }
                    | AppEvent::Unparked { .. }
                    | AppEvent::ReopeningOwed { .. }
            )
        })
        .collect();
    assert!(after.is_empty(), "{after:?}");
    let log = s.log();
    let read = &log[from..];
    assert!(
        !read
            .iter()
            .any(|line| line.contains("/ops") || line.contains("/feed")),
        "{read:?}"
    );
}

/// A reopening that keeps failing is tried at most twice a read, and once more at the
/// next read: each failed try is reported once.
#[tokio::test]
async fn test_records_failing_reopening_is_tried_twice_a_read() {
    let s = Setup::new();
    let (mut wallet, store, _, _) = waiting_on_shared(&s).await;
    *store.failing.lock().unwrap() = 100;
    store_parts_for(&s, &wallet.cert().clone());
    let owed = |events: &[AppEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::ReopeningOwed { .. }))
            .count()
    };
    let report = wallet.receive_known(None).await.unwrap();
    assert_eq!(owed(&report.events), 2, "{:?}", report.events);
    // A note, so the next read reads a page past its start.
    let shop = s.peer.apps()[0].cert.app_id();
    s.send_shop_note(shop, wallet.app_id(), "another");
    let report = wallet.receive_known(None).await.unwrap();
    assert_eq!(owed(&report.events), 2, "{:?}", report.events);
    // Outside a read it is tried again.
    wallet.fetch_key_bundle().await.unwrap();
    assert_eq!(owed(&wallet.take_events()), 1);
    // Once the store takes it, the record opens.
    *store.failing.lock().unwrap() = 0;
    wallet.receive_known(None).await.unwrap();
    assert!(
        !wallet
            .reader()
            .exists(crate::app::records::REOPEN_DUE)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_records_standalone_fetch_retries_after_the_store_recovers() {
    use crate::app::records::{REOPEN_DUE, REOPEN_TRIES_PER_READ};

    let s = Setup::new();
    let (mut wallet, store, protocol, seq) = waiting_on_shared(&s).await;
    store_parts_for(&s, &wallet.cert().clone());
    *store.failing.lock().unwrap() = REOPEN_TRIES_PER_READ;
    for _ in 0..REOPEN_TRIES_PER_READ {
        wallet.fetch_key_bundle().await.unwrap();
        assert!(wallet.reader().exists(REOPEN_DUE).await.unwrap());
    }
    assert_eq!(*store.failing.lock().unwrap(), 0);

    // The fetch opens the record. Only the next read delivers the message.
    wallet.fetch_key_bundle().await.unwrap();
    assert!(!wallet.reader().exists(REOPEN_DUE).await.unwrap());
    assert_eq!(*protocol.runs.lock().unwrap(), 1);
    wallet.receive_known(None).await.unwrap();
    assert!(wallet.stored_at(seq).is_none());
    assert_eq!(*protocol.runs.lock().unwrap(), 2);
}

#[tokio::test]
async fn test_records_cancelled_read_leaves_the_next_fetch_free_to_reopen() {
    use crate::app::records::{REOPEN_DUE, REOPEN_TRIES_PER_READ};
    use crate::transport::{BoxFuture, Request, Response};
    use futures_util::FutureExt;

    // Hold the first request after the last failed commit.
    struct AfterFailures(Arc<ScriptedDispatch>, Arc<FailingReopen>);

    impl Transport for AfterFailures {
        fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }

        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            Box::pin(async move {
                if *self.1.failing.lock().unwrap() == 0 {
                    std::future::pending::<()>().await;
                }
                self.0.handle(&request)
            })
        }
    }

    let s = Setup::new();
    let (mut wallet, store, _, _) = waiting_on_shared(&s).await;
    store_parts_for(&s, &wallet.cert().clone());
    *store.failing.lock().unwrap() = REOPEN_TRIES_PER_READ;
    wallet.config.page_size = 1;
    let shop = s.peer.apps()[0].cert.app_id();
    for n in 0..=REOPEN_TRIES_PER_READ {
        s.send_shop_note(shop, wallet.app_id(), &format!("note {n}"));
    }
    s.router.add(
        ORIGIN,
        Arc::new(AfterFailures(s.w.dispatch.clone(), store.clone())),
    );
    assert!(wallet.receive(None).now_or_never().is_none());
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert!(wallet.reader().exists(REOPEN_DUE).await.unwrap());

    s.router.add_dispatch(ORIGIN, &s.w.dispatch);
    wallet.fetch_key_bundle().await.unwrap();
    assert!(!wallet.reader().exists(REOPEN_DUE).await.unwrap());
}

/// A record write sealed at an epoch whose key a later item of the same page brings: the
/// write is taken unreadable in the page's open writes, the key's fetch reopens what the
/// store holds, and the record must still open once the key is held.
#[tokio::test]
async fn test_records_key_on_the_same_page_as_the_unreadable_write_opens_it() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    // The wallet's key comes after the write, and both are read in one page.
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive(None).await.unwrap();
    assert!(
        wallet.scope_key(2, "sample-a").is_some(),
        "the key was taken"
    );
    for _ in 0..2 {
        wallet.receive(None).await.unwrap();
    }
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        ids(held.content.value()),
        vec!["a"],
        "held {:?} with its key held",
        held.content
    );
}
