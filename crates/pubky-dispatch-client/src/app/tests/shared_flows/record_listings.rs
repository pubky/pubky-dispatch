//! Listing collections: page budgets, renewals that widen, owed listings.

use super::*;

#[tokio::test]
async fn test_current_collection_uses_completed_pages_and_subsequent_writes() {
    // More records than one read lists, one a page.
    let records = crate::app::LISTING_PAGES_PER_READ as usize + 2;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    for n in 0..records {
        let name = format!("item-{n}");
        writer
            .put_record(&s.target(&name), &value(&[&name]), vec![])
            .await
            .unwrap();
    }
    let page_bytes = s.w.dispatch.lock().max_page_bytes;
    s.w.dispatch.lock().max_page_bytes = 1;
    let mut reader = s.join("phone").await;
    let partial = reader.receive(None).await.unwrap();
    assert!(
        reader
            .current_collection(&items(), &partial)
            .await
            .unwrap()
            .is_none()
    );
    s.w.dispatch.lock().max_page_bytes = page_bytes;
    let report = reader.receive(None).await.unwrap();
    let listed = s.w.dispatch.lock().shared.listings;
    let current = reader
        .current_collection(&items(), &report)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.identity, reader.identity());
    assert_eq!(current.live.len(), records);
    assert!(current.uncertain_keys.is_empty());
    assert!(
        writer
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );

    let local = s.target("new-local");
    put_items(&mut reader, &local, &["placed"]).await;
    let current = reader
        .current_collection(&items(), &report)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.live.len(), records + 1);
    assert!(current.uncertain_keys.is_empty());
    reader.delete_record(&local, vec![]).await.unwrap();
    assert_eq!(
        reader
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .unwrap()
            .live
            .len(),
        records
    );
    assert_eq!(s.w.dispatch.lock().shared.listings, listed);

    writer
        .delete_record(&s.target("item-3"), vec![])
        .await
        .unwrap();
    let later = reader.receive(None).await.unwrap();
    assert!(
        reader
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );
    let current = reader
        .current_collection(&items(), &later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.live.len(), records - 1);
    assert!(current.uncertain_keys.is_empty());
}

#[tokio::test]
async fn test_current_collection_keeps_an_unaccepted_member_and_excludes_a_listed_absence() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let accepted = s.target("accepted");
    let paused = s.target("paused");
    for (target, item) in [(&accepted, "a"), (&paused, "b")] {
        writer
            .put_record(target, &value(&[item]), vec![])
            .await
            .unwrap();
    }
    *s.protocol.forbidden.lock().unwrap() = Some("b".into());
    let mut reader = s.join("phone").await;
    let report = reader.receive(None).await.unwrap();
    let current = reader
        .current_collection(&items(), &report)
        .await
        .unwrap()
        .unwrap();
    let key = reader.record_key(&accepted).unwrap();
    assert_eq!(
        current.live.iter().map(|r| r.key).collect::<Vec<_>>(),
        [key]
    );
    assert_eq!(
        current.uncertain_keys,
        [reader.record_key(&paused).unwrap()]
    );

    writer.delete_record(&accepted, vec![]).await.unwrap();
    assert!(!reader.list_collections().await.unwrap());
    assert_eq!(held_ids(&reader, &key).await, ["a"]);
    assert!(
        reader
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );
    let latest = reader.receive(None).await.unwrap();
    let current = reader
        .current_collection(&items(), &latest)
        .await
        .unwrap()
        .unwrap();
    assert!(current.live.is_empty());
    assert_eq!(
        current.uncertain_keys,
        [reader.record_key(&paused).unwrap()]
    );
}

#[tokio::test]
async fn test_records_listed_at_join_and_other_collections_left_alone() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    // A collection the protocol doesn't name: the phone takes nothing of it.
    let other = RecordTarget::new(
        Collection::new("sample.other", Policy::new("sample-a", &["sample-a"])),
        b"n2",
    );
    assert!(matches!(
        wallet.put_record(&other, &value(&["z"]), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert!(
        s.w.dispatch
            .record(&wallet.record_key(&other).unwrap())
            .is_none()
    );
    let entry = wallet
        .record_op(&other, Some(&value(&["z"])), vec![])
        .await
        .unwrap();
    wallet
        .submit_batch(crate::app::OpBatch::new().entry(entry))
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // The explicit GET can name the foreign record exactly. Its signed address is
    // consistent but the reader has no registered collection for it (Dispatch wire 6.2).
    assert!(phone.read_record(&other).await.unwrap().is_none());
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let other_key = phone.record_key(&other).unwrap();
    assert!(phone.shared_record(&other_key).await.unwrap().is_none());
}

#[tokio::test]
async fn test_records_listing_stops_when_next_doesnt_move_on() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let listed_before = s.w.dispatch.lock().shared.listings;
    s.w.dispatch.lock().shared.alternate_next = Some(([200; 32], [1; 32]));
    app.list_collection(&items()).await.unwrap();
    let pages = s.w.dispatch.lock().shared.listings - listed_before;
    assert_eq!(pages, 2);
}

#[tokio::test]
async fn test_records_listing_page_of_full_marks_commits_early() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let id = phone.app_id();
    // 120 records on one page, each listed with a mark near the bound: 342 KiB each as
    // stored, about 40 MiB in all, more than one commit takes.
    let names: Vec<String> = (0..120).map(|n| format!("n{n:03}")).collect();
    for name in &names {
        wallet
            .put_record(&s.target(name), &value(&[name.as_str()]), vec![])
            .await
            .unwrap();
    }
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES - 64;
    s.w.note(id, "after the writes");
    let mut ordered: Vec<_> = names
        .iter()
        .map(|name| {
            let target = s.target(name);
            let key = phone.record_key(&target).unwrap();
            (pubky_dispatch_core::enc::b64(&key), key, target)
        })
        .collect();
    ordered.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let (_, first, target) = ordered.first().unwrap();
    let (_, last, _) = ordered.last().unwrap();
    drop(phone);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let mut phone = App::load(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        id,
    )
    .await
    .unwrap();
    store.fail_put_once(crate::app::records::record_key_of(last).as_bytes());
    assert!(phone.list_collection(&items()).await.is_err());
    drop(phone);
    let mut phone = s.load(id).await.unwrap();
    assert!(phone.shared_record(first).await.unwrap().is_some());
    assert!(phone.shared_record(last).await.unwrap().is_none());
    assert!(matches!(
        phone.read_record_fresh(target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    assert_eq!(phone.list_collection(&items()).await.unwrap().records, 120);
    for name in [&names[0], &names[119]] {
        let key = phone.record_key(&s.target(name)).unwrap();
        assert!(phone.shared_record(&key).await.unwrap().is_some());
        let mark = phone.record_seen(&key).await.unwrap().unwrap();
        assert!(mark.len() > MAX_SEEN_MARK_BYTES - 64, "{}", mark.len());
    }
}

#[tokio::test]
async fn test_records_listing_pages_by_bytes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for name in ["n1", "n2", "n3"] {
        app.put_record(&s.target(name), &value(&[name]), vec![])
            .await
            .unwrap();
    }
    // A budget below one view: each page holds its first view alone (Dispatch wire 7.4.9).
    s.w.dispatch.lock().max_page_bytes = 1;
    let id = items().id(&s.w.alice.public(), &s.w.alice.naming_key());
    let first = app.client.records(&id, None, None).await.unwrap();
    assert_eq!(first.records.len(), 1);
    let next = first.next.unwrap();
    let second = app.client.records(&id, Some(&next), None).await.unwrap();
    assert_eq!(second.records.len(), 1);
    assert_ne!(second.records[0].key, first.records[0].key);
    // The app lists the whole collection by `next`.
    let before = s.w.dispatch.lock().shared.listings;
    assert_eq!(app.list_collection(&items()).await.unwrap().records, 3);
    assert_eq!(s.w.dispatch.lock().shared.listings - before, 3);
    // Within the budget, one page holds them all.
    s.w.dispatch.lock().max_page_bytes = crate::testing::MAX_PAGE_BYTES;
    let all = app.client.records(&id, None, None).await.unwrap();
    assert_eq!(all.records.len(), 3);
    assert!(all.next.is_none());
}

#[tokio::test]
async fn test_records_listing_reads_at_most_its_page_budget_and_goes_on() {
    // Two records more than a call's page budget, one a page: a call lists its budget and
    // says more; the next goes on from there to the end. The call after that starts at the
    // beginning again.
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for n in 0..budget + 2 {
        let name = format!("n{n}");
        app.put_record(&s.target(&name), &value(&[name.as_str()]), vec![])
            .await
            .unwrap();
    }
    s.w.dispatch.lock().max_page_bytes = 1;
    let listings = || s.w.dispatch.lock().shared.listings;
    let before = listings();
    let first = app.list_collection(&items()).await.unwrap();
    assert!(first.more, "{first:?}");
    assert_eq!(first.records, budget);
    assert_eq!(listings() - before, budget);
    let second = app.list_collection(&items()).await.unwrap();
    assert!(!second.more, "{second:?}");
    assert_eq!(second.records, 2);
    let third = app.list_collection(&items()).await.unwrap();
    assert!(third.more, "{third:?}");
    assert_eq!(third.records, budget);
}

#[tokio::test]
async fn test_records_listing_named_generations_waits_for_the_new_child_or_parent_key() {
    for grant in ["sample-a:shop", "sample-a"] {
        let s = Setup::new();
        let family = Collection::with_permanent_generations(
            "sample.items",
            "sample-a:shop",
            &["sample-a:shop"],
        );
        *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
        let mut writer = join_scoped(&s, "phone", &["sample-a"]).await;
        let target = RecordTarget::new(
            Collection::new(&family.name, family.policy.clone().permanent(Some(1))),
            b"shop",
        );
        put_items(&mut writer, &target, &["issued"]).await;
        let key = writer.record_key(&target).unwrap();
        let mut reader = join_scoped(&s, "wallet", &["sample-a:other"]).await;
        reader.receive(None).await.unwrap();
        assert!(!reader.listing_owed().await.unwrap());
        assert!(reader.shared_record(&key).await.unwrap().is_none());
        s.w.clock.advance_ms(HOUR);
        let earlier = reader.cert().clone();
        let renewed = renewed_cert_alone(&s, "wallet", &[grant]);
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
        reader.receive(None).await.unwrap();
        assert_eq!(reader.cert().hash(), renewed.hash());
        assert!(family.readable_by(reader.cert()));
        assert!(reader.listing_owed().await.unwrap(), "{grant}");
        let before = s.w.dispatch.lock().shared.listings;
        reader.receive(None).await.unwrap();
        assert_eq!(s.w.dispatch.lock().shared.listings, before, "{grant}");
        assert!(reader.shared_record(&key).await.unwrap().is_none());
        store_parts_for(&s, &renewed);
        reader.receive(None).await.unwrap();
        reader.receive(None).await.unwrap();
        assert!(!reader.listing_owed().await.unwrap());
        let held = reader.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), ["issued"], "{grant}");
    }
}

#[tokio::test]
async fn test_records_retained_child_key_reads_the_same_collection_after_a_parent_grant() {
    let s = Setup::new();
    let family =
        Collection::with_permanent_generations("sample.items", "sample-a:shop", &["sample-a:shop"]);
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let member = Collection::new(&family.name, family.policy.clone().permanent(Some(1)));
    let mut writer = join_scoped(&s, "phone", &["sample-a"]).await;
    let first = RecordTarget::new(member.clone(), b"first");
    put_items(&mut writer, &first, &["one"]).await;
    let mut reader = join_scoped(&s, "wallet", &["sample-a:shop"]).await;
    reader.receive(None).await.unwrap();
    let key = reader.record_key(&first).unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["one"]);
    s.w.clock.advance_ms(HOUR);
    let old = reader.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &old, &renewed, None));
    reader.receive(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(!reader.listing_owed().await.unwrap());

    let second = RecordTarget::new(member, b"second");
    put_items(&mut writer, &second, &["two"]).await;
    reader.receive(None).await.unwrap();
    let key = reader.record_key(&second).unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["two"]);

    // An independent gap still needs its listing. Its records use the child key the
    // reader already holds even though the wider bundle has not arrived.
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now - 1, now);
    let before = s.w.dispatch.lock().shared.listings;
    let report = reader.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey))
    );
    assert!(s.w.dispatch.lock().shared.listings > before);
    assert!(!reader.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_records_listing_switching_fixed_policies_covers_the_new_member() {
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    let alpha = family.sub_scope("alpha").unwrap();
    let beta = family.sub_scope("beta").unwrap();
    for switch in [false, true] {
        let s = Setup::new();
        *s.protocol.collections.lock().unwrap() = Some(vec![alpha.clone(), beta.clone()]);
        let mut reader = s.join("wallet").await;
        let mut writer = s.join("phone").await;
        for n in 0..budget + 2 {
            let target = RecordTarget::new(beta.clone(), format!("item-{n}").as_bytes());
            writer
                .put_record(&target, &value(&["issued"]), vec![])
                .await
                .unwrap();
        }
        s.w.dispatch.lock().max_page_bytes = 1;
        let first = reader
            .list_collection(if switch { &alpha } else { &beta })
            .await
            .unwrap();
        assert!(first.more);
        assert_eq!(first.records, budget);
        let held = reader.records_of(&family.name).await.unwrap();
        assert_eq!(held.len() as u64, if switch { 0 } else { budget });

        // Only a pass that already admitted beta may resume after the first pages.
        let mut page = reader.list_collection(&beta).await.unwrap();
        if page.more {
            page = reader.list_collection(&beta).await.unwrap();
        }
        assert!(!page.more);
        let found = reader.records_of(&family.name).await.unwrap();
        assert_eq!(found.len() as u64, budget + 2, "policy changed: {switch}");
        assert!(
            found
                .iter()
                .all(|r| r.policy == beta.policy && r.content.value().is_some())
        );
    }
}

#[tokio::test]
async fn test_records_listing_named_permanent_generations_restarts_a_narrow_scan() {
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let s = Setup::new();
    let family = Collection::with_permanent_generations("sample.items", "sample-a", &["sample-a"]);
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut reader = s.join("wallet").await;
    let mut writer = s.join("phone").await;
    let named = |g| Collection::new(&family.name, family.policy.clone().permanent(Some(g)));
    for n in 0..budget + 2 {
        let key = format!("recipient-{n}");
        writer
            .put_record(
                &RecordTarget::new(named(1), key.as_bytes()),
                &value(&["issued"]),
                vec![],
            )
            .await
            .unwrap();
    }
    s.w.dispatch.lock().max_page_bytes = 1;
    let first = reader.list_collection(&named(2)).await.unwrap();
    assert!(first.more);
    assert_eq!(first.records, budget);
    assert!(reader.records_of(&family.name).await.unwrap().is_empty());

    let first = reader.list_collection(&family).await.unwrap();
    assert!(first.more);
    assert_eq!(first.records, budget);
    let second = reader.list_collection(&family).await.unwrap();
    assert!(!second.more);
    assert_eq!(second.records, 2);
    let found = reader.records_of(&family.name).await.unwrap();
    assert_eq!(found.len() as u64, budget + 2);
    assert!(
        found
            .iter()
            .all(|r| r.policy == named(1).policy && r.content.value().is_some())
    );
    let template = RecordTarget::new(family, b"recipient-7");
    assert!(reader.record_key(&template).is_err());
    assert!(
        reader
            .record_op(&template, Some(&value(&["issued"])), vec![])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_records_list_collections_reads_at_most_its_page_budget_and_goes_on() {
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for n in 0..budget + 2 {
        let name = format!("n{n}");
        app.put_record(&s.target(&name), &value(&[name.as_str()]), vec![])
            .await
            .unwrap();
    }
    s.w.dispatch.lock().max_page_bytes = 1;
    let listings = || s.w.dispatch.lock().shared.listings;
    let before = listings();
    assert!(app.list_collections().await.unwrap(), "more");
    assert_eq!(listings() - before, budget);
    assert!(!app.list_collections().await.unwrap(), "to the end");
    assert_eq!(listings() - before, budget + 2);
    assert!(!app.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_receive_lists_five_small_collections_at_one_read() {
    // Each collection takes a page, an empty one too. A joining app lists all five at its
    // first read, the two with a record and the three without.
    let s = Setup::new();
    let collections: Vec<Collection> = (0..5)
        .map(|n| {
            Collection::new(
                &format!("sample.items{n}"),
                Policy::new("sample-a", &["sample-a"]),
            )
        })
        .collect();
    *s.protocol.collections.lock().unwrap() = Some(collections.clone());
    let mut writer = s.join("phone").await;
    let mut keys = Vec::new();
    for collection in &collections[..2] {
        let target = RecordTarget::new(collection.clone(), b"first");
        let written = writer.put_record(&target, &value(&["a"]), vec![]).await;
        keys.push(written.unwrap().key);
    }
    let mut reader = s.join("wallet").await;
    assert!(reader.listing_owed().await.unwrap());
    let before = s.w.dispatch.lock().shared.listings;
    let report = reader.receive(None).await.unwrap();
    assert!(!report.more, "{report:?}");
    assert_eq!(s.w.dispatch.lock().shared.listings - before, 5);
    assert!(!reader.listing_owed().await.unwrap());
    for key in keys {
        assert!(reader.shared_record(&key).await.unwrap().is_some());
    }
}

/// A collection is told as current by the positions the store holds: while they can't be read
/// after a failed save the call fails, and the next one reads them.
#[tokio::test]
async fn test_current_collection_waits_for_the_stored_positions() {
    use crate::app::{order::TOLD_PREFIX, state::key};
    let s = Setup::new();
    let (mut app, store) = join_with_faults(&s).await;
    let report = app.receive(None).await.unwrap();
    let unavailable = AppError::Store(StoreError::Unavailable);
    store.fail_put_once(key::DEVICE.as_bytes());
    assert_eq!(app.set_multi_device(true).await.unwrap_err(), unavailable);
    store.fail_scan(TOLD_PREFIX.as_bytes(), 0);
    assert_eq!(app.pending_duty_events().await.unwrap_err(), unavailable);

    store.fail_scan(TOLD_PREFIX.as_bytes(), 0);
    let current = app.current_collection(&items(), &report).await;
    assert_eq!(current.unwrap_err(), unavailable);
    let current = app.current_collection(&items(), &report).await.unwrap();
    assert!(current.is_some());
}

/// A listing stopped on the read's page budget has listed the family `sample.items` to its
/// end under the kiosk sub-scope and stopped inside `sample.big`. A renewal that adds the
/// till sub-scope is taken before the next read, from the Homeserver. The till record of
/// `sample.items` came as a stub in the feed, so only a listing brings it: the renewal owes
/// a listing from the beginning, the family included.
#[tokio::test]
async fn test_records_renewal_widening_a_listing_under_way_lists_from_the_beginning() {
    renewal_widening_a_listing(true).await;
}

/// The same with the listing made in one read: the widening owes a listing of its own.
#[tokio::test]
async fn test_records_renewal_widening_after_a_whole_listing_lists_again() {
    renewal_widening_a_listing(false).await;
}

async fn renewal_widening_a_listing(split: bool) {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    let big = Collection::with_sub_scopes("sample.big", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone(), big.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    put_items(&mut phone, &till, &["a"]).await;
    let key = phone.record_key(&till).unwrap();
    for n in 0..crate::app::LISTING_PAGES_PER_READ + 2 {
        let target = RecordTarget::new(big.sub_scope("kiosk").unwrap(), format!("b{n}").as_bytes());
        put_items(&mut phone, &target, &["b"]).await;
    }
    wallet.receive_known(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive_known(None).await.unwrap();
    assert!(!wallet.listing_owed().await.unwrap());
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    // The renewal is stored at the Dispatch: the wallet sees it in its feed and keeps it.
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), earlier.hash());
    // A missed item owes a listing; with one record a page, the family's one page, then
    // the records of `sample.big`, more than the rest of the read's page budget.
    if split {
        s.w.dispatch.lock().max_page_bytes = 1;
    }
    s.w.dispatch.push_missed(1, START, START);
    let report = wallet.receive_known(None).await.unwrap();
    assert_eq!(report.more, split, "{:?}", report.events);
    assert_eq!(wallet.listing_owed().await.unwrap(), split);
    // The document listing the renewal, taken from the Homeserver before the next read.
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.refresh_identity().await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(wallet.listing_owed().await.unwrap());
    store_parts_for(&s, &renewed);
    for _ in 0..8 {
        let report = wallet.receive_known(None).await.unwrap();
        if !report.more && !wallet.listing_owed().await.unwrap() {
            break;
        }
    }
    assert!(!wallet.listing_owed().await.unwrap(), "the listing ended");
    assert!(
        wallet.shared_record(&key).await.unwrap().is_some(),
        "the till record of the family listed before the renewal is listed"
    );
}

/// A record change whose delivery failed goes to the Dispatch at the next read, before the
/// feed, also in a read whose owed listing waits for a scope key: senders reading the
/// directory see the new record without waiting for the key.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_still_delivers_a_kept_record() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    s.stall_listing_for_key(&mut app).await;
    assert!(app.listing_owed().await.unwrap());
    s.fail_record_delivery(&mut app).await;
    let kept = app.record().clone();
    assert_ne!(s.w.dispatch.app(&me).record.as_ref(), Some(&kept));
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey)),
        "{:?}",
        report.events
    );
    assert_eq!(s.w.dispatch.app(&me).record.as_ref(), Some(&kept));
}

/// An owed publication goes at the next read, also one whose owed listing waits for a scope
/// key, for an app whose devices don't share its keys: nothing a feed shows bears on it.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_still_publishes_what_is_owed() {
    let s = Setup::new();
    let mut app = s.join_publishing_wallet().await;
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    s.stall_listing_for_key(&mut app).await;
    assert!(app.listing_owed().await.unwrap());
    s.w.clock.advance_ms(1_000);
    s.w.homeserver.fail_writes(1, false);
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    let accepted = app.record().clone();
    assert_eq!(s.w.dispatch.app(&me).record.as_ref(), Some(&accepted));
    for _ in 0..2 {
        app.receive(None).await.unwrap();
        s.w.clock.advance_ms(crate::app::PUBLISHED_CHECK_MS);
    }
    assert!(
        s.w.homeserver.file(s.w.alice.public(), &path)
            == Some(serde_json::to_vec(&accepted).unwrap()),
        "the Dispatch holds the new record, the Homeserver still the old one"
    );
}

/// A read that delivers a kept record publishes it too, also when its owed listing then
/// waits for a scope key: the Dispatch accepted the record in that read, so the app is
/// current, and the Homeserver needn't keep the older record meanwhile.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_publishes_the_record_it_delivers() {
    let s = Setup::new();
    let mut app = s.join_publishing_wallet().await;
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    s.stall_listing_for_key(&mut app).await;
    s.fail_record_delivery(&mut app).await;
    let kept = app.record().clone();
    app.receive(None).await.unwrap();
    assert_eq!(s.w.dispatch.app(&me).record.as_ref(), Some(&kept));
    assert!(
        s.w.homeserver.file(s.w.alice.public(), &path) == Some(serde_json::to_vec(&kept).unwrap()),
        "delivered in the read, not published"
    );
}

/// A read whose owed listing waits for a scope key reads no feed, so an app whose devices
/// share its keys writes no missing Homeserver copy back in it: another device may have
/// deleted the copy to leave, and only a feed would show the departure (Dispatch spec 4.2).
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_writes_no_missing_copy_back() {
    let s = Setup::new();
    let mut app = s.join_publishing_wallet().await;
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    app.set_multi_device(true).await.unwrap();
    s.stall_listing_for_key(&mut app).await;
    assert!(app.listing_owed().await.unwrap());
    s.w.homeserver.remove(s.w.alice.public(), &path);
    s.w.clock.advance_ms(crate::app::PUBLISHED_CHECK_MS);
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey)),
        "{:?}",
        report.events
    );
    assert!(s.w.homeserver.file(s.w.alice.public(), &path).is_none());
}

/// A publishing app whose owed listing waits for a scope key: joined, its scope keys
/// dropped, and a `missed` item read so that the listing is owed.
async fn publishing_app_waiting_for_a_key(s: &Setup) -> App {
    let mut app = s.join_publishing_wallet().await;
    app.receive_known(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive_known(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    app
}

/// A single-device app revoked while offline, whose publication is owed and
/// whose copy the signer's clean-up deleted, writes nothing back in a read that waits for
/// a key: the key bundle read is refused first.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_revoked_app_writes_nothing_back() {
    let s = Setup::new();
    let mut app = publishing_app_waiting_for_a_key(&s).await;
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    s.w.clock.advance_ms(1_000);
    s.w.homeserver.fail_writes(1, false);
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    assert!(app.state.pending_publish.is_some());
    s.w.dispatch.revoke(me).unwrap();
    s.w.homeserver.remove(s.w.alice.public(), &path);
    let outcome = app.receive(None).await;
    assert!(
        s.w.homeserver.file(s.w.alice.public(), &path).is_none(),
        "{outcome:?}"
    );
}

/// A read that delivers a kept record and then waits for a key, with the
/// Homeserver down, reports the failed publication once.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_reports_a_failed_publication_once() {
    let s = Setup::new();
    let mut app = publishing_app_waiting_for_a_key(&s).await;
    s.fail_record_delivery(&mut app).await;
    app.take_events();
    s.w.homeserver.set_down(true);
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey)),
        "{:?}",
        report.events
    );
    let failed = report
        .events
        .iter()
        .filter(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
        .count();
    assert_eq!(failed, 1, "{:?}", report.events);
}

/// An owed publication goes at a read whose owed listing goes on at the next read, as at one
/// whose listing waits for a key: that read reads no feed and hands nothing over, and makes
/// one publication attempt.
#[tokio::test]
async fn test_records_listing_that_goes_on_still_publishes_what_is_owed_once_a_read() {
    let s = Setup::new();
    let mut app = s.join_publishing_wallet().await;
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    // Three reads' page budgets and two records more, one a listing page: a listing takes
    // four reads.
    for n in 0..3 * crate::app::LISTING_PAGES_PER_READ + 2 {
        let target = RecordTarget::new(items(), format!("n{n}").as_bytes());
        put_items(&mut app, &target, &["a"]).await;
    }
    app.receive_known(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    app.receive_known(None).await.unwrap();
    s.w.dispatch.lock().max_page_bytes = 1;
    s.w.dispatch.push_missed(1, START, START);
    let shop = s.peer.apps()[0].cert.app_id();
    let (_, note) = s.send_shop_note(shop, me, "behind it");
    assert!(app.receive_known(None).await.unwrap().more);
    assert!(app.listing_owed().await.unwrap());
    // A record change the Dispatch accepts and the Homeserver doesn't take: owed.
    s.w.clock.advance_ms(1_000);
    s.w.homeserver.fail_writes(1, false);
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    assert!(app.state.pending_publish.is_some());
    app.take_events();
    let accepted = app.record().clone();
    // The Homeserver down: the read tries once, and reports it once.
    s.w.homeserver.set_down(true);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    let failed = report
        .events
        .iter()
        .filter(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
        .count();
    assert_eq!(failed, 1, "{:?}", report.events);
    assert_eq!(handed(&s, &note.msg_id), 0);
    // Back up: the next read, its listing still going on, publishes.
    s.w.homeserver.set_down(false);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    assert_eq!(
        s.w.homeserver.file(s.w.alice.public(), &path),
        Some(serde_json::to_vec(&accepted).unwrap())
    );
    assert_eq!(handed(&s, &note.msg_id), 0);
    // The listing ends, and the entry behind the item is handed over.
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.more, "{:?}", report.events);
    assert_eq!(handed(&s, &note.msg_id), 1);
}

#[tokio::test]
async fn test_records_renewal_another_device_took_that_widens_lists_the_family() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    put_items(&mut phone, &till, &["a"]).await;
    let key = phone.record_key(&till).unwrap();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    store_parts_for(&s, &renewed);
    renewal_another_device_took(&s, &earlier, &renewed);
    for _ in 0..4 {
        wallet.receive(None).await.unwrap();
        if wallet.cert().hash() == renewed.hash() && !wallet.listing_owed().await.unwrap() {
            break;
        }
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(!wallet.listing_owed().await.unwrap());
    assert!(
        wallet.shared_record(&key).await.unwrap().is_some(),
        "the widened family is listed"
    );
}

#[tokio::test]
async fn test_records_renewal_another_device_took_that_narrows_owes_no_listing() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]).await;
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(!wallet.listing_owed().await.unwrap());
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
    assert!(
        !wallet.listing_owed().await.unwrap(),
        "a narrowing owes none"
    );
    wallet.receive(None).await.unwrap();
}

/// A restored installation can gain its first readable collection before its
/// initial listing. Neither path may settle that listing under its old grant.
#[tokio::test]
async fn test_restored_receive_waits_for_the_first_readable_collection() {
    restored_first_readable_collection(false).await;
}

#[tokio::test]
async fn test_host_list_all_waits_for_the_first_readable_collection() {
    restored_first_readable_collection(true).await;
}

async fn restored_first_readable_collection(host: bool) {
    let s = Setup::new();
    let mut original = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("sale");
    let key = phone
        .put_record(&target, &value(&["sale"]), vec![])
        .await
        .unwrap()
        .key;
    assert!(!original.list_collections().await.unwrap());
    assert!(original.shared_record(&key).await.unwrap().is_none());
    let backup = original.backup().await.unwrap();
    let earlier = original.cert().clone();
    let store = Arc::new(MemoryStore::new());
    let config = AppConfig {
        page_size: 1,
        ..World::config()
    };
    let mut restored = Box::pin(App::restore(
        s.env_on(store.clone()),
        s.protocol.clone(),
        config.clone(),
        &backup,
    ))
    .await
    .unwrap();
    let at = restored.cursor();
    let owner_at = restored.told("sample");
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(&s, "wallet", &["sample-c", "sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    assert!(restored.listing_owed().await.unwrap());
    if host {
        assert!(restored.list_collections().await.unwrap());
    } else {
        let held = restored.receive_known(None).await.unwrap();
        assert!(held.more);
        assert!(
            restored
                .current_collection(&items(), &held)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(restored.listing_owed().await.unwrap());
    assert_eq!(restored.cursor(), at);
    assert_eq!(restored.told("sample"), owner_at);
    let id = restored.app_id();
    drop(restored);
    let mut restored = App::load(s.env_on(store), s.protocol.clone(), config, id)
        .await
        .unwrap();
    assert!(restored.listing_owed().await.unwrap());
    store_parts_for(&s, &renewed);
    let mut current = None;
    for _ in 0..32 {
        let report = restored.receive_known(None).await.unwrap();
        current = restored
            .current_collection(&items(), &report)
            .await
            .unwrap();
        if current.as_ref().is_some_and(|range| !range.live.is_empty()) {
            break;
        }
    }
    let current = current.expect("the newly readable collection reached its end");
    assert_eq!(
        current.live.iter().map(|r| r.key).collect::<Vec<_>>(),
        [key]
    );
    assert!(current.uncertain_keys.is_empty());
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert!(!restored.listing_owed().await.unwrap());
    assert!(!restored.list_collections().await.unwrap());
}

/// A loss that has ended owes the listing of every collection: the next read makes it, once,
/// whether a read or the host's call ran the steps, and a read that ran them says that there
/// is more to do (Dispatch spec 12.6 step 4, 8.3).
#[tokio::test]
async fn test_provider_loss_lists_the_collections_again_once() {
    for by_call in [false, true] {
        let s = Setup::new();
        let other = Collection::new("sample.other", Policy::new("sample-a", &["sample-a"]));
        let collections = vec![items(), other];
        *s.protocol.collections.lock().unwrap() = Some(collections.clone());
        let mut app = s.join("wallet").await;
        app.put_record(&s.target("kept"), &value(&["a"]), vec![])
            .await
            .unwrap();
        app.receive(None).await.unwrap();

        let next = lose_to_another_service(&s);
        app.refresh_identity().await.unwrap();
        if by_call {
            app.follow_provider().await.unwrap();
        } else {
            let report = app.receive(None).await.unwrap();
            assert!(report.more);
            assert!(report.coverage.is_none(), "the listing is owed");
            assert!(app.last_collection_read.is_none());
        }
        assert!(app.recovery_info().await.unwrap().unwrap().steps_done);
        assert!(app.listing_owed().await.unwrap(), "by_call {by_call}");
        assert!(!app.may_tell("sample"), "by_call {by_call}");

        let report = app.receive(None).await.unwrap();
        assert!(!report.more, "by_call {by_call}");
        assert!(!app.listing_owed().await.unwrap(), "by_call {by_call}");
        for collection in &collections {
            let current = app.current_collection(collection, &report).await.unwrap();
            assert!(current.is_some(), "by_call {by_call}: {collection:?}");
        }
        let listed = next.lock().shared.listings;
        assert!(listed > 0);
        for _ in 0..2 {
            app.receive(None).await.unwrap();
        }
        assert_eq!(next.lock().shared.listings, listed, "by_call {by_call}");
    }
}

/// An app that was away for more than 30 days, until the Dispatch let go of that part of its
/// feed, finds what the records became meanwhile by a listing (Dispatch spec 8.3).
#[tokio::test]
async fn test_records_written_in_a_dropped_part_of_the_feed_are_listed() {
    for reads_lists in [true, false] {
        let s = Setup::new();
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            at_head: true,
            ..Default::default()
        }));
        let permissions: Vec<_> = ALL_PERMISSIONS
            .into_iter()
            .filter(|permission| reads_lists || *permission != Permission::ListsRead)
            .collect();
        let mut writer = s.join("writer").await;
        let mut reader = s.join_with("reader", &permissions).await;
        let [changed, new, deleted] = ["changed", "new", "deleted"].map(|name| s.target(name));
        for target in [&changed, &deleted] {
            put_items(&mut writer, target, &["a"]).await;
        }
        reader.receive(None).await.unwrap();
        writer.receive(None).await.unwrap();
        let mut last = 0;
        for target in [&changed, &new] {
            let written = writer
                .put_record(target, &value(&["a", "b"]), vec![])
                .await
                .unwrap();
            last = written.version.version;
        }
        writer.delete_record(&deleted, vec![]).await.unwrap();
        for _ in 0..2 {
            s.w.clock.advance_ms(31 * DAY_MS);
            writer.receive(None).await.unwrap();
            put_items(&mut writer, &s.target("later"), &["c"]).await;
        }
        let (_, dropped) = s.w.dispatch.retained();
        assert!(last <= dropped, "the feed still has them");
        for _ in 0..3 {
            reader.receive(None).await.unwrap();
        }
        assert!(reader.chain_gap());
        for target in [&changed, &new, &deleted, &s.target("later")] {
            let key = writer.record_key(target).unwrap();
            let there = writer.shared_record(&key).await.unwrap().unwrap();
            let here = reader.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(
                (here.version, here.content),
                (there.version, there.content),
                "{reads_lists}"
            );
        }
    }
}
