//! Where a record is, by the index on the device ([`App::moved`]).

use super::moving::put_value;
use super::*;
use crate::app::order::{Told, told_key};
use crate::app::records::{LIST_DUE, LISTING_PAGES_PER_READ, owe_listing};
use crate::app::state::{Cursor, key};
use crate::app::{FeedPosition, ReceiveContext};

#[tokio::test]
async fn test_history_without_a_record_asks_nobody() {
    let s = with_history();
    let mut phone = s.join("phone").await;
    s.w.homeserver.set_down(true);
    // It hasn't listed the shared records yet, so there may be a history record.
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    phone.receive(None).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
    assert_eq!(background(&s, &mut phone).await, 0);
    let look_up = phone.look_up(&[wanted(&s, &phone, "a")]).await.unwrap();
    assert!(look_up.is_local());
    let read = look_up.read(s.w.homeserver.as_ref()).await;
    assert_eq!(
        phone.finish_look_up(read).await.unwrap(),
        [Found::NoHistory]
    );
    // Nor for a collection that has none.
    s.protocol.has_history.store(false, SeqCst);
    assert_eq!(moved(&s, &phone, "a").await, Moved::NoHistory);
}

#[tokio::test]
async fn test_history_index_answers_from_the_device_once_read() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.receive(None).await.unwrap();
    let first = put_file(&s, &phone, &[("a", &["1"]), ("b", &["2"])]);
    let second = put_file(&s, &phone, &[("a", &["1", "3"])]);
    let root = put_index(&s, &phone, &[first.clone(), second.clone()]);
    name_root(&mut phone, root).await;
    // The tablet hasn't read of the history yet, and then not its index.
    assert_eq!(moved(&s, &tablet, "a").await, Moved::NoHistory);
    tablet.receive(None).await.unwrap();
    assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
    assert_eq!(look_up(&s, &tablet, &["a"]).await, [FOUND_LATER]);
    // The root, then its page.
    assert_eq!(background(&s, &mut tablet).await, 2);
    s.w.homeserver.set_down(true);
    assert_eq!(background(&s, &mut tablet).await, 0);
    assert_eq!(
        moved(&s, &tablet, "a").await,
        Moved::Listed(vec![first.name, second.name])
    );
    assert_eq!(
        moved(&s, &tablet, "b").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(moved(&s, &tablet, "c").await, Moved::NotListed);
    // A restart keeps it.
    let tablet = restarted(&s, tablet).await;
    assert_eq!(moved(&s, &tablet, "c").await, Moved::NotListed);
}

/// An app whose protocol had no history yet read past the history record in the feed, as past a
/// write of a collection it doesn't know. Once the protocol has one, the app lists its collections
/// before it says that nothing moved.
#[tokio::test]
async fn test_history_of_an_updated_protocol_is_listed_first() {
    let s = with_history();
    let earlier = Arc::new(ItemsProtocol::default());
    let request = s.approve(&app_keys("phone"), &ALL_PERMISSIONS);
    let mut phone = App::join(s.env(), earlier, World::config(), request)
        .await
        .unwrap();
    let mut tablet = joined(&s, "tablet").await;
    let first = s.target("first");
    let live = value(&["first"]);
    tablet.put_record(&first, &live, vec![]).await.unwrap();
    let file = move_record(&s, &mut tablet, "first", &["first"]).await;
    phone.receive(None).await.unwrap();
    let me = phone.app_id();
    drop(phone);

    let load = || App::load(s.env(), s.protocol.clone(), World::config(), me);
    let mut phone = load().await.unwrap();
    assert_eq!(moved(&s, &phone, "first").await, MOVED_LATER);
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "first").await, Moved::Listed(vec![file]));
    // Once is enough: the next start owes no listing.
    drop(phone);
    let phone = load().await.unwrap();
    assert!(!phone.reader().exists(LIST_DUE).await.unwrap());
    assert_eq!(moved(&s, &phone, "first").await, Moved::Listed(vec![file]));
}

/// While the app owes a listing of its collections, or another read of the history record, that
/// record may be older than what it knows of the others, in a step of the same read too.
#[tokio::test]
async fn test_history_record_that_may_be_old_cant_tell() {
    for listing in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let root = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
        let mut tx = phone.tx().unwrap();
        if listing {
            owe_listing(&mut tx, &["sample".into()]).unwrap();
        } else {
            let key = phone.record_key(&history()).unwrap();
            let generation = phone.state.meta.generation;
            let at = FeedPosition { generation, seq: 1 };
            phone.mark_unlisted(&key, at, &mut tx).await.unwrap();
        }
        let step = ReceiveContext::new(
            &phone.state,
            &phone.protocols,
            "sample",
            phone.env.store.store().as_ref(),
            &phone.ns,
            false,
            &[],
            &[],
            tx.pending_writes(),
        );
        let (Collection { name, policy, .. }, key) = (items(), s.target("b"));
        let key = phone.record_key(&key).unwrap();
        let answer = step.moved(&name, &policy, &key, 0).unwrap();
        assert_eq!(answer, MOVED_LATER, "listing: {listing}");
        phone.commit(tx).await.unwrap();
        for natural in ["a", "b"] {
            assert_eq!(moved(&s, &phone, natural).await, MOVED_LATER);
        }
        assert_eq!(look_up(&s, &phone, &["b"]).await, [FOUND_LATER]);
        phone.receive(None).await.unwrap();
        assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    }
}

/// A record found gone by a read ahead of the feed may have moved since the app last heard of
/// the history record. It can't be told until the app has read that one too.
#[tokio::test]
async fn test_history_record_from_before_the_read_that_found_a_record_gone_cant_tell() {
    for by_feed in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        phone
            .put_record(&target, &value(&["1"]), vec![])
            .await
            .unwrap();
        tablet.receive(None).await.unwrap();
        let root = move_record(&s, &mut phone, "a", &["1"]).await;
        assert_eq!(moved(&s, &tablet, "a").await, Moved::NoHistory);
        // The tablet reads the delete by the record's key.
        tablet.read_record_fresh(&target).await.unwrap();
        let key = tablet.record_key(&target).unwrap();
        assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
        assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
        assert_eq!(moved(&s, &tablet, "b").await, Moved::NoHistory);
        if by_feed {
            tablet.receive(None).await.unwrap();
        } else {
            tablet.read_record_fresh(&history()).await.unwrap();
        }
        background(&s, &mut tablet).await;
        assert_eq!(moved(&s, &tablet, "a").await, Moved::Listed(vec![root]));
    }
}

/// The same where the app holds no copy, only the delete, under a key it has yet to get.
#[tokio::test]
async fn test_history_goes_by_where_a_delete_that_waits_for_its_key_was_read() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let target = s.target("a");
    let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
    live.unwrap();
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    s.protocol.has_history.store(false, SeqCst);
    phone.delete_record(&target, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    tablet.read_record_fresh(&target).await.unwrap();
    let key = tablet.record_key(&target).unwrap();
    let held = tablet.shared_record(&key).await.unwrap().unwrap();
    let waits = Unopened::KeyNotHeld { data_epoch: 2 };
    assert_eq!(held.content, RecordContent::Unreadable(waits));
    assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    assert_eq!(
        moved(&s, &tablet, "a").await,
        Moved::Listed(vec![file.name])
    );
}

/// The same for a record the app never held, which a read by its key or a listing didn't find.
/// What tells again is the feed, or the read of the history record that the run before a look-up
/// makes: where the history record is as it was, where there is none, and where it changed.
#[tokio::test]
async fn test_history_of_a_record_found_absent_goes_by_the_history_record_since() {
    let mut cases = Vec::new();
    for listed in [false, true] {
        for by_feed in [false, true] {
            cases.extend(["none", "same", "changed"].map(|record| (listed, by_feed, record)));
        }
    }
    for (listed, by_feed, record) in cases {
        let case = format!("listed {listed}, by feed {by_feed}, {record}");
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let mut before = Moved::NoHistory;
        if record != "none" {
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            let root = put_index(&s, &phone, &[file]);
            name_root(&mut phone, root).await;
            before = Moved::NotListed;
        }
        tablet.receive(None).await.unwrap();
        background(&s, &mut tablet).await;
        assert_eq!(moved(&s, &tablet, "b").await, before, "{case}");
        let target = s.target("b");
        let mut after = before;
        let live = phone.put_record(&target, &value(&["2"]), vec![]).await;
        live.unwrap();
        if record == "changed" {
            after = Moved::Listed(vec![move_record(&s, &mut phone, "b", &["2"]).await]);
        }
        // The Dispatch has forgotten it.
        let key = phone.record_key(&target).unwrap();
        s.w.dispatch.drop_record(&key).unwrap();
        if listed {
            tablet.list_collection(&items()).await.unwrap();
        } else {
            tablet.read_record_fresh(&target).await.unwrap();
        }
        assert!(tablet.shared_record(&key).await.unwrap().is_none());
        assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER, "{case}");
        assert_eq!(look_up(&s, &tablet, &["b"]).await, [FOUND_LATER], "{case}");
        if by_feed {
            tablet.receive(None).await.unwrap();
        }
        let tasks = if record == "changed" { 2 } else { 0 };
        assert_eq!(index_of(&s, &mut tablet, &["b"]).await, tasks, "{case}");
        assert_eq!(moved(&s, &tablet, "b").await, after, "{case}");
        let found = look_up(&s, &tablet, &["b"]).await;
        let expected = match after {
            Moved::NoHistory => Found::NoHistory,
            Moved::NotListed => Found::NotListed,
            _ => Found::Values(vec![value(&["2"])]),
        };
        assert_eq!(found, [expected], "{case}");
    }
}

/// The app may know of an earlier delete of the record, which came back and moved since. A
/// listing ahead of the feed that hasn't got it says that the history record may be older.
#[tokio::test]
async fn test_history_of_a_record_found_gone_again_goes_by_the_later_time() {
    for by_feed in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        let key = phone.record_key(&target).unwrap();
        let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        s.protocol.has_history.store(false, SeqCst);
        phone.delete_record(&target, vec![]).await.unwrap();
        s.protocol.has_history.store(true, SeqCst);
        tablet.read_record_fresh(&target).await.unwrap();
        tablet.receive(None).await.unwrap();
        let held = tablet.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content, RecordContent::Deleted);
        assert_eq!(moved(&s, &tablet, "a").await, Moved::NoHistory);
        let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        let file = move_record(&s, &mut phone, "a", &["1"]).await;
        s.w.dispatch.drop_record(&key).unwrap();
        tablet.list_collection(&items()).await.unwrap();
        assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
        assert_eq!(look_up(&s, &tablet, &["a"]).await, [FOUND_LATER]);
        if by_feed {
            tablet.receive(None).await.unwrap();
        }
        index_of(&s, &mut tablet, &["a"]).await;
        assert_eq!(moved(&s, &tablet, "a").await, Moved::Listed(vec![file]));
    }
}

/// A record that a read ahead of the feed shows live may have moved and come back since the app last
/// heard of the history record, also where the Dispatch has forgotten its delete.
#[tokio::test]
async fn test_history_of_a_record_back_ahead_of_the_feed_cant_tell() {
    for (forgotten, by_feed) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("forgotten {forgotten}, by feed {by_feed}");
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("b");
        let key = phone.record_key(&target).unwrap();
        put_value(&s, &mut phone, "b", &value(&["1"])).await;
        tablet.receive(None).await.unwrap();
        let file = move_record(&s, &mut phone, "b", &["1"]).await;
        if forgotten {
            s.w.dispatch.drop_record(&key).unwrap();
            phone.read_record_fresh(&target).await.unwrap();
        }
        put_value(&s, &mut phone, "b", &value(&["1", "2"])).await;
        tablet.read_record_fresh(&target).await.unwrap();
        // It names the delete, or none that the app could know of: then it goes by itself.
        let over = tablet.held_record(&key).await.unwrap().unwrap();
        let is_itself = over.written_over(None).seq == s.w.dispatch.seq();
        assert_eq!(is_itself, forgotten, "{case}");
        let held = tablet.shared_record(&key).await.unwrap().unwrap();
        let shown = value(&["1", "2"]);
        assert_eq!(held.content.value(), Some(&shown[..]), "{case}");
        assert!(!held.deleted, "{case}");
        assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER, "{case}");
        if by_feed {
            tablet.receive(None).await.unwrap();
        }
        index_of(&s, &mut tablet, &["b"]).await;
        let listed = Moved::Listed(vec![file]);
        assert_eq!(moved(&s, &tablet, "b").await, listed, "{case}");
    }
}

/// A write goes over the one whose version it names, with none in between. So one that the app
/// makes or reads ahead of the feed takes nothing from what it can tell, as long as the feed has
/// brought the one before.
#[tokio::test]
async fn test_history_of_a_live_record_goes_by_what_its_write_is_over() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    put_value(&s, &mut phone, "b", &value(&["1"])).await;
    phone.receive(None).await.unwrap();
    tablet.receive(None).await.unwrap();
    for (items, expected) in [
        (&["1", "2"][..], Moved::NoHistory),
        (&["1", "2", "3"], MOVED_LATER),
    ] {
        put_value(&s, &mut phone, "b", &value(items)).await;
        tablet.read_record_fresh(&s.target("b")).await.unwrap();
        assert_eq!(moved(&s, &phone, "b").await, expected, "{items:?}");
        assert_eq!(moved(&s, &tablet, "b").await, expected, "{items:?}");
    }
    phone.receive(None).await.unwrap();
    assert_eq!(moved(&s, &phone, "b").await, Moved::NoHistory);
}

/// A record that a recovery upload brings back wasn't at the new service before, whatever its
/// write went over at the lost one. A write over the upload says nothing of that place either.
#[tokio::test]
async fn test_history_of_a_record_uploaded_ahead_of_the_feed_cant_tell() {
    for written_over in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        put_value(&s, &mut tablet, "b", &value(&["1"])).await;
        put_value(&s, &mut tablet, "b", &value(&["1", "2"])).await;
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, Moved::NoHistory);
        follow_the_loss(&mut tablet).await;
        if written_over {
            put_value(&s, &mut tablet, "b", &value(&["1", "2", "3"])).await;
        }
        phone.read_record_fresh(&s.target("b")).await.unwrap();
        let key = phone.record_key(&s.target("b")).unwrap();
        assert!(!phone.shared_record(&key).await.unwrap().unwrap().deleted);
        assert_eq!(
            moved(&s, &phone, "b").await,
            MOVED_LATER,
            "written over: {written_over}"
        );
        phone.receive(None).await.unwrap();
        assert_eq!(moved(&s, &phone, "b").await, Moved::NoHistory);
    }
}

/// An answer from before one that the app has taken doesn't take that one's position back.
#[tokio::test]
async fn test_history_absence_keeps_the_later_position() {
    let s = with_history();
    let mut app = joined(&s, "phone").await;
    let key = app.record_key(&s.target("a")).unwrap();
    let (generation, seq) = (s.w.dispatch.generation(), s.w.dispatch.seq());
    let at = |ahead| FeedPosition {
        generation,
        seq: seq + ahead,
    };
    for (ahead, latest) in [(2, 2), (1, 2), (3, 3)] {
        app.note_absence(key, at(ahead));
        assert_eq!(app.absences.of_key(&key), Some(at(latest)));
    }
    for (ahead, latest) in [(5, 5), (4, 5), (6, 6)] {
        app.note_listing("sample.items", at(ahead));
        let found = app.absences.of(&app.state, "sample.items", &key);
        assert_eq!(found, Some(at(latest)));
    }
}

/// How far the app knows the history record is what the device keeps: the position in memory is
/// ahead of it after a read that failed, and isn't there yet after a restart.
#[tokio::test]
async fn test_history_goes_by_the_position_on_the_device() {
    for restarts in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("a");
        let live = phone.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        tablet.receive(None).await.unwrap();
        let file = move_record(&s, &mut phone, "a", &["1"]).await;
        tablet.read_record_fresh(&target).await.unwrap();
        assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER);
        let (generation, seq) = (s.w.dispatch.generation(), s.w.dispatch.seq());
        if restarts {
            // The cursor is ahead of what the protocol has been told.
            let (_, told) = tablet.told("sample");
            let told = Told {
                generation,
                seq: told,
            };
            let cursor = Cursor {
                seq,
                ..tablet.state.cursor
            };
            let mut tx = tablet.tx().unwrap();
            tx.put(&told_key("sample"), &told).unwrap();
            tx.put(key::CURSOR, &cursor).unwrap();
            tablet.commit(tx).await.unwrap();
            tablet = restarted(&s, tablet).await;
        } else {
            tablet.state.cursor.seq = seq;
            tablet.told.insert("sample".into(), (generation, seq));
        }
        assert_eq!(moved(&s, &tablet, "a").await, MOVED_LATER, "{restarts}");
        assert_eq!(look_up(&s, &tablet, &["a"]).await, [FOUND_LATER]);
        assert_eq!(index_of(&s, &mut tablet, &["a"]).await, 2);
        assert_eq!(moved(&s, &tablet, "a").await, Moved::Listed(vec![file]));
    }
}

/// A message is judged after every write that comes before it in the feed, the delete of a record
/// and the history record included.
#[tokio::test]
async fn test_history_is_current_to_a_message_after_the_delete() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    name_root(&mut phone, root).await;
    let target = s.target("b");
    phone
        .put_record(&target, &value(&["1"]), vec![])
        .await
        .unwrap();
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    s.protocol.has_history.store(false, SeqCst);
    phone.delete_record(&target, vec![]).await.unwrap();
    s.protocol.has_history.store(true, SeqCst);
    let shop = s.peer.apps()[0].cert.app_id();
    let body = json!({ "text": "late" });
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &[tablet.app_id()])
        .unwrap();
    let key = tablet.record_key(&target).unwrap();
    *s.protocol.asks_moved.lock().unwrap() = Some(key);
    tablet.receive_known(None).await.unwrap();
    assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
    let told = std::mem::take(&mut *s.protocol.told_moved.lock().unwrap());
    assert_eq!(told, [Moved::NotListed]);
}

/// A listing reads the history record after the records of its history: one of them that moves
/// between the two is missing from the first and named by the second.
#[tokio::test]
async fn test_history_record_is_listed_after_the_records_of_its_history() {
    let s = with_history();
    let collections = vec![history().collection, items()];
    *s.protocol.collections.lock().unwrap() = Some(collections);
    let mut phone = joined(&s, "phone").await;
    // More than one call lists, at one to a page.
    let names: Vec<_> = (0..=LISTING_PAGES_PER_READ)
        .map(|n| n.to_string())
        .collect();
    for natural in &names {
        let target = s.target(natural);
        phone
            .put_record(&target, &value(&["1"]), vec![])
            .await
            .unwrap();
    }
    // The last of them in a listing, whose first call ends before it.
    let last = names
        .iter()
        .max_by_key(|natural| b64(&phone.record_key(&s.target(natural)).unwrap()))
        .unwrap();
    let mut tablet = s.join("tablet").await;
    s.w.dispatch.lock().max_page_bytes = 1;
    assert!(tablet.list_collections().await.unwrap());
    let file = move_record(&s, &mut phone, last, &["1"]).await;
    while tablet.list_collections().await.unwrap() {}
    assert!(!tablet.listing_owed().await.unwrap());
    // The feed hasn't brought the history record yet.
    background(&s, &mut tablet).await;
    assert_eq!(moved(&s, &tablet, last).await, Moved::Listed(vec![file]));
}

/// Without access to the folder the app never reads the index, so there is nothing to wait for
/// once the Homeserver said so. That holds for the index it was asked for, until a restart.
#[tokio::test]
async fn test_history_without_access_to_the_folder_has_nothing_to_wait_for() {
    for lost in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("a", &["1"])]);
        let root = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, root).await;
        if lost {
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
        }
        let refuses = Refuses {
            homeserver: &s.w.homeserver,
            writes: false,
        };
        // Neither a Homeserver that doesn't answer nor one the user has left says it.
        s.w.homeserver.set_down(true);
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{lost}");
        s.w.homeserver.set_down(false);
        s.w.homeserver.set_left(true);
        finish_at(&refuses, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{lost}");
        s.w.homeserver.set_left(false);
        finish_at(&refuses, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST, "{lost}");
        assert_eq!(look_up(&s, &phone, &["a"]).await, [FOUND_LOST], "{lost}");
        let mut phone = restarted(&s, phone).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{lost}");
        finish_at(&refuses, &mut phone, &mut HistoryRun::reading()).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST, "{lost}");
        // Another index hasn't been asked for.
        let second = put_file(&s, &phone, &[("b", &["2"])]);
        let root = put_index(&s, &phone, &[file.clone(), second]);
        name_root(&mut phone, root).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{lost}");
        background(&s, &mut phone).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed, "{lost}");
        // What was refused before says nothing of a later loss.
        lose_service(&s, if lost { 2 } else { 1 });
        follow_the_loss(&mut phone).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{lost}");
    }
}

/// The history record names another root while the first one is read, and that one is gone. It
/// says nothing of the other, which the same run reads.
#[tokio::test]
async fn test_history_root_named_while_an_earlier_one_was_read_may_be_read_later() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let earlier = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, earlier).await;
    let mut run = HistoryRun::reading();
    let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[first.clone(), second]);
    name_root(&mut phone, root).await;
    spoil(&s, StoredKind::Root, &earlier, None);
    let answer = task.run(s.w.homeserver.as_ref()).await;
    phone.finish_history_task(&mut run, answer).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    finish_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    let listed = Moved::Listed(vec![first.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
}

/// A root or page of a later version is there, so an app that reads it can tell later.
#[tokio::test]
async fn test_history_index_of_a_later_version_may_be_read_later() {
    for kind in [StoredKind::Root, StoredKind::Page] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut name = put_stored(&s, &phone, kind, br#"{"v":2}"#);
        if kind == StoredKind::Page {
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            let update = Index::with_files(None, [&file], None).unwrap().unwrap();
            let root = update.root(&[name]).unwrap().to_json().unwrap();
            name = put_stored(&s, &phone, StoredKind::Root, &root);
        }
        name_root(&mut phone, name).await;
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{kind:?}");
    }
}

/// Where the Homeserver answers and hasn't a root or page, or has other bytes for it, that part is
/// lost, unless a run for somebody who waits finds it there again.
#[tokio::test]
async fn test_history_index_that_is_lost_has_nothing_to_wait_for() {
    for kind in [StoredKind::Root, StoredKind::Page] {
        for changed in [false, true] {
            let s = with_history();
            let mut phone = joined(&s, "phone").await;
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            let root = put_index(&s, &phone, std::slice::from_ref(&file));
            name_root(&mut phone, root).await;
            let identity = s.w.alice.public();
            let path =
                s.w.homeserver
                    .paths(&identity, &kind.folder(FOLDER))
                    .pop()
                    .unwrap();
            let kept = s.w.homeserver.file(identity, &path).unwrap();
            if changed {
                s.w.homeserver.put(identity, &path, b"{}".to_vec());
            } else {
                s.w.homeserver.remove(identity, &path);
            }
            assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER, "{kind:?}");
            background(&s, &mut phone).await;
            assert_eq!(moved(&s, &phone, "a").await, MOVED_LOST, "{kind:?}");
            assert_eq!(moved(&s, &phone, "b").await, MOVED_LOST, "{kind:?}");
            s.w.homeserver.put(identity, &path, kept);
            assert_eq!(index_of(&s, &mut phone, &["a"]).await, 2);
            assert_eq!(
                moved(&s, &phone, "a").await,
                Moved::Listed(vec![file.name]),
                "{kind:?}"
            );
        }
    }
}

/// Once a part of the index was lost, a record the index doesn't list may have been listed there
/// if it is older than that.
#[tokio::test]
async fn test_history_after_a_lost_part_goes_by_the_records_date() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    // Its page lists "c", and the file turns out not to have it.
    let keys = ["a", "c"].map(|natural| phone.record_key(&s.target(natural)).unwrap());
    let file = ListedFile::new(file.name, &keys).unwrap();
    let files = std::slice::from_ref(&file);
    let root = put_index_after_a_loss(&s, &phone, files, Some(5_000));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    assert_eq!(
        moved_of(&s, &phone, "a", 4_999).await,
        Moved::Listed(vec![file.name])
    );
    for (dated_ms, moved, found) in [
        (4_999, MOVED_LOST, FOUND_LOST),
        (5_000, Moved::NotListed, Found::NotListed),
    ] {
        assert_eq!(moved_of(&s, &phone, "b", dated_ms).await, moved);
        let asked = ["a", "b", "c"].map(|natural| Wanted {
            dated_ms,
            ..wanted(&s, &phone, natural)
        });
        let look_up = phone.look_up(&asked).await.unwrap();
        let read = look_up.read(s.w.homeserver.as_ref()).await;
        assert_eq!(
            phone.finish_look_up(read).await.unwrap(),
            [Found::Values(vec![value(&["1"])]), found.clone(), found]
        );
    }
}

/// The same where the app read only the earlier root, whose page isn't there any more.
#[tokio::test]
async fn test_history_keeps_the_time_of_a_lost_part_of_an_index_it_never_had() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index_after_a_loss(&s, &phone, &[first], Some(5_000));
    for page in pages_there(&s) {
        spoil(&s, StoredKind::Page, &unb64_array(&page).unwrap(), None);
    }
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    assert_eq!(moved_of(&s, &phone, "b", 5_000).await, MOVED_LOST);
    let second = put_file(&s, &phone, &[("c", &["1"])]);
    let root = put_index(&s, &phone, &[second]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    assert_eq!(moved_of(&s, &phone, "b", 5_000).await, Moved::NotListed);
    assert_eq!(moved_of(&s, &phone, "b", 4_999).await, MOVED_LOST);
}

/// A root without the time of a loss that an earlier one had doesn't take it back, on the device
/// or in the index this app joins after a provider loss.
#[tokio::test]
async fn test_history_keeps_the_time_of_a_lost_part_that_a_later_root_leaves_out() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let files = std::slice::from_ref(&file);
    let lost = put_index_after_a_loss(&s, &phone, files, Some(5_000));
    name_root(&mut phone, lost).await;
    background(&s, &mut phone).await;
    let other = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[file, other]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let told = async |app: &App| {
        let before = moved_of(&s, app, "c", 4_999).await;
        (before, moved_of(&s, app, "c", 5_000).await)
    };
    let expected = (MOVED_LOST, Moved::NotListed);
    assert_eq!(told(&phone).await, expected);
    spoil(&s, StoredKind::Root, &lost, None);
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    background(&s, &mut phone).await;
    assert_eq!(told(&phone).await, expected);
    let mut tablet = joined(&s, "tablet").await;
    background(&s, &mut tablet).await;
    assert_eq!(told(&tablet).await, expected);
}

/// The index is read from the store once, and again after its rows changed.
#[tokio::test]
async fn test_history_index_is_opened_once_until_it_changes() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let listed = Moved::Listed(vec![first.name]);
    assert_eq!(moved(&s, &phone, "a").await, listed);
    // Without its rows the store has no index any more: what answers now is in memory.
    let mut tx = phone.tx().unwrap();
    tx.delete_prefixes(&["hist/", "histp/"]).unwrap();
    phone.commit(tx).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, listed);
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, &[first, second.clone()]);
    name_root(&mut phone, root).await;
    for natural in ["a", "b"] {
        assert_eq!(moved(&s, &phone, natural).await, MOVED_LATER);
    }
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "a").await, listed);
    assert_eq!(
        moved(&s, &phone, "b").await,
        Moved::Listed(vec![second.name])
    );
}

/// A later index without a file an earlier one named doesn't take the file away on a device
/// that knows of it.
#[tokio::test]
async fn test_history_index_lists_a_file_that_a_later_one_left_out() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let second = put_file(&s, &phone, &[("b", &["2"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&second));
    name_root(&mut phone, root).await;
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
    background(&s, &mut phone).await;
    assert_eq!(
        moved(&s, &phone, "a").await,
        Moved::Listed(vec![first.name])
    );
    assert_eq!(
        moved(&s, &phone, "b").await,
        Moved::Listed(vec![second.name])
    );
}

/// The history record can't be read under a certificate without its read scope, and a value of
/// a later version says nothing this app knows.
#[tokio::test]
async fn test_history_record_that_cant_be_read_cant_tell() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let later = json!({ "v": 2, "index": "x" }).to_string().into_bytes();
    phone.put_record(&history(), &later, vec![]).await.unwrap();
    assert_eq!(moved(&s, &phone, "a").await, MOVED_LATER);
    assert_eq!(background(&s, &mut phone).await, 0);
}
