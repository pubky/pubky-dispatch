//! What the app may lack of a history: a write that the feed showed only as a stub, and one that
//! the app didn't take.

use super::*;
use crate::app::SENDER_REREAD_MS;

/// "b" of the phone moves to a file, a message to `reader` comes, and the history record is
/// written again, so its first write is superseded. The file of "b".
async fn moved_before_a_message(s: &Setup, phone: &mut App, reader: &App) -> ListedFile {
    let moved = move_record_after(s, phone, "b", &["1"], vec![]).await;
    note_to(s, reader);
    let other = put_file(s, phone, &[("c", &["1"])]);
    let root = put_index(s, phone, &[moved.clone(), other]);
    name_root(phone, root).await;
    moved
}

/// Send a message to `app`, and have its receive step ask where "b" is.
fn note_to(s: &Setup, app: &App) {
    let shop = s.peer.apps()[0].cert.app_id();
    let body = json!({ "text": "late" });
    let to = [app.app_id()];
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &to)
        .unwrap();
    *s.protocol.asks_moved.lock().unwrap() = Some(app.record_key(&s.target("b")).unwrap());
}

/// What the receive steps were told since the last call.
fn told(s: &Setup) -> Vec<Moved> {
    std::mem::take(&mut *s.protocol.told_moved.lock().unwrap())
}

/// The first history record comes only as a stub once there is another one, which the app reads
/// later. A message between the two finds the record gone, or knows nothing of it, and doesn't
/// take that for a history without a record.
#[tokio::test]
async fn test_history_is_unknown_to_a_message_before_a_superseded_write_is_replaced() {
    for holds in [true, false] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let put = phone
            .put_record(&s.target("b"), &value(&["1"]), vec![])
            .await;
        put.unwrap();
        if holds {
            tablet.receive(None).await.unwrap();
        }
        let file = moved_before_a_message(&s, &mut phone, &tablet).await;
        tablet.receive_known(None).await.unwrap();
        assert_eq!(told(&s), [MOVED_LATER], "{holds}");
        background(&s, &mut tablet).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &tablet, "b").await, listed, "{holds}");
        // Everything is read, so the next message has its answer.
        note_to(&s, &tablet);
        tablet.receive_known(None).await.unwrap();
        assert_eq!(told(&s), [listed], "{holds}");
    }
}

/// An app that stopped after it read the stub, and before it read the write in its place, still
/// lacks that write when it starts again.
#[tokio::test]
async fn test_history_is_unknown_after_a_restart_before_a_superseded_write_is_replaced() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let put = phone
        .put_record(&s.target("b"), &value(&["1"]), vec![])
        .await;
    put.unwrap();
    tablet.receive(None).await.unwrap();
    let file = moved_before_a_message(&s, &mut phone, &tablet).await;
    {
        // The stub and the delete, each on a page of its own.
        let mut dispatch = s.w.dispatch.lock();
        dispatch.max_page_scan = Some(1);
        dispatch.feed_limit = Some(dispatch.feed_reads + 2);
    }
    let read = tablet.receive_known(None).await;
    assert!(read.is_err(), "{read:?}");
    let key = tablet.record_key(&s.target("b")).unwrap();
    assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
    let mut tablet = restarted(&s, tablet).await;
    assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER);
    s.w.dispatch.lock().feed_limit = None;
    tablet.receive_known(None).await.unwrap();
    assert_eq!(told(&s), [MOVED_LATER]);
    background(&s, &mut tablet).await;
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &tablet, "b").await, listed);
}

/// Once a part of the feed with stubs is read and saved, a later one puts nothing in doubt that the
/// app learned in between, also where the app starts again before the later one.
#[tokio::test]
async fn test_history_stays_known_from_before_a_later_stub() {
    for restarts in [false, true] {
        stays_known_from_before_a_later_stub(restarts).await;
    }
}

async fn stays_known_from_before_a_later_stub(restarts: bool) {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    for name in ["b", "d"] {
        let target = s.target(name);
        let put = phone.put_record(&target, &value(&["1"]), vec![]).await;
        put.unwrap();
    }
    tablet.receive(None).await.unwrap();
    let earlier = moved_before_a_message(&s, &mut phone, &tablet).await;
    tablet.receive_known(None).await.unwrap();
    background(&s, &mut tablet).await;
    let file = move_record_after(&s, &mut phone, "d", &["1"], vec![earlier]).await;
    tablet.receive(None).await.unwrap();
    // It reads the index alone: the app keeps its copy of "d", which says where it saw the delete.
    assert_ne!(index_of(&s, &mut tablet, &["d"]).await, 0);
    let listed = Moved::Listed(vec![file.name]);
    assert_eq!(moved(&s, &tablet, "d").await, listed);
    if restarts {
        tablet = restarted(&s, tablet).await;
    }

    // The first write of "e" is a stub before the message, the second comes after it.
    told(&s);
    let target = s.target("e");
    let put = phone.put_record(&target, &value(&["1"]), vec![]).await;
    put.unwrap();
    note_to(&s, &tablet);
    *s.protocol.asks_moved.lock().unwrap() = Some(tablet.record_key(&s.target("d")).unwrap());
    let put = phone.put_record(&target, &value(&["2"]), vec![]).await;
    put.unwrap();
    tablet.receive_known(None).await.unwrap();
    assert_eq!(told(&s), [listed], "{restarts}");
}

/// The device has the delete of "b", but only a stub of the write that listed it.
/// A later page passes the replacement and starts another run of stubs (wire 7.5).
/// Until that page is saved the earlier index still can't answer for "b" (spec 10.4).
async fn interrupted_history_read(dropped: bool) {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    let first = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&first));
    name_root(&mut phone, root).await;
    let target = s.target("b");
    phone
        .put_record(&target, &value(&["2"]), vec![])
        .await
        .unwrap();
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    assert_eq!(moved(&s, &tablet, "b").await, Moved::NotListed);
    let before = tablet.look_up(&[wanted(&s, &tablet, "b")]).await.unwrap();
    let before = before.read(s.w.homeserver.as_ref()).await;

    let file = move_record_after(&s, &mut phone, "b", &["2"], vec![first.clone()]).await;
    let deleted = s.w.dispatch.seq();
    let other = put_file(&s, &phone, &[("c", &["3"])]);
    let root = put_index(&s, &phone, &[first, file.clone(), other]);
    name_root(&mut phone, root).await;
    {
        let mut dispatch = s.w.dispatch.lock();
        dispatch.max_page_scan = Some(2);
        dispatch.feed_limit = Some(dispatch.feed_reads + 1);
    }
    assert!(tablet.receive(None).await.is_err());
    assert_eq!(tablet.cursor().seq, deleted);
    let key = tablet.record_key(&target).unwrap();
    assert!(tablet.shared_record(&key).await.unwrap().unwrap().deleted);
    assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER);
    {
        let mut dispatch = s.w.dispatch.lock();
        dispatch.max_page_scan = None;
        dispatch.feed_limit = None;
    }

    // The phone's bundle is a stub to the tablet. The tablet asks for its own next.
    store_parts_for(&s, phone.cert());
    let read = read_to_keys(&s, &mut tablet);
    if dropped {
        drop(read);
    } else {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/keys".into(),
            after: 0,
        });
        assert!(matches!(
            read.await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
    }
    assert!(tablet.cursor().seq > deleted);
    assert!(tablet.told("sample").1 > deleted);
    assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER);
    assert_eq!(tablet.finish_look_up(before).await.unwrap(), [FOUND_LATER]);
    let asked = ["a", "b"].map(|name| wanted(&s, &tablet, name));
    let lookup = tablet.look_up(&asked).await.unwrap();
    assert!(lookup.is_local());
    let read = lookup.read(s.w.homeserver.as_ref()).await;
    assert_eq!(
        tablet.finish_look_up(read).await.unwrap(),
        [FOUND_LATER, FOUND_LATER]
    );

    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    assert_eq!(
        moved(&s, &tablet, "b").await,
        Moved::Listed(vec![file.name])
    );
    assert_eq!(
        look_up(&s, &tablet, &["b"]).await,
        [Found::Values(vec![value(&["2"])])]
    );
}

#[tokio::test]
async fn test_history_after_a_failed_receive_keeps_the_earlier_stub() {
    interrupted_history_read(false).await;
}

#[tokio::test]
async fn test_history_after_a_dropped_receive_keeps_the_earlier_stub() {
    interrupted_history_read(true).await;
}

#[tokio::test]
async fn test_history_offline_uses_the_saved_index() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    // Only "c" was found absent after the last read of the history record.
    phone.read_record_fresh(&history()).await.unwrap();
    store_parts_for(&s, phone.cert());
    phone.read_record_fresh(&s.target("c")).await.unwrap();
    s.router.remove(ORIGIN);
    s.w.homeserver.set_down(true);
    assert!(phone.receive(None).await.is_err());
    assert_eq!(moved(&s, &phone, "a").await, Moved::Listed(vec![file.name]));
    assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
    assert_eq!(moved(&s, &phone, "c").await, MOVED_LATER);
    assert_eq!(
        look_up(&s, &phone, &["b", "c"]).await,
        [Found::NotListed, FOUND_LATER]
    );
}

/// An app that starts goes on with what it read: a message that came while it was stopped has its
/// answer, also after a write of the app's own that the feed hadn't brought it yet.
#[tokio::test]
async fn test_history_is_known_to_a_message_after_a_restart() {
    for wrote in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        if wrote {
            let put = phone
                .put_record(&s.target("a"), &value(&["1"]), vec![])
                .await;
            put.unwrap();
        }
        let mut phone = restarted(&s, phone).await;
        let before = if wrote { MOVED_LATER } else { Moved::NoHistory };
        assert_eq!(moved(&s, &phone, "b").await, before);
        note_to(&s, &phone);
        phone.receive_known(None).await.unwrap();
        assert_eq!(told(&s), [Moved::NoHistory], "{wrote}");
        assert_eq!(moved(&s, &phone, "b").await, Moved::NoHistory);
    }
}

/// The write that a stub stands for may be any record's until the app has read the head that came
/// with it, also when it stopped in between: a message up to there can't be told. One that came
/// while the app was stopped has its answer.
#[tokio::test]
async fn test_history_is_unknown_only_up_to_the_head_that_came_with_a_stub() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let tablet = joined(&s, "tablet").await;
    let put = phone
        .put_record(&s.target("c"), &value(&["1"]), vec![])
        .await;
    put.unwrap();
    note_to(&s, &tablet);
    let put = phone
        .put_record(&s.target("c"), &value(&["1", "2"]), vec![])
        .await;
    put.unwrap();
    let mut tablet = tablet;
    {
        // The stub, on a page of its own.
        let mut dispatch = s.w.dispatch.lock();
        dispatch.max_page_scan = Some(1);
        dispatch.feed_limit = Some(dispatch.feed_reads + 1);
    }
    assert!(tablet.receive_known(None).await.is_err());
    assert_eq!(told(&s), []);
    note_to(&s, &tablet);
    let mut tablet = restarted(&s, tablet).await;
    assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER);
    s.w.dispatch.lock().feed_limit = None;
    tablet.receive_known(None).await.unwrap();
    assert_eq!(told(&s), [MOVED_LATER, Moved::NoHistory]);
    assert_eq!(moved(&s, &tablet, "b").await, Moved::NoHistory);
}

/// The history record written by the wallet under its renewed certificate, naming an index of
/// `files`. The Dispatch shows it with the wallet's earlier certificate, or with that of `phone`.
async fn shown_with_another_cert(
    s: &Setup,
    phone: &mut App,
    files: &[ListedFile],
    of_phone: bool,
) -> [u8; 32] {
    let (mut wallet, _, _, earlier) = own_write_under_a_closed_renewal(s).await;
    let root = put_index(s, &wallet, files);
    wallet.read_record(&history()).await.unwrap();
    name_root(&mut wallet, root).await;
    let key = phone.record_key(&history()).unwrap();
    let cert = if of_phone { phone.cert() } else { &earlier };
    {
        let mut dispatch = s.w.dispatch.lock();
        let record = dispatch.shared.records.get_mut(&key).unwrap();
        record.cert = Some(cert.signed().clone());
    }
    phone.refresh_identity().await.unwrap();
    key
}

async fn held_version(app: &App, key: &[u8; 32]) -> Option<RecordVersion> {
    let held = app.shared_record(key).await.unwrap();
    held.map(|held| held.version)
}

/// The directory doesn't answer once, after it answered `after` times.
fn no_directory(s: &Setup, after: usize) {
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after,
    });
}

/// The Dispatch shows the history record with a certificate that is no longer in force, and the
/// directory, which has the current one, doesn't answer. The app doesn't take the write, and
/// doesn't take the history for one without a record. It reads the record again once the directory
/// may answer.
#[tokio::test]
async fn test_history_record_not_taken_for_want_of_a_certificate_is_read_again() {
    for listing in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let file = put_file(&s, &phone, &[("b", &["1"])]);
        let files = std::slice::from_ref(&file);
        let key = shown_with_another_cert(&s, &mut phone, files, false).await;
        // A listing reads the directory for itself first.
        no_directory(&s, usize::from(listing));
        if listing {
            while phone.list_collections().await.unwrap() {}
        } else {
            phone.read_record(&history()).await.unwrap();
        }
        assert!(phone.shared_record(&key).await.unwrap().is_none());
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER, "{listing}");
        // The directory isn't asked again yet.
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER, "{listing}");
        s.w.clock.advance_ms(SENDER_REREAD_MS);
        if listing {
            // The next listing takes it, so the background work asks only the Homeserver.
            while phone.list_collections().await.unwrap() {}
            let asked = s.router.log().len();
            background(&s, &mut phone).await;
            assert_eq!(s.router.log().len(), asked);
        } else {
            background(&s, &mut phone).await;
        }
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "b").await, listed, "{listing}");
    }
}

/// As above, for a new app: its first listing shows the history record, and nothing in its feed
/// does. It doesn't take the history for one without a record either.
#[tokio::test]
async fn test_history_record_not_taken_from_a_first_listing_is_read_again() {
    let s = with_history();
    let mut tablet = joined(&s, "tablet").await;
    let file = put_file(&s, &tablet, &[("b", &["1"])]);
    let files = std::slice::from_ref(&file);
    let key = shown_with_another_cert(&s, &mut tablet, files, false).await;
    let mut phone = s.join("phone").await;
    // The listing reads the directory for itself first.
    no_directory(&s, 1);
    phone.receive(None).await.unwrap();
    assert!(!phone.listing_owed().await.unwrap());
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
    s.w.clock.advance_ms(SENDER_REREAD_MS);
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "b").await, Moved::Listed(vec![file.name]));
}

/// The Dispatch shows the history record with the certificate of another app, and the directory,
/// which has the right one, doesn't answer. The app doesn't go by an earlier history record
/// either. The background work asks for the record once more. For somebody who waits it is asked
/// for again. After a provider loss it doesn't count any more, and the background work joins the
/// indexes.
#[tokio::test]
async fn test_history_record_that_cant_be_taken_is_asked_for_once() {
    for (earlier, lost) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = format!("{earlier} {lost}");
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut files = Vec::new();
        if earlier {
            files.push(put_file(&s, &phone, &[("a", &["1"])]));
            let root = put_index(&s, &phone, &files);
            name_root(&mut phone, root).await;
            phone.receive(None).await.unwrap();
            background(&s, &mut phone).await;
            assert_eq!(moved(&s, &phone, "b").await, Moved::NotListed);
        }
        let file = put_file(&s, &phone, &[("b", &["1"])]);
        files.push(file.clone());
        let key = shown_with_another_cert(&s, &mut phone, &files, true).await;
        let before = held_version(&phone, &key).await;
        assert_eq!(before.is_some(), earlier);
        no_directory(&s, 0);
        no_directory(&s, 0);
        phone.read_record(&history()).await.unwrap();
        assert_eq!(held_version(&phone, &key).await, before, "{case}");
        background(&s, &mut phone).await;
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER, "{case}");
        if lost {
            lose_service(&s, 1);
            follow_the_loss(&mut phone).await;
            background(&s, &mut phone).await;
        } else {
            index_of(&s, &mut phone, &["b"]).await;
        }
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "b").await, listed, "{case}");
    }
}
