//! What the app may lack of a history: a write that the feed showed only as a stub, and one that
//! the app didn't take.

use super::idle::assert_moving_rests;
use super::meanwhile::{answers_from, at_the_dispatch, not_hosted};
use super::moving::{RECORDS, live_at_dispatch, move_all, paths, put_value, with_finished_records};
use super::*;
use crate::app::feed::{Owed, OwedCall};
use crate::app::state::key;
use crate::app::{MissedEntries, SENDER_REREAD_MS};
use crate::testing::{Item, Readers};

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

/// Once a part of the feed with stubs is read and saved, a later stub puts nothing in doubt that the
/// app learned before it, also where the app starts again in between. A read that stops after the
/// later one, before its page is saved, leaves the app's place before that stub.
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
        // An app that started looks at its own key once, before a write or a read of its keys. In
        // a page, that saves its place first.
        put_value(&s, &mut tablet, "e", &value(&["1"])).await;
    }

    // The phone's bundle is a stub to the tablet, which reads its own next.
    let (_, place) = tablet.told("sample");
    store_parts_for(&s, phone.cert());
    drop(read_to_keys(&s, &mut tablet));
    assert!(tablet.told("sample").1 > place, "{restarts}");
    assert_eq!(moved(&s, &tablet, "d").await, listed, "{restarts}");
    tablet.receive(None).await.unwrap();
    assert_eq!(moved(&s, &tablet, "d").await, listed, "{restarts}");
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

/// The writes that the feed shows only as stubs may hide that a record moved and came back. Until
/// the app has read on it can't tell where that one is, whether it holds the record live or, from
/// an earlier time, deleted.
#[tokio::test]
async fn test_history_is_unknown_while_stubs_may_hide_that_a_record_moved() {
    for deleted in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        put_value(&s, &mut phone, "b", &value(&["1"])).await;
        if deleted {
            delete_as_moved(&s, &mut phone, "b").await;
        }
        tablet.receive(None).await.unwrap();
        assert_eq!(moved(&s, &tablet, "b").await, Moved::NoHistory);
        if deleted {
            put_value(&s, &mut phone, "b", &value(&["1"])).await;
        }
        let file = move_record_after(&s, &mut phone, "b", &["1"], vec![]).await;
        put_value(&s, &mut phone, "b", &value(&["1", "2"])).await;
        let other = put_file(&s, &phone, &[("c", &["1"])]);
        let root = put_index(&s, &phone, &[file.clone(), other]);
        name_root(&mut phone, root).await;
        s.w.dispatch.lock().max_page_scan = Some(1);
        // Each write here is a batch of one, so each read must advance one position.
        let start = tablet.cursor().seq;
        let head = s.w.dispatch.seq();
        assert!(head > start + 3, "expected more than two interrupted reads");
        for seq in start + 1..=head {
            let limit = {
                let mut dispatch = s.w.dispatch.lock();
                let limit = dispatch.feed_reads + 1;
                dispatch.feed_limit = Some(limit);
                limit
            };
            let read = tablet.receive_known(None).await;
            let case = format!("deleted {deleted}, position {seq} of {head}");
            if seq == head {
                read.unwrap();
            } else {
                let error = read.unwrap_err();
                assert_eq!(
                    error.code(),
                    Some(ErrorCode::Unavailable),
                    "{case}: {error:?}"
                );
            }
            assert_eq!(s.w.dispatch.lock().feed_reads, limit, "{case}");
            assert_eq!(tablet.cursor().seq, seq, "{case}");
            assert_eq!(moved(&s, &tablet, "b").await, MOVED_LATER, "{case}");
            assert_eq!(look_up(&s, &tablet, &["b"]).await, [FOUND_LATER], "{case}");
        }
        background(&s, &mut tablet).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &tablet, "b").await, listed, "{deleted}");
        assert_eq!(
            look_up(&s, &tablet, &["b"]).await,
            [Found::Values(vec![value(&["1"])])],
            "{deleted}"
        );
    }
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

/// The feed shows the renewed certificate, and the records written since that carry it, only as
/// stubs, as it does once an app has the next one.
fn renewal_only_as_stubs(s: &Setup) {
    let mut renewed = false;
    for item in &mut s.w.dispatch.lock().items {
        let Item::Chain { readers, .. } = item else {
            continue;
        };
        renewed |= matches!(readers, Readers::RenewedCert(..));
        if renewed && matches!(readers, Readers::RenewedCert(..) | Readers::AppRecord(..)) {
            *readers = Readers::Bundle([0; 16]);
        }
    }
    assert!(renewed);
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

/// The directory answers without the apps it has, `times` times.
fn directory_without_apps(s: &Setup, times: usize) {
    for _ in 0..times {
        s.w.dispatch.fail_next(Fault::Replace {
            path: "/directory".into(),
            member: "apps".into(),
            value: json!([]),
        });
    }
}

/// The Dispatch shows the history record with the certificate of another app, and the directory
/// answers without the right one. The app doesn't go by an earlier history record either. The
/// background work asks for the record once more. For somebody who waits it is asked for again.
/// After a provider loss it doesn't count any more, and the background work joins the indexes.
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
        directory_without_apps(&s, 2);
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

/// An answer that says nothing of the history record, or a directory that doesn't answer, isn't why
/// the app can't take the record: the next background work asks for it again.
#[tokio::test]
async fn test_history_record_not_taken_is_read_again_after_no_answer() {
    for case in [
        "not hosted",
        "no record",
        "earlier record",
        "the same record",
        "no directory",
    ] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        if case == "earlier record" {
            let file = put_file(&s, &phone, &[("a", &["1"])]);
            let root = put_index(&s, &phone, &[file]);
            name_root(&mut phone, root).await;
        }
        let before = at_the_dispatch(&s, &phone);
        let file = put_file(&s, &phone, &[("b", &["1"])]);
        let files = std::slice::from_ref(&file);
        shown_with_another_cert(&s, &mut phone, files, true).await;
        directory_without_apps(&s, 1);
        phone.read_record(&history()).await.unwrap();
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER, "{case}");
        let mut put_back = None;
        match case {
            "not hosted" => not_hosted(&s),
            "no directory" => no_directory(&s, 0),
            // The app doesn't take it, and has seen more of the feed by then.
            "the same record" => {
                let shown = at_the_dispatch(&s, &phone);
                put_value(&s, &mut phone, "a", &value(&["1"])).await;
                directory_without_apps(&s, 1);
                put_back = Some(answers_from(&s, &phone, shown));
            }
            _ => put_back = Some(answers_from(&s, &phone, before)),
        }
        let task = phone.next_history_task(&mut HistoryRun::reading()).await;
        assert!(!matches!(task, Ok(Some(_))), "{case}");
        if let Some(put_back) = put_back {
            put_back();
        }
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER, "{case}");
        background(&s, &mut phone).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "b").await, listed, "{case}");
    }
}

/// The app reads the write that it can't take, and the delete of a record that moved with it, only
/// from the next service: after a service key change or a move the feed goes on with the items of
/// the earlier generation. It doesn't go by an earlier history record or by none, and is told once
/// it can take the current one.
#[tokio::test]
async fn test_history_record_not_taken_counts_after_a_provider_change() {
    for (earlier, moves) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = format!("earlier {earlier}, moves {moves}");
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        tablet
            .put_record(&s.target("b"), &value(&["1"]), vec![])
            .await
            .unwrap();
        let mut files = Vec::new();
        let mut before = Moved::NoHistory;
        if earlier {
            files.push(put_file(&s, &phone, &[("a", &["1"])]));
            let root = put_index(&s, &phone, &files);
            name_root(&mut tablet, root).await;
            before = Moved::NotListed;
        }
        phone.receive(None).await.unwrap();
        background(&s, &mut phone).await;
        assert_eq!(moved(&s, &phone, "b").await, before, "{case}");
        let file = put_file(&s, &phone, &[("b", &["1"])]);
        files.push(file.clone());
        let history = Box::pin(shown_with_another_cert(&s, &mut phone, &files, true)).await;
        renewal_only_as_stubs(&s);
        delete_as_moved(&s, &mut tablet, "b").await;
        let next = if moves {
            move_frozen(&s)
        } else {
            change_the_key_in_place(&s)
        };
        phone.refresh_identity().await.unwrap();
        phone.follow_provider().await.unwrap();
        assert_eq!(phone.own_identity().body().generation, 2, "{case}");
        let held = held_version(&phone, &history).await;
        for _ in 0..8 {
            let path = "/directory".into();
            next.fail_next(Fault::Unreachable { path, after: 0 });
        }
        phone.receive(None).await.unwrap();
        assert_eq!(held_version(&phone, &history).await, held, "{case}");
        let key = phone.record_key(&s.target("b")).unwrap();
        assert!(phone.shared_record(&key).await.unwrap().unwrap().deleted);
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER, "{case}");
        next.lock().faults.clear();
        // The directory isn't asked again at once.
        s.w.clock.advance_ms(SENDER_REREAD_MS);
        background(&s, &mut phone).await;
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "b").await, listed, "{case}");
    }
}

/// An app that may only read holds a history record from before a provider loss, and can't take
/// the one written since. It asks for that one again, and doesn't leave it to an app that may join
/// the indexes.
#[tokio::test]
async fn test_history_record_not_taken_counts_over_one_from_before_a_loss() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-update"]);
    let items = Collection::new("sample.items", policy.clone());
    let record = Collection::new("sample.history", policy.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), record.clone()]);
    let mut reader = joined(&s, "reader").await;
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    writer.receive(None).await.unwrap();
    let target = RecordTarget::new(record, b"");
    let file = put_file(&s, &writer, &[("a", &["1"])]);
    let root = put_index(&s, &writer, std::slice::from_ref(&file));
    let value = HistoryPointer::new(root).to_json().unwrap();
    writer.put_record(&target, &value, vec![]).await.unwrap();
    lose_service(&s, 1);
    follow_the_loss(&mut writer).await;
    follow_the_loss(&mut reader).await;
    // One that the reader hasn't heard of joins the indexes.
    let mut late = join_scoped(&s, "late", &["sample-a", "sample-update"]).await;
    late.receive(None).await.unwrap();
    background(&s, &mut late).await;
    let history = reader.record_key(&target).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let written = dispatch.shared.records.get_mut(&history).unwrap();
        written.cert = Some(reader.cert().signed().clone());
    }
    let before = held_version(&reader, &history).await;
    assert_eq!(before.map(|version| version.generation), Some(1));
    no_directory(&s, 0);
    no_directory(&s, 0);
    reader.read_record(&target).await.unwrap();
    assert_eq!(held_version(&reader, &history).await, before);
    background(&s, &mut reader).await;
    let wanted = Wanted {
        key: reader.record_key(&s.target("a")).unwrap(),
        collection: items.name,
        policy: items.policy,
        dated_ms: 0,
    };
    for (asks, expected) in [(false, MOVED_LATER), (true, Moved::Listed(vec![file.name]))] {
        if asks {
            let mut run = HistoryRun::index_of(std::slice::from_ref(&wanted));
            finish(&s, &mut reader, &mut run).await;
        }
        let Wanted {
            key,
            collection,
            policy,
            ..
        } = &wanted;
        let moved = reader.moved(collection, policy, key, 0).await.unwrap();
        assert_eq!(moved, expected);
    }
}

/// The app read ahead of the feed that the Dispatch has no such record, and the provider was lost
/// while the protocol still lacked a call from before. A restart makes the app no surer that the
/// record never moved. Another read of the history record does, and so does the feed once the
/// protocol took the call.
#[tokio::test]
async fn test_history_is_unknown_after_a_restart_where_a_loss_left_a_call_owed() {
    for by_feed in [false, true] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        let mut tablet = joined(&s, "tablet").await;
        let (generation, seq) = phone.told("sample");
        let call = OwedCall::from(MissedEntries {
            read_at_ms: s.w.clock.now_ms(),
            seq,
            entries: 1,
            accepted_from_ms: 0,
            accepted_until_ms: 1,
        });
        let to = vec!["sample".into()];
        let mut tx = phone.tx().unwrap();
        tx.put(&key::owed(generation, seq), &Owed { to, call })
            .unwrap();
        phone.commit(tx).await.unwrap();
        s.protocol.sample.failing_missed.lock().unwrap().push(seq);
        let target = s.target("b");
        let live = tablet.put_record(&target, &value(&["1"]), vec![]).await;
        live.unwrap();
        let key = phone.record_key(&target).unwrap();
        s.w.dispatch.drop_record(&key).unwrap();
        phone.read_record_fresh(&target).await.unwrap();
        lose_service(&s, 1);
        follow_the_loss(&mut phone).await;
        background(&s, &mut phone).await;
        assert_eq!(phone.told("sample"), (1, seq - 1));
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
        let mut phone = restarted(&s, phone).await;
        assert_eq!(moved(&s, &phone, "b").await, MOVED_LATER);
        if by_feed {
            s.protocol.sample.failing_missed.lock().unwrap().clear();
            phone.receive(None).await.unwrap();
            assert_eq!(phone.told("sample").0, 2);
        } else {
            index_of(&s, &mut phone, &["b"]).await;
            assert_eq!(phone.told("sample").0, 1);
        }
        assert_eq!(moved(&s, &phone, "b").await, Moved::NoHistory, "{by_feed}");
    }
}

/// An app that moves records leaves a history alone whose record it can't take, since that one may
/// name an index: one it saw before, or one that it only finds before its first write. It deletes
/// and lists nothing, and asks for the record once. It moves the records when it takes that one.
#[tokio::test]
async fn test_history_moves_nothing_beside_a_record_it_cant_take() {
    for seen in [true, false] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let file = put_file(&s, &phone, &[("b", &["1"])]);
        let files = std::slice::from_ref(&file);
        Box::pin(shown_with_another_cert(&s, &mut phone, files, true)).await;
        directory_without_apps(&s, 2);
        if seen {
            phone.read_record(&history()).await.unwrap();
        }
        assert_eq!(move_all(&s, &mut phone).await == 0, seen);
        assert_eq!(move_all(&s, &mut phone).await, 0);
        let homeserver = s.w.homeserver.as_ref();
        assert_moving_rests(&s, &mut phone, homeserver, &format!("seen: {seen}")).await;
        assert!(RECORDS.iter().all(|r| live_at_dispatch(&s, &phone, r)));
        for kind in [StoredKind::File, StoredKind::Page, StoredKind::Root] {
            assert_eq!(paths(&s, kind).len(), 1, "{kind:?}, seen: {seen}");
        }
        let mut phone = restarted(&s, phone).await;
        move_all(&s, &mut phone).await;
        assert_eq!(paths(&s, StoredKind::File).len(), 3, "{seen}");
        assert!(!live_at_dispatch(&s, &phone, "r0"), "{seen}");
        assert_eq!(moved(&s, &phone, "b").await, Moved::Listed(vec![file.name]));
    }
}
