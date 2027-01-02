//! A read that goes on with the rest of the page the read before it stopped inside (Dispatch
//! wire 7.4.4): each item once and in order, when the app asks the service anew instead, and
//! that only an answer it asks for then tells that the feed is read to its end.
//!
//! Most tests have the service lose a note after a page showed it: a read that goes on with the
//! rest of that page still hands it over, one that asks anew doesn't.

use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::scopes::Permission;

use super::feed_wait::{Setup, received};
use super::peers::Sender;
use super::providers::{NEXT, freeze_for, next_key};
use super::shared_flows::{ids, items, value};
use super::waiting_calls::{feeds, grants, handed, joined};
use super::*;
use crate::app::held_cursor::RestoreCursor;
use crate::app::provider::{FRESH_SERVICE_TIME_MS, ProviderStatus};
use crate::app::records::{LIST_DUE, ListDue};
use crate::app::state::RestorePending;
use crate::app::{
    Alarm, AppError, AppEvent, HeldCursor, OpBatch, ReceiveReport, RecordTarget, WaitingCalls,
};
use crate::testing::{DISPATCH_ORIGIN, Fault};

/// A read that ends after its first item, for a call that waits.
async fn cut(app: &mut App) -> ReceiveReport {
    let calls = WaitingCalls::default();
    let _waiting = calls.add();
    let report = app.receive_until_called(&calls).await.unwrap();
    assert!(report.more && !report.stopped, "{:?}", report.events);
    report
}

/// Alice's wallet, stopped after the first of `n` notes of bob's that one page showed it.
async fn stopped(n: usize) -> (Setup, App, Vec<u64>) {
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let notes: Vec<u64> = (0..n).map(|_| s.note(app.app_id())).collect();
    let report = cut(&mut app).await;
    assert_eq!(received(&report.events), notes[..1]);
    (s, app, notes)
}

/// Read to the feed's end once the service has lost the note `lost`, and say whether the reads
/// went on with the rest of the page. Every other note comes once and in order either way.
async fn goes_on(
    dispatch: &ScriptedDispatch,
    protocol: &SampleProtocol,
    app: &mut App,
    notes: &[u64],
    lost: u64,
) -> bool {
    assert!(notes.contains(&lost));
    dispatch.lose_entry(lost);
    let mut reads = 0;
    while app.receive_known(None).await.unwrap().more {
        reads += 1;
        assert!(reads < 20, "the reads never end");
    }
    let got: Vec<u64> = protocol
        .received
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.0)
        .collect();
    let left: Vec<u64> = notes.iter().copied().filter(|seq| *seq != lost).collect();
    assert!(got == notes || got == left, "{got:?} of {notes:?}");
    got == notes
}

async fn goes_on_in(s: &Setup, app: &mut App, notes: &[u64], lost: u64) -> bool {
    goes_on(&s.w.dispatch, &s.protocol.sample, app, notes, lost).await
}

#[tokio::test]
async fn test_rest_of_a_page_is_handled_in_order_and_once_with_no_new_request() {
    // A call waits at every read. The feed is asked for the page with the notes, for the one
    // with the app's own reply grants, and for the answer that says it ends there.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let before = grants(&s);
    let from = s.router.log().len();
    let notes: Vec<u64> = (0..20).map(|_| s.note(app.app_id())).collect();
    let calls = WaitingCalls::default();
    let _waiting = calls.add();
    let (mut reads, mut events) = (0, Vec::new());
    loop {
        reads += 1;
        assert!(reads < 100, "the reads never end");
        let report = app.receive_until_called(&calls).await.unwrap();
        let handled = received(&report.events);
        assert!(handled.len() <= 1, "a call waited for more than an item");
        events.extend(handled);
        if !report.more {
            break;
        }
    }
    assert!(reads > notes.len());
    assert_eq!(events, notes);
    assert_eq!(handed(&s), notes);
    assert_eq!(grants(&s) - before, notes.len());
    let asked = feeds(&s, from);
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert!(asked[1].contains(&format!("{}&", notes[19])), "{asked:?}");
}

#[tokio::test]
async fn test_rest_of_a_page_never_ends_the_feed() {
    // The page was the feed's last, and a note came since. Whether a call waits at the rest or
    // not, only the page asked for after it ends the feed, and it shows that note.
    for called in [true, false] {
        let (s, mut app, notes) = stopped(2).await;
        let late = s.note(app.app_id());
        let from = s.router.log().len();
        let mut left = vec![notes[1], late];
        if called {
            let report = cut(&mut app).await;
            assert_eq!(received(&report.events), [left.remove(0)]);
            assert!(report.page_kept);
            assert!(feeds(&s, from).is_empty());
        }
        let report = app.receive(None).await.unwrap();
        assert_eq!(received(&report.events), left, "called: {called}");
        assert!(!report.more && !report.page_kept);
        let asked = feeds(&s, from);
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert!(asked[0].contains(&format!("{}&", notes[1])), "{asked:?}");
    }
}

#[tokio::test]
async fn test_rest_of_a_page_goes_on_past_own_writes() {
    // The rest shows another own app's write of a record. The app writes the record itself
    // between the two reads, over that one: the older write is then met as an older one, and
    // the page's head, which lies behind the app's own write by then, is no rollback.
    let s = Setup::new(false);
    let mut phone = s.join("phone").await;
    let mut app = joined(&s).await;
    let first = s.note(app.app_id());
    let target = RecordTarget::new(items(), b"shared");
    let theirs = phone.put_record(&target, &value(&["a"]), vec![]).await;
    theirs.unwrap();
    let last = s.note(app.app_id());
    assert_eq!(received(&cut(&mut app).await.events), [first]);
    let mine = app.update_record(&target, vec![], |_| Some(value(&["a", "b"])));
    let mine = mine.await.unwrap().expect("written");

    let from = s.router.log().len();
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [last]);
    assert!(app.alarm().is_none() && !report.more);
    assert!(feeds(&s, from)[0].contains(&format!("{last}&")));
    let key = app.record_key(&target).unwrap();
    let held = app.shared_record(&key).await.unwrap().expect("held");
    assert_eq!(held.version, mine.version);
    assert_eq!(ids(held.content.value()), ["a", "b"]);
}

#[tokio::test]
async fn test_rest_of_a_page_goes_on_past_an_entry_held_for_its_sender() {
    // The cursor stays before the entry, and the walk goes on from where it stopped.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let strange = Sender::new(&s.w, "carol").note(&s.w, app.app_id());
    let notes: Vec<u64> = (0..4).map(|_| s.note(app.app_id())).collect();
    assert!(received(&cut(&mut app).await.events).is_empty());
    assert_eq!(received(&cut(&mut app).await.events), notes[..1]);
    assert!(app.cursor().seq < strange);
    assert!(goes_on_in(&s, &mut app, &notes, notes[2]).await);
    assert!(app.cursor().seq < strange);
}

#[tokio::test]
async fn test_rest_of_a_page_keeps_a_batch_whole() {
    // A read stops before or after another app's batch, never inside it, whether the page came
    // for that read or is the rest of an earlier one's.
    let s = Setup::new(false);
    let mut phone = s.join("phone").await;
    let mut app = joined(&s).await;
    let first = s.note(app.app_id());
    let mut batch = OpBatch::new();
    for n in 1..=3 {
        batch = batch.op(OpKind::AllowPut {
            pubky: [n; 32],
            reason: PeerReason::Reply,
        });
    }
    phone.submit_batch(batch).await.unwrap();
    let batch_end = s.w.dispatch.seq();
    assert!(batch_end >= first + 3);
    let last = s.note(app.app_id());
    assert_eq!(received(&cut(&mut app).await.events), [first]);
    let from = s.router.log().len();
    assert!(received(&cut(&mut app).await.events).is_empty());
    assert_eq!(app.cursor().seq, batch_end);
    assert_eq!(received(&cut(&mut app).await.events), [last]);
    assert!(feeds(&s, from).is_empty());
}

#[tokio::test]
async fn test_rest_of_a_page_is_dropped_at_a_missed_item() {
    // The item owes a listing, made before anything later is handled: the note after it comes
    // from a page asked for once the listing was made.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let first = s.note(app.app_id());
    let now = s.w.clock.now_ms();
    let missed = s.w.dispatch.push_missed(1, now, now);
    let last = s.note(app.app_id());
    assert_eq!(received(&cut(&mut app).await.events), [first]);
    let from = s.router.log().len();
    while app.receive(None).await.unwrap().more {}
    assert_eq!(handed(&s), [first, last]);
    let told = s.protocol.sample.missed.lock().unwrap().clone();
    assert_eq!(told.iter().map(|m| m.seq).collect::<Vec<_>>(), [missed]);
    assert!(!app.listing_owed().await.unwrap());
    let asked = feeds(&s, from);
    assert!(asked[0].contains(&format!("{missed}&")), "{asked:?}");
}

#[tokio::test]
async fn test_rest_of_a_page_leaves_no_wait_for_the_next_one() {
    // The read has shown what the rest held: it asks for what came since, and waits for nothing.
    let (s, mut app, notes) = stopped(3).await;
    let from = s.router.log().len();
    let report = app.receive(Some(25)).await.unwrap();
    assert_eq!(received(&report.events), notes[1..]);
    let asked = feeds(&s, from);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(!asked[0].contains("wait="), "{asked:?}");
}

#[tokio::test]
async fn test_rest_of_a_page_too_old_is_asked_for_anew() {
    for (age, kept) in [
        (FRESH_SERVICE_TIME_MS, true),
        (FRESH_SERVICE_TIME_MS + 1, false),
    ] {
        let (s, mut app, notes) = stopped(4).await;
        s.w.clock.advance_ms(age);
        assert_eq!(goes_on_in(&s, &mut app, &notes, notes[2]).await, kept);
    }
    // Its age counts from when the page came, not from the last read that stopped inside it.
    let (s, mut app, notes) = stopped(5).await;
    s.w.clock.advance_ms(FRESH_SERVICE_TIME_MS);
    app.know(&s.w.bob.public()).await;
    let report = cut(&mut app).await;
    assert!(report.page_kept);
    assert_eq!(received(&report.events), notes[1..2]);
    s.w.clock.advance_ms(1);
    assert!(!goes_on_in(&s, &mut app, &notes, notes[3]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_counts_for_the_next_read_alone() {
    // A read that began and never got to the feed came between.
    let (s, mut app, notes) = stopped(4).await;
    app.feed.advance_reads_begun();
    assert!(!goes_on_in(&s, &mut app, &notes, notes[2]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_after_a_read_that_failed_repeats_nothing() {
    // The read that goes on with the rest fails at a note's effect. The notes left come from
    // the service again, each handled to its end once.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let before = grants(&s);
    let notes: Vec<u64> = (0..4).map(|_| s.note(app.app_id())).collect();
    assert_eq!(received(&cut(&mut app).await.events), notes[..1]);
    let from = s.router.log().len();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let failed = app.receive(None).await;
    assert!(failed.is_err(), "{failed:?}");
    assert!(feeds(&s, from).is_empty());
    while app.receive(None).await.unwrap().more {}
    assert_eq!(grants(&s) - before, notes.len());
    assert!(app.cursor().seq >= notes[3] && app.alarm().is_none());
}

#[tokio::test]
async fn test_rest_of_a_page_from_before_a_newer_own_document_is_asked_for_anew() {
    let (s, mut app, notes) = stopped(4).await;
    let version = app.own_identity().version();
    s.w.next_doc(|_| {});
    app.refresh_identity().await.unwrap();
    assert!(app.own_identity().version() > version);
    assert!(!goes_on_in(&s, &mut app, &notes, notes[2]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_that_renewed_the_certificate_is_asked_for_anew() {
    // An item of the page itself lists the renewal, and the app takes it there: what the page
    // shows after it is still what the earlier certificate may see.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    s.w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&s.w, &app);
    let notes: Vec<u64> = (0..3).map(|_| s.note(app.app_id())).collect();
    for _ in 0..10 {
        if app.cert().hash() == renewed.hash() {
            break;
        }
        assert!(received(&cut(&mut app).await.events).is_empty());
    }
    assert_eq!(app.cert().hash(), renewed.hash());
    let kept = app.peer_requests.kept_page().expect("a page kept");
    assert!(kept.rest.is_some() && kept.page.items.len() >= notes.len());
    assert!(!goes_on_in(&s, &mut app, &notes, notes[1]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_an_own_write_contradicts_is_a_rollback_before_its_next_item() {
    // The service goes back between the two reads and gives the app's own write a position
    // that the page covered: that of the item the read stopped after, or the next one's. An
    // honest one lies past the page, and the read goes on (above).
    for handled in [0, 1] {
        let (s, mut app, notes) = stopped(4).await;
        s.w.dispatch.roll_back_to(notes[0] - 1 + handled);
        let batch = OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] });
        app.submit_batch(batch).await.unwrap();
        assert!(app.alarm().is_none());
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
            "{error:?}"
        );
        assert_eq!(handed(&s), notes[..1]);
    }
}

#[tokio::test]
async fn test_rest_of_a_page_behind_a_checkpoint_an_answer_contradicts_is_a_rollback() {
    // The page ends with a chain item and brings a checkpoint there: the app keeps no chain hash
    // to compare before it. The service goes back, and the app sees it at its own write, which
    // gets a position between two items of the page, or only at the head of another answer: a
    // refusal, a list, or one to a read beside the app's own. An answer without the header still
    // shows its head in the body, the page itself too.
    for (seen_at, bare_page) in [
        ("write", false),
        ("missing record", false),
        ("connect requests", false),
        ("connect requests", true),
        ("peek", false),
        ("peek without the header", false),
        ("wait", false),
        ("display preview", false),
        ("display read", false),
    ] {
        let s = Setup::new(false);
        let mut app = joined(&s).await;
        let notes = [s.note(app.app_id()), s.note(app.app_id())];
        s.w.next_doc(|_| {});
        {
            let mut inner = s.w.dispatch.lock();
            let head = SignedHead::sign(&inner.service, &inner.identity.public(), &inner.tip);
            assert!(head.seq > notes[1]);
            inner.checkpoint = Some(head);
        }
        let without_header = || Fault::SignWith {
            path: "/feed".to_owned(),
            secret: s.w.dispatch.lock().service.to_bytes(),
        };
        if bare_page {
            let fault = without_header();
            s.w.dispatch.fail_next(fault);
        }
        assert_eq!(received(&cut(&mut app).await.events), notes[..1]);
        s.w.dispatch.roll_back_to(notes[0]);
        s.w.dispatch.lock().checkpoint = None;
        match seen_at {
            "write" => {
                let batch = OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] });
                app.submit_batch(batch).await.unwrap();
            }
            "missing record" => {
                let target = RecordTarget::new(items(), b"none");
                assert!(app.read_record(&target).await.unwrap().is_none());
            }
            "connect requests" => {
                app.connect_requests().await.unwrap();
            }
            "peek" => {
                let _ = app.peek().await;
            }
            "peek without the header" => {
                let fault = without_header();
                s.w.dispatch.fail_next(fault);
                let _ = app.peek().await;
            }
            "wait" => {
                app.feed_wait(1).wait().await;
            }
            _ => {
                let read = app.begin_display_read().await.unwrap();
                let response = s.w.env().transport.send(read.request()).await.unwrap();
                let receipt = read.receipt(Some(response), s.w.clock.now_ms());
                if seen_at == "display preview" {
                    app.display_preview(&receipt).await.unwrap();
                    // Nothing more is asked for while the display read is pending.
                    assert!(app.receive(None).await.is_err());
                    assert_eq!(handed(&s), notes[..1], "{seen_at}");
                }
                assert!(app.finish_display_read(&receipt).await.unwrap());
            }
        }
        assert!(app.alarm().is_none());
        let error = app.receive(None).await.unwrap_err();
        let rollback = matches!(error, AppError::Alarm(Alarm::Rollback { .. }));
        assert!(rollback, "{seen_at}: {error:?}");
        assert_eq!(handed(&s), notes[..1], "{seen_at}");
    }
}

/// The service puts a chain item where the page showed a note, and the head of the signed lists
/// is all the app sees of it, read alone or in a group. The item the read stopped behind had
/// the app write nothing, so that head is the newest one it saw.
#[tokio::test]
async fn test_rest_of_a_page_a_later_head_contradicts_is_asked_for_anew() {
    for at_once in [false, true] {
        let s = Setup::new(false);
        let phone = s.w.other_app("phone", &Permission::ALL);
        let mut app = joined(&s).await;
        let deny = |pubky| {
            let op = OpKind::DenyPut { pubky: [pubky; 32] };
            s.w.dispatch.app_op(&phone, op).unwrap()
        };
        let first = deny(8);
        let note = s.note(app.app_id());
        cut(&mut app).await;
        assert_eq!(app.cursor().seq, first);
        assert!(handed(&s).is_empty());
        s.w.dispatch.roll_back_to(first);
        assert_eq!(deny(9), note);
        if at_once {
            let (_, lists) = app.read_at_once(&[], true).await.unwrap();
            lists.unwrap().unwrap();
        } else {
            app.allow_list().await.unwrap();
        }
        while app.receive_known(None).await.unwrap().more {}
        assert!(handed(&s).is_empty(), "{at_once}");
    }
}

#[tokio::test]
async fn test_rest_of_a_page_with_a_batch_answered_again_is_asked_for_anew() {
    // Two answers to a batch were lost, the second as the first read sent it again, and the
    // page shows what it wrote. Sent once more between the two reads it is answered with that
    // position, inside the page: one more page, and no rollback.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let first = s.note(app.app_id());
    for _ in 0..2 {
        let path = "/ops".to_owned();
        s.w.dispatch.fail_next(Fault::LoseAnswer { path });
    }
    let batch = OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] });
    app.submit_batch(batch).await.unwrap_err();
    let notes = [first, s.note(app.app_id()), s.note(app.app_id())];
    assert!(notes[1] > first + 1, "the batch was applied");
    assert_eq!(received(&cut(&mut app).await.events), notes[..1]);
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    app.send_kept_batches().await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(!goes_on_in(&s, &mut app, &notes, notes[1]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_from_before_a_cancelled_move_is_asked_for_anew() {
    // For the move the app read the frozen feed to its end, against its chain alone.
    let (s, mut app, notes) = stopped(4).await;
    let next = next_key();
    let freeze = freeze_for(&s.w, &next, 2);
    s.w.dispatch.freeze(&freeze).unwrap();
    let imported = s.w.dispatch.import_into(next.to_bytes());
    s.router.add_dispatch(NEXT, &imported);
    let status = app.check_for_move().await.unwrap();
    assert_eq!(status, ProviderStatus::AwaitingMove { next_generation: 2 });
    s.w.dispatch.unfreeze(&freeze).unwrap();
    let status = app.follow_provider().await.unwrap();
    assert_eq!(status, ProviderStatus::MoveCancelled);
    assert!(!goes_on_in(&s, &mut app, &notes, notes[2]).await);
}

/// One thing at a time differs from what the page was kept under: the flows here change several
/// at once.
#[tokio::test]
async fn test_rest_of_a_page_isnt_taken_once_one_thing_changed() {
    for changed in [
        "nothing",
        "certificate",
        "generation",
        "position",
        "state, loaded again",
        "restore, its held cursor not judged",
        "restore, its cursor not moved",
        "restore, the feed's end not seen",
        "restore, all of it done",
    ] {
        let (s, mut app, _) = stopped(3).await;
        app.peer_requests.read_begins(None);
        app.feed.advance_reads_begun();
        let mut after = app.cursor().seq;
        let check = |verdict| RestoreCursor {
            generation: 1,
            seq: 1,
            restored_at_ms: START,
            verdict,
        };
        match changed {
            "certificate" => {
                let spec = AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL);
                let issued_at = s.w.clock.now_ms() + 1;
                let keys = app_keys("wallet");
                app.state.cert = issue_cert(&s.w.alice, &keys, &spec, issued_at).unwrap();
            }
            "generation" => app.state.cursor.generation += 1,
            "position" => after -= 1,
            "state, loaded again" => {
                app.session.mark_save_needs_reload();
                app.ready_local().await.unwrap();
            }
            "restore, its held cursor not judged" => app.state.restore_cursor = Some(check(None)),
            "restore, its cursor not moved" => {
                let chain = app.state.chain.as_mut().unwrap();
                chain.restore = Some(RestorePending::Cursor);
            }
            "restore, the feed's end not seen" => app.state.feed.set_restore_page_owed(true),
            "restore, all of it done" => {
                app.state.restore_cursor = Some(check(Some(HeldCursor::Clean)));
            }
            _ => {}
        }
        let taken = app.take_page(after).await.unwrap();
        let counts = ["nothing", "restore, all of it done"].contains(&changed);
        assert_eq!(taken.is_some(), counts, "{changed}");
    }
}

#[tokio::test]
async fn test_rest_of_a_page_from_before_a_listing_is_asked_for_anew() {
    // A listing became owed between the two reads: the second makes it before the feed.
    let (s, mut app, notes) = stopped(4).await;
    let mut tx = app.tx().unwrap();
    let due = ListDue {
        to: vec![("sample".into(), None)],
        upload: None,
    };
    tx.put(LIST_DUE, &due).unwrap();
    app.commit(tx).await.unwrap();
    assert!(!goes_on_in(&s, &mut app, &notes, notes[2]).await);
    assert!(!app.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_rest_of_a_page_from_before_a_listing_of_the_hosts_is_asked_for_anew() {
    let (s, mut app, notes) = stopped(4).await;
    assert!(!app.list_collections().await.unwrap());
    assert!(!goes_on_in(&s, &mut app, &notes, notes[2]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_left_for_a_listing_is_asked_for_anew() {
    // A read makes one listing, here the one the first `missed` item owes. The next read makes
    // that of the second, without a page of records since the protocol has no collection. What
    // it hands on after the listing still comes from a page it asked for then.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    assert!(w.protocol.collections().is_empty());
    let (me, now) = (app.app_id(), w.clock.now_ms());
    w.dispatch.push_missed(1, now, now);
    let mut notes = vec![w.note(me, "hello").0];
    w.dispatch.push_missed(1, now, now);
    notes.extend((0..3).map(|_| w.note(me, "hello").0));
    let report = app.receive(None).await.unwrap();
    assert!(report.more && app.listing_owed().await.unwrap());
    assert_eq!(received(&report.events), notes[..1]);
    assert!(!goes_on(&w.dispatch, &w.protocol, &mut app, &notes, notes[2]).await);
    assert!(!app.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_rest_of_a_page_isnt_used_by_an_app_whose_devices_share_its_cursor() {
    let (s, mut app, notes) = stopped(4).await;
    app.set_multi_device(true).await.unwrap();
    assert!(!goes_on_in(&s, &mut app, &notes, notes[2]).await);
}

#[tokio::test]
async fn test_rest_of_a_page_is_asked_for_anew_until_a_restore_is_finished() {
    // How far the restored app got before the page came: nothing read yet; the feed read to its
    // end, with no cursor moved since; its cursor moved, so that the page, which reaches the
    // feed's end, is the read it still lacked; and all of it done.
    let cursor = Some(RestorePending::Cursor);
    let read = Some(RestorePending::Read);
    for (done, pending, kept) in [
        (0, cursor, false),
        (1, cursor, false),
        (2, read, true),
        (3, None, true),
    ] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        app.receive(None).await.unwrap();
        let backup = app.backup().await.unwrap();
        let me = app.app_id();
        drop(app);
        w.protocol.received.lock().unwrap().clear();
        let mut app = App::restore(w.env(), w.protocol.clone(), World::config(), &backup)
            .await
            .unwrap();
        app.know(&w.bob.public()).await;
        if done > 0 {
            while app.receive(None).await.unwrap().more {}
        }
        if done > 1 {
            app.refresh_identity().await.unwrap();
            app.end_reconcile_all().await.unwrap();
            app.flush_cursor().await.unwrap();
        }
        if done > 2 {
            while app.receive(None).await.unwrap().more {}
        }
        let restore = app.state.chain.as_ref().unwrap().restore;
        assert_eq!(restore, pending, "{done}");
        assert_eq!(app.state.feed.restore_page_owed(), done == 0);
        let notes: Vec<u64> = (0..4).map(|_| w.note(me, "hello").0).collect();
        let mut reads = 0;
        while w.protocol.received.lock().unwrap().is_empty() {
            reads += 1;
            assert!(reads < 20, "no note comes");
            cut(&mut app).await;
        }
        let went_on = goes_on(&w.dispatch, &w.protocol, &mut app, &notes, notes[2]).await;
        assert_eq!(went_on, kept, "{done}");
    }
}

#[tokio::test]
async fn test_rest_of_a_page_of_a_lost_account_isnt_used() {
    // The service lost the account and starts it afresh: the app follows the document that says
    // so and reads the new feed. Nothing of the page from before comes to it, and the cursor
    // that page showed isn't held against its position in the new feed.
    let (s, mut app, notes) = stopped(4).await;
    let key = s.w.dispatch.service_key();
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = 2;
                body.inbox = Inbox::new(DISPATCH_ORIGIN, key);
                body.recovery_from = Some(1);
            })
            .unwrap();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
    app.refresh_identity().await.unwrap();
    let mut reads = 0;
    loop {
        let report = app.receive(None).await.unwrap();
        let ahead = |event: &AppEvent| matches!(event, AppEvent::HeldCursorAhead { .. });
        assert!(!report.events.iter().any(ahead), "{:?}", report.events);
        if !report.more {
            break;
        }
        reads += 1;
        assert!(reads < 20, "the reads never end");
    }
    assert_eq!(app.cursor().generation, 2);
    assert_eq!(handed(&s), notes[..1]);
}
