//! A read that ends early because a call waits for the app: the read stops after the item in
//! hand, the next one goes on there, and nothing is handled twice or left out.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use pubky_dispatch_core::ops::OpKind;
use serde_json::{Map, json};

use super::feed_wait::{Setup, received};
use super::peers::{Sender, drive};
use super::shared_flows::{items, value};
use super::*;
use crate::app::{OutgoingMessage, RecordTarget, WaitingCall, WaitingCalls, Woken};
use crate::error::TransportError;
use crate::testing::DISPATCH_ORIGIN;
use crate::transport::{BoxFuture, Request, Response, Transport};

/// The Dispatch's transport, under which a call begins to wait while a write is under way.
struct Taps {
    inner: Arc<dyn Transport>,
    calls: WaitingCalls,
    /// How many writes from now the call comes, if one is to come.
    at_write: Mutex<Option<usize>>,
    waiting: Mutex<Option<WaitingCall>>,
}

impl Taps {
    fn over(s: &Setup) -> Arc<Self> {
        let taps = Arc::new(Self {
            inner: s.w.dispatch.transport(),
            calls: WaitingCalls::default(),
            at_write: Mutex::new(None),
            waiting: Mutex::new(None),
        });
        s.router
            .add(DISPATCH_ORIGIN, Arc::clone(&taps) as Arc<dyn Transport>);
        taps
    }

    /// A call comes while the write `n` from now is sent, 1 for the next one.
    fn tap_at_write(&self, n: usize) {
        *self.at_write.lock().unwrap() = Some(n);
    }

    /// The call that waits has the app.
    fn served(&self) {
        assert!(self.waiting.lock().unwrap().take().is_some());
    }
}

impl Transport for Taps {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        if request.path_and_query.ends_with("/ops") {
            let mut at = self.at_write.lock().unwrap();
            *at = at.and_then(|left| left.checked_sub(1));
            if *at == Some(0) {
                *at = None;
                *self.waiting.lock().unwrap() = Some(self.calls.add());
            }
        }
        self.inner.send(request)
    }
}

/// Alice's wallet, which holds the document of bob, whose notes it gets.
async fn joined(s: &Setup) -> App {
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    app
}

/// The reply grants the Dispatch applied: one for each of bob's notes handled.
fn grants(s: &Setup) -> usize {
    let applied = s.w.dispatch.applied();
    let grants = applied.iter().filter(|op| {
        matches!(
            &op.body().kind,
            OpKind::AllowPut {
                reason: PeerReason::Reply,
                ..
            }
        )
    });
    grants.count()
}

/// The notes the protocol was handed, by `seq`, in order.
fn handed(s: &Setup) -> Vec<u64> {
    let received = s.protocol.sample.received.lock().unwrap();
    received.iter().map(|(seq, ..)| *seq).collect()
}

fn feeds(s: &Setup, from: usize) -> Vec<String> {
    let mut log = s.router.log().split_off(from);
    log.retain(|line| line.contains("/feed?"));
    log
}

#[tokio::test]
async fn test_receive_until_called_ends_after_the_item_in_hand_and_goes_on_later() {
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let taps = Taps::over(&s);
    let before = grants(&s);
    let notes: Vec<u64> = (0..12).map(|_| s.note(app.app_id())).collect();

    taps.tap_at_write(3);
    let first = app.receive_until_called(&taps.calls).await.unwrap();
    assert_eq!(received(&first.events), notes[..3], "{:?}", first.events);
    assert!(first.more && !first.stopped);
    assert_eq!(app.cursor().seq, notes[2]);
    assert_eq!(first.cursor, app.cursor());

    // The call has the app: a write of its own in between changes nothing for the messages.
    taps.served();
    let mine = RecordTarget::new(items(), b"mine");
    app.put_record(&mine, &value(&["a"]), vec![]).await.unwrap();

    let from = s.router.log().len();
    let second = app.receive_until_called(&taps.calls).await.unwrap();
    assert_eq!(received(&second.events), notes[3..], "{:?}", second.events);
    assert!(!second.more && !second.stopped);
    let asked = feeds(&s, from);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains(&format!("{}&", notes[2])), "{asked:?}");
    assert_eq!(handed(&s), notes);
    assert_eq!(grants(&s) - before, notes.len());
}

#[tokio::test]
async fn test_receive_until_called_gets_on_by_an_item_while_calls_keep_coming() {
    // One call waits before each read begins and is still there when it ends. After the notes
    // the feed shows the app's own reply grants, which the reads pass one by one too: they come
    // to the feed's end with a call still waiting.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let calls = WaitingCalls::default();
    let notes: Vec<u64> = (0..5).map(|_| s.note(app.app_id())).collect();
    for (n, note) in notes.iter().enumerate() {
        let _waiting = calls.add();
        let report = app.receive_until_called(&calls).await.unwrap();
        assert_eq!(received(&report.events), [*note], "{:?}", report.events);
        assert!(report.more, "read {n}: the grants are left");
    }
    let _waiting = calls.add();
    let mut reads = 0;
    loop {
        reads += 1;
        assert!(reads <= notes.len(), "a read got no further");
        let report = app.receive_until_called(&calls).await.unwrap();
        assert!(received(&report.events).is_empty(), "{:?}", report.events);
        if !report.more {
            break;
        }
    }
    assert_eq!(handed(&s), notes);
}

#[tokio::test]
async fn test_receive_until_called_reads_on_when_no_call_waits_any_more() {
    // Two calls waited: the count is over only once both are gone. After that, and for a host
    // that never counts one, the read goes to the feed's end.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let calls = WaitingCalls::default();
    let notes: Vec<u64> = (0..6).map(|_| s.note(app.app_id())).collect();
    let (one, other) = (calls.add(), calls.clone().add());
    drop(one);
    let report = app.receive_until_called(&calls).await.unwrap();
    assert_eq!(received(&report.events), notes[..1]);
    assert!(report.more);
    drop(other);
    let report = app.receive_until_called(&calls).await.unwrap();
    assert_eq!(received(&report.events), notes[1..]);
    assert!(!report.more);

    let later: Vec<u64> = (0..4).map(|_| s.note(app.app_id())).collect();
    let never = WaitingCalls::default();
    let report = app.receive_until_called(&never).await.unwrap();
    assert_eq!(received(&report.events), later);
    assert!(!report.more);
}

#[tokio::test]
async fn test_receive_and_the_calls_of_a_user_are_not_cut_short() {
    // A call waits all the time. A read made with `receive`, as inside a user's call, reads to
    // the feed's end, and a flush sends every message.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let calls = WaitingCalls::default();
    let notes: Vec<u64> = (0..4).map(|_| s.note(app.app_id())).collect();
    let _waiting = calls.add();
    let early = app.receive_until_called(&calls).await.unwrap();
    assert_eq!(received(&early.events), notes[..1]);
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), notes[1..]);
    assert!(!report.more);

    let mut queued = BTreeSet::new();
    for n in 0..3 {
        let mut body = Map::new();
        body.insert("text".into(), json!(format!("answer {n}")));
        let message = OutgoingMessage::new(s.w.bob.public(), "sample.note", body);
        queued.insert(app.queue(message).await.unwrap());
    }
    let flushed = app.flush_outbox().await.unwrap();
    assert_eq!(BTreeSet::from_iter(flushed.done), queued);
}

#[tokio::test]
async fn test_receive_until_called_goes_on_after_a_crash() {
    // The app is gone after a read that ended early, and with it everything in memory: the
    // next one goes on from the store. Once with a message held before it, whose sender
    // couldn't be asked, so the cursor stays behind where the read got.
    for held in [false, true] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let mut app = s.join_on("wallet", Arc::clone(&store)).await;
        app.receive_known(None).await.unwrap();
        let me = app.app_id();
        let taps = Taps::over(&s);
        let start = app.cursor();
        let stranger = held.then(|| Sender::new(&s.w, "carol").note(&s.w, me));
        let notes: Vec<u64> = (0..7).map(|_| s.note(me)).collect();
        taps.tap_at_write(2);
        let first = app.receive_until_called(&taps.calls).await.unwrap();
        assert_eq!(received(&first.events), notes[..2], "{:?}", first.events);
        assert!(first.more);
        assert_eq!(app.cursor() == start, held);
        drop(app);
        taps.served();

        let env =
            s.w.signer
                .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
        let mut app = App::load(env, s.protocol.clone(), World::config(), me)
            .await
            .unwrap();
        let report = app.receive_until_called(&taps.calls).await.unwrap();
        assert_eq!(received(&report.events), notes[2..], "{:?}", report.events);
        assert!(!report.more);
        assert_eq!(handed(&s), notes);
        if let Some(stranger) = stranger {
            assert!(app.cursor().seq < stranger);
            assert_eq!(report.senders_awaited, 1);
        }
    }
}

#[tokio::test]
async fn test_receive_until_called_judges_a_sender_who_answers_between_two_reads() {
    // A call waits at every read. The sender of the first message answers once the reads are
    // past it: they go on to the feed's end, the host's next wait is then over at once, and the
    // message is judged after the others, once.
    let s = Setup::new(false);
    let mut app = joined(&s).await;
    let calls = WaitingCalls::default();
    let _waiting = calls.add();
    let carol = Sender::new(&s.w, "carol");
    let strange = carol.note(&s.w, app.app_id());
    let notes: Vec<u64> = (0..4).map(|_| s.note(app.app_id())).collect();
    let first = app.receive_until_called(&calls).await.unwrap();
    assert!(received(&first.events).is_empty() && first.more);
    let second = app.receive_until_called(&calls).await.unwrap();
    assert_eq!(received(&second.events), notes[..1]);
    drive(&mut app).await;
    let mut reads = 0;
    loop {
        reads += 1;
        assert!(reads < 20, "the reads never end");
        let report = app.receive_until_called(&calls).await.unwrap();
        if !report.more && app.feed_wait(1).wait().await != Woken::Ready {
            break;
        }
    }
    assert_eq!(handed(&s), [&notes[..], &[strange]].concat());
    assert!(app.cursor().seq >= notes[3]);
}
