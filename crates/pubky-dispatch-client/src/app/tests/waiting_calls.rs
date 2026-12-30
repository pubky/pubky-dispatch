//! A read that ends early because a call waits for the app: the read stops after the item in
//! hand, the next one goes on there, and nothing is handled twice or left out.

use std::collections::BTreeSet;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};

use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::DAY_MS;
use pubky_dispatch_core::scopes::Permission;
use serde_json::{Map, json};

use super::feed_wait::{Setup, received};
use super::peers::{Sender, drive};
use super::shared_flows::{items, list_renewal, value};
use super::*;
use crate::app::{
    AppEvent, OpBatch, OutgoingMessage, RecordTarget, WaitingCall, WaitingCalls, Woken,
};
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
pub(super) async fn joined(s: &Setup) -> App {
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    app
}

/// The reply grants the Dispatch applied: one for each of bob's notes handled.
pub(super) fn grants(s: &Setup) -> usize {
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
pub(super) fn handed(s: &Setup) -> Vec<u64> {
    let received = s.protocol.sample.received.lock().unwrap();
    received.iter().map(|(seq, ..)| *seq).collect()
}

pub(super) fn feeds(s: &Setup, from: usize) -> Vec<String> {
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
    // The page the first read got had them all: the feed is asked only for what came since.
    let asked = feeds(&s, from);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].contains(&format!("{}&", notes[11])), "{asked:?}");
    assert_eq!(handed(&s), notes);
    assert_eq!(grants(&s) - before, notes.len());
}

#[tokio::test]
async fn test_receive_until_called_gets_on_by_an_item_while_calls_keep_coming() {
    // One call waits before each read begins and is still there when it ends. After the notes
    // the feed shows the app's own reply grants, which the reads pass one by one too: they come
    // to the feed's end with a call still waiting, once a last read asked for more.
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
        assert!(reads <= notes.len() + 1, "a read got no further");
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

/// An app with one scope more than [`joined`]'s, whose rotation is due once a day has passed.
async fn joined_with_a_scope_to_lose(s: &Setup) -> App {
    let app = AppSpec::new(&["sample-a", "sample-c"]).with_permissions(&Permission::ALL);
    let request = s.w.signer.approve(&app_keys("wallet"), &app).unwrap();
    let env = s.w.signer.env_with(
        Arc::new(MemoryStore::new()),
        Arc::clone(&s.router) as Arc<dyn Transport>,
    );
    let mut app = App::join(env, s.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    s.note(app.app_id());
    app.receive_and_look_up(None).await.unwrap();
    s.w.clock.advance_ms(DAY_MS);
    app
}

/// The signer renews the app's certificate without the scope to lose, in the feed after
/// everything sent so far.
fn reduce(s: &Setup, app: &App) -> [u8; 32] {
    let left = AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL);
    let renewed = issue_cert(&s.w.alice, &app_keys("wallet"), &left, s.w.clock.now_ms()).unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: app.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.next_doc(|body| list_renewal(body, app.cert(), &renewed, None));
    renewed.hash()
}

fn rotated(events: &[AppEvent]) -> Vec<u64> {
    let keys = events.iter().filter_map(|event| match event {
        AppEvent::Rotated { n } => Some(*n),
        _ => None,
    });
    keys.collect()
}

#[tokio::test]
async fn test_receive_cut_short_puts_no_receive_key_before_an_unread_reduction() {
    // The rotation is due, and behind the messages the feed holds the app's certificate with a
    // scope less: until the app's record carries it, the Dispatch refuses a new key (Dispatch
    // wire 6.2). A read that a call or its time limit cuts before that puts none, and the read
    // that gets there does.
    for by_a_call in [true, false] {
        let s = Setup::new(false);
        let mut app = joined_with_a_scope_to_lose(&s).await;
        for _ in 0..2 {
            s.note(app.app_id());
        }
        let renewed = reduce(&s, &app);
        let calls = WaitingCalls::default();
        let waiting = by_a_call.then(|| calls.add());
        let budget = app.config.call_budget_ms;
        if !by_a_call {
            app.config.page_size = 1;
            app.config.call_budget_ms = 0;
        }

        let cut = app.receive_until_called(&calls).await.unwrap();
        assert!(cut.more, "{:?}", cut.events);
        assert_ne!(app.cert().hash(), renewed);
        assert_eq!(app.receive_key_numbers(), [0]);

        drop(waiting);
        app.config.call_budget_ms = budget;
        let read = app.receive_until_called(&calls).await.unwrap();
        assert!(!read.more, "{:?}", read.events);
        assert_eq!(app.cert().hash(), renewed);
        assert_eq!(rotated(&read.events), [1]);
    }
}

#[tokio::test]
async fn test_receive_until_called_rotates_at_the_feeds_end_while_calls_keep_coming() {
    // A call waits at every read: the due rotation goes with the one that gets to the feed's
    // end, once, and not before.
    let s = Setup::new(false);
    let mut app = joined_with_a_scope_to_lose(&s).await;
    for _ in 0..3 {
        s.note(app.app_id());
    }
    let calls = WaitingCalls::default();
    let _waiting = calls.add();
    let mut reads = 0;
    loop {
        reads += 1;
        assert!(reads < 20, "the reads never end");
        let report = app.receive_until_called(&calls).await.unwrap();
        if !report.more {
            assert_eq!(rotated(&report.events), [1]);
            break;
        }
        assert!(rotated(&report.events).is_empty(), "{:?}", report.events);
    }
    assert!(reads > 1);
}

#[tokio::test]
async fn test_receive_takes_a_reduction_and_rotates_though_more_is_left() {
    // The read that takes the certificate with a scope less rotates at once, though a call cuts
    // it before the items behind: senders have no key of the app's until then (Dispatch spec
    // 3.6).
    let s = Setup::new(false);
    let mut phone = s.join("phone").await;
    let mut app = joined_with_a_scope_to_lose(&s).await;
    let renewed = reduce(&s, &app);
    for n in 0..4u8 {
        let grant = OpKind::AllowPut {
            pubky: [n + 10; 32],
            reason: PeerReason::Reply,
        };
        phone.submit_batch(OpBatch::new().op(grant)).await.unwrap();
    }
    let calls = WaitingCalls::default();
    let _waiting = calls.add();
    let mut reads = 0;
    let report = loop {
        reads += 1;
        assert!(reads < 20, "the certificate is never taken");
        let report = app.receive_until_called(&calls).await.unwrap();
        if app.cert().hash() == renewed {
            break report;
        }
    };
    assert!(report.more, "{:?}", report.events);
    assert_eq!(rotated(&report.events), [1]);
}

/// A call that comes wakes whoever has the app and waits for one.
#[test]
fn test_call_that_comes_wakes_the_one_that_waits_for_it() {
    struct Woke(AtomicBool);
    impl Wake for Woke {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let calls = WaitingCalls::default();
    let woke = Arc::new(Woke(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woke));
    let mut cx = Context::from_waker(&waker);
    let mut called = pin!(calls.called());
    assert!(called.as_mut().poll(&mut cx).is_pending());
    assert!(!woke.0.load(Ordering::SeqCst));
    let _waiting = calls.add();
    assert!(woke.0.load(Ordering::SeqCst));
    assert!(called.as_mut().poll(&mut cx).is_ready());
}
