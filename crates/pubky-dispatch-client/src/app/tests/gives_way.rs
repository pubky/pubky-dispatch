//! A batch whose first try gives way to a call that waits for the app
//! ([`OpBatch::gives_way_to`]): what an ended try leaves, and which requests are never ended.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use pubky_dispatch_core::ops::OpKind;

use super::feed_wait::{Setup, note_to};
use super::protocol_reads::raise_epoch;
use super::shared_flows::{items, value};
use super::*;
use crate::app::health::ServiceHealth;
use crate::app::{
    AppError, ClaimOp, KeptBatchesLeft, OpBatch, RecordTarget, Refusal, WaitingCall, WaitingCalls,
};
use crate::client::Submitted;
use crate::error::TransportError;
use crate::testing::DISPATCH_ORIGIN as ORIGIN;
use crate::transport::{BoxFuture, FirstSend, Request, Response, Transport};

/// How often a held request looks whether it may go on. Past that it ends as a transport ends
/// one, so a request that should have been ended before shows as [`TransportError::Timeout`].
const LOOKS: usize = 5_000;

/// The app's own Dispatch, which holds the next request of a chosen kind.
struct Holding {
    inner: Arc<dyn Transport>,
    /// A part of the path and query of the request to hold.
    next: Mutex<Option<&'static str>>,
    /// Whether the Dispatch takes a held request at once, and only its answer is held.
    arrives: AtomicBool,
    held: AtomicBool,
    go_on: AtomicBool,
}

impl Holding {
    fn of(s: &Setup) -> Arc<Self> {
        let holding = Arc::new(Self {
            inner: s.w.dispatch.transport(),
            next: Mutex::default(),
            arrives: AtomicBool::default(),
            held: AtomicBool::default(),
            go_on: AtomicBool::default(),
        });
        s.router
            .add(ORIGIN, Arc::clone(&holding) as Arc<dyn Transport>);
        holding
    }

    fn hold(&self, path: &'static str) {
        *self.next.lock().unwrap() = Some(path);
        self.held.store(false, Ordering::SeqCst);
        self.go_on.store(false, Ordering::SeqCst);
    }

    fn holds(&self, request: &Request) -> bool {
        let mut next = self.next.lock().unwrap();
        next.take_if(|path| request.path_and_query.contains(*path))
            .is_some()
    }

    async fn wait(&self) -> Result<(), TransportError> {
        self.held.store(true, Ordering::SeqCst);
        for _ in 0..LOOKS {
            if self.go_on.load(Ordering::SeqCst) {
                return Ok(());
            }
            tokio::task::yield_now().await;
        }
        Err(TransportError::Timeout)
    }

    /// Submit `batch`, and have a call wait in `calls` from when a request is held. With
    /// `go_on` that request is answered a while after.
    async fn submit(
        &self,
        app: &mut App,
        batch: OpBatch,
        calls: &WaitingCalls,
        go_on: bool,
    ) -> Result<Submitted, AppError> {
        let call = async {
            for _ in 0..LOOKS {
                if self.held.load(Ordering::SeqCst) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(self.held.load(Ordering::SeqCst), "no such request was sent");
            let waiting: WaitingCall = calls.add();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            // Gone again before the held request goes on: only that one could give way.
            let waiting = (!go_on).then_some(waiting);
            self.go_on.store(go_on, Ordering::SeqCst);
            waiting
        };
        let (told, _waiting) = futures_util::future::join(app.submit_batch(batch), call).await;
        told
    }
}

impl Transport for Holding {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            if !self.holds(&request) {
                return self.inner.send(request).await;
            }
            if self.arrives.load(Ordering::SeqCst) {
                let answer = self.inner.send(request).await;
                self.wait().await?;
                return answer;
            }
            self.wait().await?;
            self.inner.send(request).await
        })
    }

    fn send_before<'a>(
        &'a self,
        request: Request,
        first: &'a FirstSend,
    ) -> BoxFuture<'a, Result<Response, TransportError>> {
        Box::pin(async move {
            if self.holds(&request) {
                self.wait().await?;
            }
            self.inner.send_before(request, first).await
        })
    }
}

fn target(name: &str) -> RecordTarget {
    RecordTarget::new(items(), name.as_bytes())
}

/// A write of the user's to the record `name`, with a note to bob about it, which may wait.
/// Returns the note's `msg_id` and the batch.
async fn user_write(s: &Setup, app: &mut App, name: &str) -> (String, OpBatch) {
    s.w.clock.advance_ms(1);
    let entry = app
        .record_op(&target(name), Some(&value(&[name])), vec![])
        .await
        .unwrap();
    let note = app.sign_message(note_to(s.w.bob.public(), name)).unwrap();
    let msg_id = note.msg_id().to_owned();
    (msg_id, OpBatch::new().entry(entry).queue(note).may_wait())
}

/// The records the Dispatch wrote, in order.
fn written(s: &Setup) -> Vec<[u8; 32]> {
    let applied = s.w.dispatch.applied();
    let keys = applied.iter().filter_map(|op| match &op.body().kind {
        OpKind::RecordPut(put) => Some(put.key),
        _ => None,
    });
    keys.collect()
}

fn gave_way(told: &Result<Submitted, AppError>) -> bool {
    told.as_ref().is_err_and(|error| {
        error.kept_batch().is_some() && error.unkept() == &AppError::from(TransportError::GaveWay)
    })
}

async fn send_all(app: &mut App) {
    assert_eq!(
        app.send_kept_batches().await.unwrap(),
        KeptBatchesLeft::Nothing
    );
    app.flush_outbox().await.unwrap();
    app.receive(None).await.unwrap();
    app.flush_outbox().await.unwrap();
}

/// Two writes while the Dispatch doesn't answer: the first gives way, the second is saved
/// behind it and sends nothing. Both go once and in order in an app opened again, whether or
/// not the first had arrived.
#[tokio::test]
async fn test_first_try_gives_way_and_both_writes_go_once_after_a_restart() {
    for arrives in [false, true] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let mut app = s
            .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let before = written(&s).len();
        let holding = Holding::of(&s);
        holding.arrives.store(arrives, Ordering::SeqCst);
        holding.hold("/ops");
        let calls = WaitingCalls::default();
        let (first, batch) = user_write(&s, &mut app, "n1").await;
        let batch = batch.gives_way_to(&calls);
        let told = holding.submit(&mut app, batch, &calls, false).await;
        assert!(gave_way(&told), "{told:?}");
        // It may have arrived, so it stays one that does.
        assert!(app.kept_in_order().await.unwrap()[0].1.kept_ms.is_some());
        assert_eq!(written(&s).len(), before + usize::from(arrives));

        let requests = s.router.log().len();
        let (second, batch) = user_write(&s, &mut app, "n2").await;
        let error = app
            .submit_batch(batch.gives_way_to(&calls))
            .await
            .unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
        assert!(
            matches!(
                error.unkept(),
                AppError::Refused(Refusal::KeptBatchesAhead(_))
            ),
            "{error:?}"
        );
        assert_eq!(s.router.log().len(), requests, "saved, and nothing sent");

        let keys = ["n1", "n2"].map(|name| app.record_key(&target(name)).unwrap());
        let id = app.app_id();
        drop(app);
        let env =
            s.w.signer
                .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
        let mut app = App::load(env, s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        send_all(&mut app).await;
        assert_eq!(written(&s)[before..], keys, "arrives: {arrives}");
        assert_eq!(s.peer.received(), [first, second], "arrives: {arrives}");
    }
}

/// Each request before the batch's own gives way too, and leaves a batch never sent: the read
/// of the own directory after a load, and that of a service time after a long rest.
#[tokio::test]
async fn test_reads_before_the_first_send_give_way_and_leave_it_unsent() {
    for path in ["/directory", "limit=0"] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let mut app = s
            .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let before = written(&s).len();
        if path == "/directory" {
            let id = app.app_id();
            drop(app);
            let env =
                s.w.signer
                    .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
            app = App::load(env, s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
        }
        s.w.clock
            .advance_ms(crate::app::provider::RECENT_SERVICE_TIME_MS + 1);
        let holding = Holding::of(&s);
        holding.hold(path);
        let calls = WaitingCalls::default();
        let (note, batch) = user_write(&s, &mut app, "n1").await;
        let batch = batch.gives_way_to(&calls);
        let told = holding.submit(&mut app, batch, &calls, false).await;
        assert!(gave_way(&told), "{path}: {told:?}");
        assert!(app.kept_in_order().await.unwrap()[0].1.kept_ms.is_none());
        assert_eq!(written(&s).len(), before, "{path}");
        send_all(&mut app).await;
        assert_eq!(written(&s).len(), before + 1, "{path}");
        assert_eq!(s.peer.received(), [note], "{path}");
    }
}

/// A try the app ended itself tells nothing of the service, and no request after it gives way,
/// whoever still waits.
#[tokio::test]
async fn test_try_that_gave_way_counts_as_no_outage_and_ends_nothing_else() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let holding = Holding::of(&s);
    holding.hold("/ops");
    let calls = WaitingCalls::default();
    let (_, batch) = user_write(&s, &mut app, "n1").await;
    let batch = batch.gives_way_to(&calls);
    let told = holding.submit(&mut app, batch, &calls, false).await;
    assert!(gave_way(&told), "{told:?}");
    assert_eq!(app.state.health, ServiceHealth::default());
    let _waiting = calls.add();
    send_all(&mut app).await;
    assert!(app.kept_batches().await.unwrap().is_empty());
}

/// What isn't a write that may wait runs to its answer whoever waits: one that doesn't say it
/// gives way, one that may not wait, an own `attempt`, and one with a deadline for its first
/// send, the reads before it included.
#[tokio::test]
async fn test_other_batches_run_to_their_answer_while_a_call_waits() {
    for (case, path) in [
        ("says nothing", "/ops"),
        ("may not wait", "/ops"),
        ("an attempt", "/ops"),
        ("a deadline", "/ops"),
        ("a deadline", "limit=0"),
    ] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        // So that the guarded send reads a service time first.
        s.w.clock
            .advance_ms(crate::app::provider::RECENT_SERVICE_TIME_MS + 1);
        let holding = Holding::of(&s);
        holding.hold(path);
        let calls = WaitingCalls::default();
        let (_, user) = user_write(&s, &mut app, "n1").await;
        let deny = || OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] });
        let batch = match case {
            "says nothing" => user,
            "may not wait" => deny().gives_way_to(&calls),
            "an attempt" => OpBatch::new()
                .op(ClaimOp::attempt([7; 32], 0, [8; 16], 3_600, None).kind())
                .may_wait()
                .gives_way_to(&calls),
            _ => user
                .first_send_before(s.w.clock.now_ms() + 60_000)
                .gives_way_to(&calls),
        };
        let told = holding.submit(&mut app, batch, &calls, true).await;
        assert!(told.is_ok(), "{case}, {path}: {told:?}");
        assert!(app.kept_batches().await.unwrap().is_empty(), "{case}");
    }
}

/// After `409 stale_epoch` nothing of the write is saved until it is sealed again: the reads in
/// between don't give way, or the write would be lost.
#[tokio::test]
async fn test_reads_that_seal_a_batch_again_do_not_give_way() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let calls = WaitingCalls::default();
    let (note, batch) = user_write(&s, &mut app, "n1").await;
    raise_epoch(&s.w, &app);
    let holding = Holding::of(&s);
    holding.hold("/keys");
    let batch = batch.gives_way_to(&calls);
    let told = holding.submit(&mut app, batch, &calls, true).await;
    assert!(told.is_ok(), "{told:?}");
    assert_eq!(app.data_epoch(), 2);
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received(), [note]);
}

/// With no call waiting, a batch that gives way sends what one that doesn't sends.
#[tokio::test]
async fn test_batch_that_gives_way_sends_the_same_requests_when_no_call_waits() {
    let mut logs = Vec::new();
    for gives_way in [false, true] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let from = s.router.log().len();
        for name in ["n1", "n2"] {
            let (_, mut batch) = user_write(&s, &mut app, name).await;
            if gives_way {
                batch = batch.gives_way_to(&WaitingCalls::default());
            }
            app.submit_batch(batch).await.unwrap();
        }
        logs.push(s.router.log().split_off(from));
    }
    assert_eq!(logs[0], logs[1]);
}
