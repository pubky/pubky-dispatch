//! What gives way to a call that waits for the app: a batch's first try
//! ([`OpBatch::gives_way_to`]), and the reads of a call that hasn't written yet
//! ([`App::reads_give_way_to`]). What an ended request leaves, and which are never ended.

use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::future::{Either, select};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{AppRecord, AppRecordBody};

use super::feed_wait::{Setup, note_to};
use super::moves::{self, NEXT};
use super::own_record::{delivers, list_renewal};
use super::protocol_reads::raise_epoch;
use super::shared_flows::{ids, items, phone_with_an_earlier_cert_view, value};
use super::*;
use crate::app::health::ServiceHealth;
use crate::app::provider::ProviderStatus;
use crate::app::{
    AppError, ClaimOp, Delivery, KeptBatchesLeft, OpBatch, RecordTarget, RecoveryStep, Refusal,
    WaitingCall, WaitingCalls, Woken,
};
use crate::client::Submitted;
use crate::error::TransportError;
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault, Router};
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
        Self::over(&s.w, &s.router)
    }

    fn over(w: &World, router: &Router) -> Arc<Self> {
        let holding = Self::before(w.dispatch.transport());
        router.add(ORIGIN, Arc::clone(&holding) as Arc<dyn Transport>);
        holding
    }

    fn before(inner: Arc<dyn Transport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            next: Mutex::default(),
            arrives: AtomicBool::default(),
            held: AtomicBool::default(),
            go_on: AtomicBool::default(),
        })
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

    /// Ends once a request is held.
    async fn holds_one(&self) {
        for _ in 0..LOOKS {
            if self.held.load(Ordering::SeqCst) {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("no such request was sent");
    }

    /// Submit `batch` as in [`Self::while_a_call_waits`].
    async fn submit(
        &self,
        app: &mut App,
        batch: OpBatch,
        calls: &WaitingCalls,
        go_on: bool,
    ) -> Result<Submitted, AppError> {
        self.while_a_call_waits(app.submit_batch(batch), calls, go_on)
            .await
    }

    /// Do `work`, and have a call wait in `calls` from when a request is held. With `go_on`
    /// that request is answered a while after.
    async fn while_a_call_waits<T>(
        &self,
        work: impl Future<Output = T>,
        calls: &WaitingCalls,
        go_on: bool,
    ) -> T {
        let call = async {
            self.holds_one().await;
            let waiting: WaitingCall = calls.add();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            // Gone again before the held request goes on: only that one could give way.
            let waiting = (!go_on).then_some(waiting);
            self.go_on.store(go_on, Ordering::SeqCst);
            waiting
        };
        let (told, _waiting) = futures_util::future::join(work, call).await;
        told
    }
}

impl Transport for Holding {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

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

/// The app's own Dispatch, with whose answer to a request of a chosen kind a call comes.
struct Calling {
    inner: Arc<dyn Transport>,
    path: &'static str,
    calls: WaitingCalls,
    waiting: Mutex<Option<WaitingCall>>,
}

impl Transport for Calling {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let calls = request.path_and_query.contains(self.path);
            let answer = self.inner.send(request).await;
            if calls {
                *self.waiting.lock().unwrap() = Some(self.calls.add());
            }
            answer
        })
    }

    fn send_before<'a>(
        &'a self,
        request: Request,
        first: &'a FirstSend,
    ) -> BoxFuture<'a, Result<Response, TransportError>> {
        self.inner.send_before(request, first)
    }
}

/// For a call that waits already the batch isn't sent, and stays one never sent: when the call
/// came before the batch was saved, and when it came with the answer to a read before the send,
/// which is taken. With the batch's own answer it ends nothing.
#[tokio::test]
async fn test_call_that_waits_already_keeps_the_next_request_from_being_sent() {
    for comes_with in ["", "limit=0", "/ops"] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        // So that the batch reads a service time first.
        s.w.clock
            .advance_ms(crate::app::provider::RECENT_SERVICE_TIME_MS + 1);
        let before = written(&s).len();
        let (note, batch) = user_write(&s, &mut app, "n1").await;
        let calls = WaitingCalls::default();
        let calling = Arc::new(Calling {
            inner: s.w.dispatch.transport(),
            path: comes_with,
            calls: calls.clone(),
            waiting: Mutex::default(),
        });
        s.router
            .add(ORIGIN, Arc::clone(&calling) as Arc<dyn Transport>);
        let waits = comes_with.is_empty().then(|| calls.add());
        let from = s.router.log().len();
        let told = app.submit_batch(batch.gives_way_to(&calls)).await;
        let sent = s.router.log().split_off(from);
        let posted = sent.iter().any(|request| request.contains("/ops"));
        if comes_with == "/ops" {
            assert!(told.is_ok(), "{told:?}");
            assert!(posted);
        } else {
            assert!(gave_way(&told), "{comes_with}: {told:?}");
            assert_eq!(sent.is_empty(), comes_with.is_empty(), "{sent:?}");
            assert!(!posted, "{sent:?}");
            let kept = app.kept_in_order().await.unwrap();
            assert!(kept[0].1.kept_ms.is_none(), "{comes_with}");
            assert!(!app.service_time_dirty, "the time it read is kept");
        }
        drop(waits);
        send_all(&mut app).await;
        assert_eq!(written(&s).len(), before + 1, "{comes_with}");
        assert_eq!(s.peer.received(), [note], "{comes_with}");
    }
}

/// A try the app ended itself tells nothing of the service, and no request after it gives way:
/// the next one runs to its answer while a call waits, also when the first call was dropped in
/// the middle of its try.
#[tokio::test]
async fn test_try_that_gave_way_counts_as_no_outage_and_ends_nothing_else() {
    for dropped in [false, true] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let holding = Holding::of(&s);
        holding.hold("/ops");
        let calls = WaitingCalls::default();
        let (_, batch) = user_write(&s, &mut app, "n1").await;
        let batch = batch.gives_way_to(&calls);
        if dropped {
            let submitted = pin!(app.submit_batch(batch));
            let held = pin!(holding.holds_one());
            let ended = select(submitted, held).await;
            assert!(matches!(ended, Either::Right(_)));
        } else {
            let told = holding.submit(&mut app, batch, &calls, false).await;
            assert!(gave_way(&told), "{told:?}");
            assert_eq!(app.state.health, ServiceHealth::default());
        }
        holding.hold("/ops");
        let left = holding
            .while_a_call_waits(app.send_kept_batches(), &calls, true)
            .await;
        assert_eq!(left.unwrap(), KeptBatchesLeft::Nothing, "{dropped}");
    }
}

/// Once the Dispatch answered the batch, what taking the answer needs doesn't give way: the
/// phone's write meets one it can only take after a read of the directory.
#[tokio::test]
async fn test_read_that_takes_the_answer_does_not_give_way() {
    let (w, router, mut phone, target, key) = phone_with_an_earlier_cert_view().await;
    let entry = phone
        .record_op(&target, Some(&value(&["mine"])), vec![])
        .await
        .unwrap();
    let holding = Holding::over(&w, &router);
    holding.hold("/directory");
    let calls = WaitingCalls::default();
    let batch = OpBatch::new().entry(entry).may_wait().gives_way_to(&calls);
    let told = holding.submit(&mut phone, batch, &calls, true).await;
    assert_eq!(told.unwrap_err().code(), Some(ErrorCode::Conflict));
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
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

fn read_gave_way<T>(told: Result<T, AppError>) -> bool {
    told.is_err_and(|error| error == AppError::from(TransportError::GaveWay))
}

/// A read under way ends for a call that waits, none is begun while one still does, and once none
/// does the next read gets its answer. All that tells nothing of the service.
#[tokio::test]
async fn test_read_gives_way_and_none_is_begun_while_a_call_waits() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let _reads = app.reads_give_way_to(&calls);
    holding.hold("/feed");
    let read = holding
        .while_a_call_waits(app.receive(None), &calls, false)
        .await;
    assert!(read_gave_way(read));
    assert_eq!(app.state.health, ServiceHealth::default());

    let waiting = calls.add();
    let requests = s.router.log().len();
    assert!(read_gave_way(app.receive(None).await));
    assert_eq!(s.router.log().len(), requests, "nothing is asked");
    drop(waiting);
    app.receive(None).await.unwrap();
}

/// A call that waits ends the read of a claim after the own `identity.json` read beside it had
/// come. The app takes the document, the call says that it gave way, and no outage is noted.
#[tokio::test]
async fn test_claim_read_that_gave_way_keeps_the_identity_that_came() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut body = app.own_identity().body().clone();
    body.version += 1;
    let newer = IdentityDoc::sign(&s.w.alice, body).unwrap();
    s.w.homeserver.publish(&newer).unwrap();
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let _reads = app.reads_give_way_to(&calls);
    holding.hold("/claims/");
    let read = holding
        .while_a_call_waits(app.read_claim_and_identity(&moves::CLAIM), &calls, false)
        .await;
    assert!(read_gave_way(read));
    assert_eq!(app.own_identity().version(), newer.version());
    assert_eq!(app.state.health, ServiceHealth::default());
}

/// Once what [`App::reads_give_way_to`] returned is dropped, a read runs to its answer whoever
/// waits. The wait for the feed does so all along: it doesn't hold the app.
#[tokio::test]
async fn test_other_reads_run_to_their_answer_while_a_call_waits() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let reads = app.reads_give_way_to(&calls);
    let wait = app.feed_wait(1);
    holding.hold("/feed");
    let woken = holding.while_a_call_waits(wait.wait(), &calls, true).await;
    assert_eq!(woken, Woken::Quiet);

    drop(reads);
    holding.hold("/feed");
    let read = holding
        .while_a_call_waits(app.receive(None), &calls, true)
        .await;
    read.unwrap();
}

/// A new batch and any other write run to their answer though the reads give way.
#[tokio::test]
async fn test_writes_run_to_their_answer_while_the_reads_give_way() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let _reads = app.reads_give_way_to(&calls);
    let (_, batch) = user_write(&s, &mut app, "n1").await;
    holding.hold("/ops");
    let told = holding.submit(&mut app, batch, &calls, true).await;
    assert!(told.is_ok(), "{told:?}");
    holding.hold("/ops");
    let told = holding
        .while_a_call_waits(app.deny(&[9; 32]), &calls, true)
        .await;
    assert!(told.is_ok(), "{told:?}");
}

/// The batches of earlier calls that a read sends again before the feed give way too. They stay
/// in their order, the same bytes, and each is applied once, whether or not a try of the first
/// one had arrived.
#[tokio::test]
async fn test_kept_batch_sent_again_gives_way_to_a_call_and_goes_once_in_its_place() {
    for (first_arrives, again_arrives) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let case = format!("{first_arrives} {again_arrives}");
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let before = written(&s).len();
        let holding = Holding::of(&s);
        let calls = WaitingCalls::default();
        holding.arrives.store(first_arrives, Ordering::SeqCst);
        holding.hold("/ops");
        let (first, batch) = user_write(&s, &mut app, "n1").await;
        let batch = batch.gives_way_to(&calls);
        let told = holding.submit(&mut app, batch, &calls, false).await;
        assert!(gave_way(&told), "{case}: {told:?}");
        let (second, batch) = user_write(&s, &mut app, "n2").await;
        app.submit_batch(batch).await.unwrap_err();
        let kept = app.kept_in_order().await.unwrap();
        assert_eq!(kept.len(), 2, "{case}");

        holding.arrives.store(again_arrives, Ordering::SeqCst);
        holding.hold("/ops");
        let reads = app.reads_give_way_to(&calls);
        let read = holding
            .while_a_call_waits(app.receive(None), &calls, false)
            .await;
        assert!(read_gave_way(read), "{case}");
        assert_eq!(app.state.health, ServiceHealth::default(), "{case}");
        let bytes = |kept: Vec<([u8; 16], crate::app::batch::PendingBatch)>| {
            let kept = kept.into_iter().map(|(id, batch)| (id, batch.body));
            kept.collect::<Vec<_>>()
        };
        let still = app.kept_in_order().await.unwrap();
        assert_eq!(bytes(still), bytes(kept), "{case}");
        let arrived = usize::from(first_arrives || again_arrives);
        assert_eq!(written(&s).len(), before + arrived, "{case}");

        drop(reads);
        send_all(&mut app).await;
        let keys = ["n1", "n2"].map(|name| app.record_key(&target(name)).unwrap());
        assert_eq!(written(&s)[before..], keys, "{case}");
        assert_eq!(s.peer.received(), [first, second], "{case}");
    }
}

/// The kept batches a call sends that has begun to write run to their answer.
#[tokio::test]
async fn test_kept_batch_sent_again_runs_to_its_answer_once_no_read_gives_way() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    holding.hold("/ops");
    let (_, batch) = user_write(&s, &mut app, "n1").await;
    let batch = batch.gives_way_to(&calls);
    let told = holding.submit(&mut app, batch, &calls, false).await;
    assert!(gave_way(&told), "{told:?}");
    drop(app.reads_give_way_to(&calls));
    holding.hold("/ops");
    let left = holding
        .while_a_call_waits(app.send_kept_batches(), &calls, true)
        .await;
    assert_eq!(left.unwrap(), KeptBatchesLeft::Nothing);
}

/// The reads still give way after the app presents another certificate or loads its state anew,
/// as either can happen in the middle of a call.
#[tokio::test]
async fn test_reads_go_on_giving_way_with_another_client() {
    for reloads in [false, true] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let holding = Holding::of(&s);
        let calls = WaitingCalls::default();
        let _reads = app.reads_give_way_to(&calls);
        if reloads {
            app.reload = true;
        } else {
            app.rebuild_client().unwrap();
        }
        holding.hold("/feed");
        let read = holding
            .while_a_call_waits(app.receive(None), &calls, false)
            .await;
        assert!(read_gave_way(read), "{reloads}");
    }
}

/// Save a batch whose first try never leaves the app: with a deadline for its first send, with an
/// own `attempt`, or with neither.
async fn kept_unsent(s: &Setup, app: &mut App, what: &str) {
    let (_, user) = user_write(s, app, what).await;
    let (batch, path) = match what {
        "a deadline" => {
            let before = s.w.clock.now_ms() + 60_000;
            (user.first_send_before(before), "limit=0")
        }
        "an attempt" => {
            let attempt = ClaimOp::attempt([7; 32], 0, [8; 16], 3_600, None);
            (OpBatch::new().op(attempt.kind()), "/ops")
        }
        _ => (user, "/ops"),
    };
    let (path, after) = (path.into(), 0);
    s.w.dispatch.fail_next(Fault::Unreachable { path, after });
    let error = app.submit_batch(batch).await.unwrap_err();
    assert!(error.kept_batch().is_some(), "{what}: {error:?}");
    let kept = app.kept_in_order().await.unwrap();
    assert!(kept[0].1.kept_ms.is_none(), "{what}: never sent");
}

/// A kept batch with a deadline for its first send, or with an own `attempt`, runs to its answer
/// also when a read sends it again, the reading of the time included: cut short, it would stand
/// as one that may have arrived. The read goes on giving way after it.
#[tokio::test]
async fn test_kept_first_send_and_attempt_run_to_their_answer_in_a_read() {
    for (what, path) in [
        ("a deadline", "limit=0"),
        ("a deadline", "/ops"),
        ("an attempt", "/ops"),
    ] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        kept_unsent(&s, &mut app, what).await;
        let before = s.w.dispatch.applied().len();
        let holding = Holding::of(&s);
        let calls = WaitingCalls::default();
        let _reads = app.reads_give_way_to(&calls);
        holding.hold(path);
        let read = holding
            .while_a_call_waits(app.receive(None), &calls, true)
            .await;
        let kept = app.kept_in_order().await.unwrap();
        let stamped = kept.first().map(|(_, batch)| batch.kept_ms.is_some());
        let sent = s.w.dispatch.applied().len() - before;
        assert_eq!((stamped, sent), (None, 1), "{what}, {path}: {read:?}");
        read.unwrap();

        holding.hold("/feed");
        let read = holding
            .while_a_call_waits(app.receive(None), &calls, false)
            .await;
        assert!(read_gave_way(read), "{what}, {path}");
        // Past the deadline nothing is left that a later write would wait for.
        s.w.clock.advance_ms(60_001);
        let (_, batch) = user_write(&s, &mut app, "later").await;
        app.submit_batch(batch).await.unwrap();
    }
}

/// So does the first send of a new one while the reads give way.
#[tokio::test]
async fn test_time_read_of_a_new_first_send_does_not_give_way_as_a_read() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, batch) = user_write(&s, &mut app, "n1").await;
    let batch = batch.first_send_before(s.w.clock.now_ms() + 60_000);
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let _reads = app.reads_give_way_to(&calls);
    holding.hold("limit=0");
    let told = holding.submit(&mut app, batch, &calls, true).await;
    assert!(told.is_ok(), "{told:?}");
}

/// While a call waits, a read begins to send no kept batch, whatever is in it and whether or not
/// one try of it left: each stays as it is, and goes with the next read.
#[tokio::test]
async fn test_kept_batch_is_not_begun_in_a_read_while_a_call_waits() {
    for (what, tried) in [
        ("a deadline", false),
        ("a deadline", true),
        ("an attempt", false),
        ("an attempt", true),
        ("neither", false),
        ("neither", true),
    ] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        kept_unsent(&s, &mut app, what).await;
        // Its transport carries a first send with a deadline.
        Holding::of(&s);
        if tried {
            let path = "/ops".into();
            s.w.dispatch.fail_next(Fault::LoseAnswer { path });
            app.receive(None).await.unwrap();
        }
        let before = app.kept_in_order().await.unwrap()[0].1.kept_ms;
        assert_eq!(before.is_some(), tried, "{what}");
        let calls = WaitingCalls::default();
        let _reads = app.reads_give_way_to(&calls);
        let waiting = calls.add();
        let requests = s.router.log().len();
        // As a call that knows the service's time already sends them, and as one that begins.
        assert!(read_gave_way(app.resume_batches().await), "{what}, {tried}");
        assert!(read_gave_way(app.receive(None).await), "{what}, {tried}");
        let sent = s.router.log().len() - requests;
        assert_eq!(sent, 0, "{what}, {tried}: nothing is sent");
        let kept = app.kept_in_order().await.unwrap();
        assert_eq!(kept[0].1.kept_ms, before, "{what}, {tried}");
        drop(waiting);
        app.receive(None).await.unwrap();
        let kept = app.kept_in_order().await.unwrap();
        assert!(kept.is_empty(), "{what}, {tried}");
    }
}

/// A batch its call decides anew at the next try isn't kept when it never left, also when the
/// request before it was ended.
#[tokio::test]
async fn test_unsent_batch_of_a_request_that_gave_way_is_forgotten() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    kept_unsent(&s, &mut app, "neither").await;
    let ended = AppError::Kept {
        batch_id: app.kept_in_order().await.unwrap()[0].0,
        error: Box::new(TransportError::GaveWay.into()),
    };
    let told = app.forget_unapplied(ended).await.unwrap();
    assert_eq!(told, AppError::from(TransportError::GaveWay));
    assert!(app.kept_in_order().await.unwrap().is_empty());
}

/// An ended read of a record is no answer about it, so the copy the app holds isn't given for one.
/// A look at the feed for a push gives way like any other read.
#[tokio::test]
async fn test_ended_read_gives_no_kept_copy_and_no_preview() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, batch) = user_write(&s, &mut app, "n1").await;
    app.submit_batch(batch).await.unwrap();
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let _reads = app.reads_give_way_to(&calls);
    holding.hold("/records/");
    let of = target("n1");
    let read = holding
        .while_a_call_waits(app.read_record_fresh(&of), &calls, false)
        .await;
    assert!(read_gave_way(read));
    holding.hold("/feed");
    let read = holding.while_a_call_waits(app.peek(), &calls, false).await;
    assert!(read_gave_way(read));
}

/// A flush whose own requests ended tells it, and takes the app's Dispatch for no silent one: the
/// next flush sends the message.
#[tokio::test]
async fn test_flush_that_gave_way_leaves_the_message_to_the_next_one() {
    for path in ["/ops", "/directory"] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let mut app = s
            .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let msg_id = app.queue(note_to(s.w.bob.public(), "hello")).await.unwrap();
        if path == "/ops" {
            kept_unsent(&s, &mut app, "neither").await;
        } else {
            let id = app.app_id();
            drop(app);
            let env =
                s.w.signer
                    .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
            app = App::load(env, s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
        }
        let holding = Holding::of(&s);
        let calls = WaitingCalls::default();
        let reads = app.reads_give_way_to(&calls);
        holding.hold(path);
        let flushed = holding
            .while_a_call_waits(app.flush_outbox(), &calls, false)
            .await;
        assert!(read_gave_way(flushed), "{path}");
        let queued = app.delivery(&msg_id).await.unwrap().unwrap();
        assert!(
            matches!(queued, Delivery::Queued { tries: 0, .. }),
            "{path}: {queued:?}"
        );
        drop(reads);
        app.flush_outbox().await.unwrap();
        assert!(s.peer.received().contains(&msg_id), "{path}");
    }
}

/// A look at the directory for a renewal the own `identity.json` lists isn't paced as a failed one
/// if it ended for a call: the next read takes the renewal.
#[tokio::test]
async fn test_look_for_a_renewal_that_gave_way_is_made_by_the_next_read() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let old = app.cert().clone();
    s.w.clock.advance_ms(1_000);
    let now = s.w.clock.now_ms();
    let renewed = cert_for(&s.w.alice, &app_keys("wallet"), now, &["sample-a"]);
    list_renewal(&s.w, app.app_id(), &old, &renewed);
    let record = AppRecordBody::new(&renewed, app.protocols.accepts(&renewed), now);
    let record = AppRecord::sign(&app_keys("wallet"), record).unwrap();
    delivers(&s.w, &record);
    app.refresh_identity().await.unwrap();
    assert_eq!(app.cert().hash(), old.hash());
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let reads = app.reads_give_way_to(&calls);
    holding.hold("/directory");
    let read = holding
        .while_a_call_waits(app.receive(None), &calls, false)
        .await;
    assert!(read_gave_way(read));
    drop(reads);
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
}

/// Nor is a read of the directory for the certificate of a write's writer: the next read of the
/// record takes the write.
#[tokio::test]
async fn test_writer_lookup_that_gave_way_is_made_by_the_next_read() {
    let (w, router, mut phone, target, key) = phone_with_an_earlier_cert_view().await;
    let holding = Holding::over(&w, &router);
    let calls = WaitingCalls::default();
    let reads = phone.reads_give_way_to(&calls);
    holding.hold("/directory");
    let read = holding
        .while_a_call_waits(phone.read_record_fresh(&target), &calls, false)
        .await;
    assert!(read_gave_way(read));
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    drop(reads);
    phone.read_record_fresh(&target).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
}

/// A check for a move that ended says nothing of the move, and asks the Homeserver for nothing
/// on account of the service.
#[tokio::test]
async fn test_ended_check_for_a_move_gives_no_status() {
    let w = World::new();
    let router = moves::Router::of(&w);
    let (mut app, freeze, _, _) = moves::waiting_for_the_move(&w, &router).await;
    w.dispatch.unfreeze(&freeze).unwrap();
    let holding = Holding::before(w.dispatch.transport());
    router.add_transport(ORIGIN, Arc::clone(&holding) as Arc<dyn Transport>);
    let calls = WaitingCalls::default();
    let reads = app.reads_give_way_to(&calls);
    holding.hold("limit=0");
    let looks = || w.homeserver.identity_reads(&w.alice.public());
    let before = looks();
    let followed = holding
        .while_a_call_waits(app.follow_provider(), &calls, false)
        .await;
    assert_eq!(followed, Err(AppError::from(TransportError::GaveWay)));
    // The one before the service is asked.
    assert_eq!(looks(), before + 1);
    drop(reads);
    let followed = app.follow_provider().await.unwrap();
    assert_eq!(followed, ProviderStatus::MoveCancelled);
}

/// The same for a service that asked for its recovery: the notice held is no answer of now.
#[tokio::test]
async fn test_ended_check_of_a_recovery_notice_gives_no_status() {
    use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let notice = RecoveryNotice {
        generation: 1,
        reason: NoticeReason::Behind,
        permanent: false,
    };
    s.w.dispatch.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    assert!(app.receive(None).await.unwrap().stopped);
    let holding = Holding::of(&s);
    let calls = WaitingCalls::default();
    let reads = app.reads_give_way_to(&calls);
    holding.hold("limit=0");
    let followed = holding
        .while_a_call_waits(app.follow_provider(), &calls, false)
        .await;
    assert_eq!(followed, Err(AppError::from(TransportError::GaveWay)));
    assert!(app.recovery_required().is_some());
    drop(reads);
    let followed = app.follow_provider().await.unwrap();
    assert_eq!(followed, ProviderStatus::Current);
}

/// A provider loss isn't dated without the document that opens the new sequence only because the
/// read for it ended: the step runs again and dates it by the recovery record.
#[tokio::test]
async fn test_loss_is_not_dated_by_a_read_that_gave_way() {
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let (lost, serving) = moves::lost_then_key_changes(Arc::clone(&store), 1).await;
    let declared = lost.next.lock().recovery_declared_at.unwrap();
    lost.w.clock.advance_ms(3_600_000);
    let mut app = moves::load_loss(&lost, store).await.unwrap();
    app.refresh_identity().await.unwrap();
    let holding = Holding::before(serving.transport());
    lost.router
        .add_transport(NEXT, Arc::clone(&holding) as Arc<dyn Transport>);
    let calls = WaitingCalls::default();
    let reads = app.reads_give_way_to(&calls);
    holding.hold(":1&limit=1");
    let read = holding
        .while_a_call_waits(app.receive(None), &calls, false)
        .await;
    assert!(read_gave_way(read));
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.step, RecoveryStep::Register);
    drop(reads);
    app.receive(None).await.unwrap();
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.loss.declared_at_ms, declared);
}
