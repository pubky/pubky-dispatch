//! Waiting for the feed with a handle that doesn't hold the app (Dispatch wire 7.4.4): what it
//! wakes with, the position and the wait it sends, a Dispatch that refuses every wait, the
//! held read across a recovery in place, dropping it at each await, and a host that writes
//! and sends while it waits. Then the read's per-call budgets, which keep a read short: the
//! kept batches it sends again and the pages of an owed listing.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{OpKind, Position};
use pubky_dispatch_core::records::{
    Freeze, FreezeBody, Inbox, ReceiveKeyBody, ReceiveKeyRecord, RemovedApp,
};
use pubky_dispatch_core::scopes::Permission;
use serde_json::{Map, json};

use super::held_reads::Recording;
use super::shared_flows::{ItemsProtocol, items, value};
use super::*;
use crate::app::{
    AppError, AppEvent, FeedWait, KEPT_RESENDS_PER_READ, LISTING_PAGES_PER_READ, LeaveMode,
    LeaveReport, MAX_PAUSE_MS, MAX_WAIT_SECONDS, MIN_PAUSE_MS, OpBatch, OutgoingMessage,
    RecordTarget, UPKEEP_READ_MS, WaitPace, Woken,
};
use crate::error::TransportError;
use crate::testing::DISPATCH_ORIGIN as ORIGIN;
use crate::testing::{Fault, PeerDispatch, Router};
use crate::transport::{BoxFuture, Request, Response, Transport};

/// What the gate does with the feed reads it passes.
#[derive(Clone, Copy, Default)]
struct Mode {
    /// Every feed read with `wait` is answered `503 unavailable` under a key the app
    /// doesn't know.
    refuse_waits: bool,
    /// Every feed read fails to connect.
    feeds_down: bool,
    /// Deliver a completed, verified-by-the-client-later wait after an overlapping call.
    hold_wait_answer: bool,
    /// Every request waits here, before it reaches the Dispatch.
    paused: bool,
}

/// The Dispatch's transport, recording the query of each feed read with `wait`.
struct Gate {
    inner: Arc<dyn Transport>,
    mode: Mutex<Mode>,
    waits: Mutex<Vec<String>>,
    waiting_answer: std::sync::atomic::AtomicBool,
}

impl Gate {
    fn over(inner: Arc<dyn Transport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            mode: Mutex::new(Mode::default()),
            waits: Mutex::new(Vec::new()),
            waiting_answer: false.into(),
        })
    }

    fn mode(&self) -> Mode {
        *self.mode.lock().unwrap()
    }

    fn set(&self, change: impl FnOnce(&mut Mode)) {
        change(&mut self.mode.lock().unwrap());
    }

    /// The queries of the feed reads with `wait`, in order.
    fn waits(&self) -> Vec<String> {
        self.waits.lock().unwrap().clone()
    }

    /// The `name` parameter of the last feed read with `wait`.
    fn last(&self, name: &str) -> String {
        let waits = self.waits();
        let query = waits.last().expect("a wait was sent");
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .expect("the parameter is in the query")
            .to_owned()
    }
}

impl Transport for Gate {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let query = request
                .path_and_query
                .split_once("/feed?")
                .map(|(_, query)| query.to_owned());
            let waits = query.as_ref().is_some_and(|q| q.contains("wait="));
            if waits && let Some(query) = query.clone() {
                self.waits.lock().unwrap().push(query);
            }
            while self.mode().paused {
                tokio::task::yield_now().await;
            }
            let mode = self.mode();
            if waits && mode.refuse_waits {
                return Ok(Recording::forged(&request));
            }
            if query.is_some() && mode.feeds_down {
                return Err(TransportError::Connect("the Dispatch is down".into()));
            }
            let answer = self.inner.send(request).await;
            if waits && self.mode().hold_wait_answer {
                self.waiting_answer
                    .store(true, std::sync::atomic::Ordering::Release);
                while self.mode().hold_wait_answer {
                    tokio::task::yield_now().await;
                }
            }
            answer
        })
    }
}

/// Alice's account behind a gate, bob's Dispatch for sending, and the items protocol.
pub(super) struct Setup {
    pub(super) w: World,
    peer: Arc<PeerDispatch>,
    shop: [u8; 16],
    gate: Arc<Gate>,
    pub(super) router: Arc<Router>,
    protocol: Arc<ItemsProtocol>,
}

impl Setup {
    /// With `holding`, the Dispatch holds a waiting read as the service does; otherwise it
    /// answers one at once.
    pub(super) fn new(holding: bool) -> Self {
        let w = World::new();
        let peer = PeerDispatch::new(
            identity("bob"),
            PEER_ORIGIN,
            Arc::clone(&w.clock),
            Arc::clone(&w.homeserver),
        );
        let shop = peer
            .add_app(
                "shop",
                &AppSpec::new(&["sample-a"]),
                &["sample.note"],
                false,
            )
            .unwrap();
        let inner = if holding {
            w.dispatch.holding_transport()
        } else {
            w.dispatch.transport()
        };
        let gate = Gate::over(inner);
        let router = Arc::new(Router::new());
        router.add(ORIGIN, Arc::clone(&gate) as Arc<dyn Transport>);
        router.add(PEER_ORIGIN, peer.transport());
        Self {
            w,
            peer,
            shop,
            gate,
            router,
            protocol: Arc::new(ItemsProtocol::default()),
        }
    }

    async fn join_on(&self, name: &str, store: Arc<dyn StateStore>) -> App {
        let app = AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL);
        let request = self.w.signer.approve(&app_keys(name), &app).unwrap();
        let env = self
            .w
            .signer
            .env_with(store, Arc::clone(&self.router) as Arc<dyn Transport>);
        let mut app = App::join(env, self.protocol.clone(), World::config(), request)
            .await
            .unwrap();
        self.settle(&mut app).await;
        app
    }

    /// Read the feed to its end and send the deferred cursor move.
    async fn settle(&self, app: &mut App) {
        app.receive_and_look_up(None).await.unwrap();
        self.w.clock.advance_ms(3_000);
        app.receive_and_look_up(None).await.unwrap();
        assert!(app.state.cursor.deferred_since_ms.is_none());
    }

    async fn join(&self, name: &str) -> App {
        self.join_on(name, Arc::new(MemoryStore::new())).await
    }

    /// A note from bob's shop to `to`.
    fn note(&self, to: [u8; 16]) -> u64 {
        self.peer
            .send_to(
                &self.w.dispatch,
                self.shop,
                "sample.note",
                json!({ "text": "hello" }),
                &[to],
            )
            .unwrap()
            .0
    }

    /// A notice from alice's other app `phone` to `to`: an entry that applies nothing, so
    /// its cursor move is deferred.
    fn notice(&self, phone: &App, to: [u8; 16]) -> u64 {
        self.w
            .dispatch
            .send(
                &self.w.alice,
                &app_keys("phone"),
                phone.cert(),
                "sample.notice",
                json!({ "text": "hi" }),
                &[to],
            )
            .unwrap()
            .0
    }
}

pub(super) fn received(events: &[AppEvent]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|e| match e {
            AppEvent::MessageReceived { seq, .. } => Some(*seq),
            _ => None,
        })
        .collect()
}

/// Poll `wait` once, as a host's select does before another branch wins.
pub(super) fn poll_once(wait: &mut std::pin::Pin<Box<impl Future<Output = Woken>>>) -> Poll<Woken> {
    wait.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

/// Wait until the Dispatch holds `reads` reads.
async fn held(w: &World, reads: usize) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while w.dispatch.held_reads() < reads {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the reads are held");
}

/// The app's keys in the store, with their values, and its state in memory.
fn snapshot(app: &App, store: &MemoryStore) -> (Vec<crate::store::KeyValue>, String) {
    let stored = store.scan(&app.ns, b"", None, u32::MAX).unwrap();
    (stored, format!("{:?}", app.state))
}

#[tokio::test]
async fn test_feed_wait_is_ready_quiet_or_read_now() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    // Nothing on the feed: quiet.
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    // An entry: ready, and the read takes it.
    let note = s.note(app.app_id());
    assert_eq!(app.feed_wait(25).wait().await, Woken::Ready);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(received(&report.events), vec![note]);
    s.settle(&mut app).await;
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    // A refusal, an answer that doesn't verify, a Dispatch that can't be reached: read now.
    s.gate.set(|mode| mode.refuse_waits = true);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    s.gate.set(|mode| {
        mode.refuse_waits = false;
        mode.feeds_down = true;
    });
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    s.gate.set(|mode| mode.feeds_down = false);
    // A certificate that expired since: the Dispatch's `403 cert_expired`.
    s.w.clock
        .set_ms(app.cert().expires_at().saturating_add(1_000));
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
}

fn feed_recovery_notice(permanent: bool) -> Fault {
    use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
    Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        current: RecoveryNotice {
            generation: 1,
            reason: NoticeReason::Behind,
            permanent,
        }
        .to_current(),
    }
}

#[tokio::test]
async fn test_service_recovery_notice_orders_concurrent_waits_by_the_original_request() {
    for older_notice in [true, false] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        s.gate.set(|mode| mode.hold_wait_answer = true);
        if older_notice {
            s.w.dispatch.fail_next(feed_recovery_notice(false));
        }
        let waiting = tokio::spawn(app.feed_wait(1).wait());
        tokio::time::timeout(Duration::from_secs(10), async {
            while !s
                .gate
                .waiting_answer
                .load(std::sync::atomic::Ordering::Acquire)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        s.w.dispatch.fail_next(feed_recovery_notice(!older_notice));
        assert!(app.receive(None).await.unwrap().stopped);
        if older_notice {
            assert!(!app.recovery_required().unwrap().permanent);
            app.follow_provider().await.unwrap();
            assert!(app.recovery_required().is_none());
        }
        s.gate.set(|mode| mode.hold_wait_answer = false);
        let _ = waiting.await.unwrap();
        if older_notice {
            assert!(app.recovery_required().is_none());
            assert!(app.may_attempt(false).is_ok());
        } else {
            assert!(app.recovery_required().unwrap().permanent);
            assert_eq!(
                app.may_attempt(true),
                Err(crate::app::Refusal::RecoveryRequired { generation: 1 })
            );
            assert!(app.state.alarm.is_none());
            assert!(matches!(
                app.follow_provider().await,
                Err(AppError::Alarm(crate::app::Alarm::Rollback { .. }))
            ));
        }
    }
}

#[tokio::test]
async fn test_feed_wait_rollback_stops_signing_before_and_after_receive() {
    use crate::app::{Alarm, Refusal};

    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    // Take the handle before the notice, while the app can still start a wait.
    let later = app.feed_wait(1);
    s.w.dispatch.fail_next(feed_recovery_notice(true));
    assert_eq!(app.feed_wait(1).wait().await, Woken::ReadNow);
    assert!(app.recovery_required().unwrap().permanent);
    app.sign_protocol("sample/v1/grant", &[b"x"]).unwrap();
    app.sign_message(note_to_bob(&s, "hello")).unwrap();

    assert_eq!(later.wait().await, Woken::Quiet);
    assert_eq!(app.may_attempt(false), Err(Refusal::Stopped));
    assert_eq!(app.alarm(), None);
    let assert_stopped = |app: &App| {
        assert_eq!(
            app.sign_protocol("sample/v1/grant", &[b"y"]),
            Err(AppError::Refused(Refusal::Stopped))
        );
        assert_eq!(
            app.sign_message(note_to_bob(&s, "later")),
            Err(AppError::Refused(Refusal::Stopped))
        );
    };
    assert_stopped(&app);
    assert!(matches!(
        app.receive(None).await,
        Err(AppError::Alarm(Alarm::Rollback { .. }))
    ));
    assert!(matches!(app.alarm(), Some(Alarm::Rollback { .. })));
    assert_stopped(&app);

    assert!(app.client.own_reads.as_ref().unwrap().rollback());
    assert_eq!(app.client.own_reads.as_ref().unwrap().first(), None);
    app.backup_layered().await.unwrap();
    let pending = app.pending_duty_events().await.unwrap();
    let recovery_id = pending
        .iter()
        .find_map(|p| match p.event {
            AppEvent::RecoveryRequired { id, .. } => Some(id),
            _ => None,
        })
        .unwrap();
    assert!(
        app.unacknowledged_events()
            .await
            .unwrap()
            .iter()
            .any(|event| event.id() == Some(recovery_id))
    );
    app.ack_events(recovery_id).await.unwrap();
    assert!(app.pending_duty_events().await.unwrap().is_empty());
    let held = app.alarm().cloned().unwrap();
    assert_eq!(app.raise_rollback("sample", "later").await.unwrap(), held);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadLater);
    assert_eq!(
        app.receive(None).await.unwrap_err(),
        AppError::Refused(Refusal::Stopped)
    );

    // A fresh client has the stored alarm but no pending read decisions.
    let env = app.env.clone();
    let id = app.app_id();
    drop(app);
    let mut loaded = App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert!(matches!(loaded.alarm(), Some(Alarm::Rollback { .. })));
    assert_stopped(&loaded);
    assert_eq!(loaded.may_attempt(false), Err(Refusal::Stopped));
    assert_eq!(loaded.may_attempt(true), Err(Refusal::Stopped));
    assert_eq!(
        loaded
            .submit_batch(reply_grant([47; 32]))
            .await
            .unwrap_err(),
        AppError::Refused(Refusal::Stopped)
    );
}

#[tokio::test]
async fn test_feed_wait_rollback_failed_commit_keeps_decision_until_persisted() {
    use crate::app::state::key;
    use crate::app::{Alarm, Refusal};
    use crate::client::own::Decision;
    use crate::store::{Fault as StoreFault, FaultStore};

    let s = Setup::new(false);
    let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let mut app = s.join_on("wallet", store.clone()).await;
    s.w.dispatch.fail_next(feed_recovery_notice(true));
    assert!(app.receive(None).await.unwrap().stopped);
    let id = app.app_id();
    drop(app);

    let fault = Arc::new(FaultStore::new(store, StoreFault::FailBefore(1)));
    let env = s.w.signer.env_with(fault.clone(), s.router.clone());
    let mut app = App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(fault.commits(), 0);
    assert_eq!(app.feed_wait(1).wait().await, Woken::ReadNow);
    assert_eq!(
        app.client.own_reads.as_ref().unwrap().first(),
        Some(Decision::Rollback)
    );
    assert!(app.client.own_reads.as_ref().unwrap().rollback());

    assert!(matches!(
        app.receive(None).await,
        Err(AppError::Alarm(Alarm::Rollback { .. }))
    ));
    assert_eq!(fault.commits(), 1);
    assert_eq!(app.reader().get::<Alarm>(key::ALARM).await.unwrap(), None);
    assert_eq!(
        app.client.own_reads.as_ref().unwrap().first(),
        Some(Decision::Rollback)
    );
    assert!(app.client.own_reads.as_ref().unwrap().rollback());
    assert!(matches!(
        app.sign_protocol("sample/v1/grant", &[b"y"]),
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert!(matches!(
        app.sign_message(note_to_bob(&s, "later")),
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert_eq!(app.may_attempt(false), Err(Refusal::Stopped));
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);

    assert_eq!(
        app.receive(None).await.unwrap_err(),
        AppError::Refused(Refusal::Stopped)
    );
    assert_eq!(fault.commits(), 2);
    assert!(matches!(
        app.reader().get::<Alarm>(key::ALARM).await.unwrap(),
        Some(Alarm::Rollback { .. })
    ));
    assert_eq!(app.client.own_reads.as_ref().unwrap().first(), None);
    assert!(app.client.own_reads.as_ref().unwrap().rollback());
    assert_eq!(
        app.sign_protocol("sample/v1/grant", &[b"z"]),
        Err(AppError::Refused(Refusal::Stopped))
    );
    assert_eq!(
        app.sign_message(note_to_bob(&s, "after")),
        Err(AppError::Refused(Refusal::Stopped))
    );
    app.backup_layered().await.unwrap();
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadLater);
}

#[tokio::test]
async fn test_service_recovery_notice_allows_delivery_to_an_existing_peer() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, first) = app.send(note_to_bob(&s, "hello")).await.unwrap();
    assert!(matches!(first, crate::app::Delivery::Accepted { .. }));
    s.w.dispatch.lose_mark();
    assert!(app.receive(None).await.unwrap().stopped);
    let notice = app.recovery_required().unwrap();
    let (id, delivered) = app.send(note_to_bob(&s, "follow-up")).await.unwrap();
    assert!(matches!(delivered, crate::app::Delivery::Accepted { .. }));
    assert!(s.peer.received().contains(&id));
    assert_eq!(app.recovery_required(), Some(notice));
}

#[tokio::test]
async fn test_feed_wait_never_retries_a_refused_wait() {
    // A Dispatch that refuses every wait costs one receive per wait: the handle sends one
    // read and wakes, whatever the answer, and the host's read then succeeds.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    for (refuse, down) in [(true, false), (false, true)] {
        s.gate.set(|mode| {
            mode.refuse_waits = refuse;
            mode.feeds_down = down;
        });
        let before = s.gate.waits().len();
        for round in 1..=5 {
            assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
            assert_eq!(s.gate.waits().len(), before + round, "one read a wait");
            s.gate.set(|mode| mode.feeds_down = false);
            app.receive(None).await.unwrap();
            s.gate.set(|mode| mode.feeds_down = down);
        }
        s.gate.set(|mode| mode.feeds_down = false);
    }
}

#[tokio::test]
async fn test_feed_wait_caps_and_cuts_its_wait_as_the_read_does() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let phone = s.join("phone").await;
    s.settle(&mut app).await;
    // At most 25 seconds, and at least one.
    assert_eq!(app.feed_wait(60).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("wait"), "25");
    assert_eq!(app.feed_wait(0).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("wait"), "1");
    assert_eq!(app.feed_wait(7).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("wait"), "7");
    // A notice applies nothing: its cursor move is deferred, for 2 seconds.
    s.notice(&phone, app.app_id());
    app.receive(None).await.unwrap();
    assert!(app.state.cursor.deferred_since_ms.is_some());
    // The wait ends when the move falls due, as the read's long poll does, and an empty
    // answer then is a read: the read sends the move.
    s.w.clock.advance_ms(500);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    assert_eq!(s.gate.last("wait"), "2");
    app.receive(Some(25)).await.unwrap();
    assert_eq!(s.gate.last("wait"), "2");
    s.w.clock.advance_ms(2_000);
    app.receive(None).await.unwrap();
    assert!(app.state.cursor.deferred_since_ms.is_none());
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("wait"), "25");
}

#[tokio::test]
async fn test_feed_wait_taken_before_a_read_wakes_to_nothing_new() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let early = app.feed_wait(25);
    let note = s.note(app.app_id());
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(received(&report.events), vec![note]);
    // The early handle waits from before the entry: it wakes, and the read finds nothing.
    assert_eq!(early.wait().await, Woken::Ready);
    let report = app.receive_known(None).await.unwrap();
    assert!(received(&report.events).is_empty(), "{:?}", report.events);
    // A handle taken now waits past it.
    s.settle(&mut app).await;
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("after"), app.cursor().to_string());
}

#[tokio::test]
async fn test_feed_wait_goes_past_an_entry_the_cursor_stays_before() {
    // An entry whose sender can't be checked is held, the cursor before it: a wait from the
    // cursor would wake at once, and a host would read again and again. The handle waits
    // past it, and once the wait has passed a read tries the entry again.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.w.homeserver.set_down(true);
    let held = s.note(app.app_id());
    let report = app.receive_and_look_up(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Held { seq } if *seq == held))
    );
    assert!(app.cursor().seq < held);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    assert_eq!(s.gate.last("after"), format!("1:{held}"));
    // Once the sender can be checked, the read takes it, and the wait is quiet again.
    s.w.homeserver.set_down(false);
    let report = app.receive_and_look_up(None).await.unwrap();
    assert_eq!(received(&report.events), vec![held]);
    s.settle(&mut app).await;
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
}

#[tokio::test]
async fn test_feed_wait_after_a_failed_read_is_read_now_without_a_request() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.gate.set(|mode| mode.feeds_down = true);
    assert!(app.receive(None).await.is_err());
    s.gate.set(|mode| mode.feeds_down = false);
    // The state the next read loads again may be behind memory: only a read goes on.
    let sent = s.gate.waits().len();
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    assert_eq!(s.gate.waits().len(), sent);
    app.receive(None).await.unwrap();
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    assert_eq!(s.gate.waits().len(), sent + 1);
}

#[tokio::test]
async fn test_feed_wait_held_across_a_recovery_in_place_is_read_now() {
    // The held read is answered at the new generation, `403 not_current` with no head for
    // an app the fresh account holds no record of (Dispatch wire 7.4.4): the handle wakes
    // once, sends nothing more, and the host's read follows the recovery.
    let s = Setup::new(true);
    let mut app = s.join("wallet").await;
    let waiting = tokio::spawn(app.feed_wait(25).wait());
    held(&s.w, 1).await;
    let key = s.w.dispatch.service_key();
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = 2;
                body.inbox = Inbox::new(ORIGIN, key);
                body.recovery_from = Some(1);
            })
            .unwrap();
    let sent = s.gate.waits().len();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
    let woken = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the held read is answered")
        .unwrap();
    assert_eq!(woken, Woken::ReadNow);
    assert_eq!(s.gate.waits().len(), sent, "no read sent again");
    app.receive(None).await.unwrap();
    assert_eq!(app.cursor().generation, 2);
}

#[tokio::test]
async fn test_feed_wait_two_at_once_each_hold_a_read() {
    let s = Setup::new(true);
    let app = s.join("wallet").await;
    let first = tokio::spawn(app.feed_wait(25).wait());
    let second = tokio::spawn(app.feed_wait(25).wait());
    held(&s.w, 2).await;
    s.note(app.app_id());
    for waiting in [first, second] {
        let woken = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("woken")
            .unwrap();
        assert_eq!(woken, Woken::Ready);
    }
}

#[tokio::test]
async fn test_feed_wait_dropped_at_any_point_leaves_nothing_behind() {
    let s = Setup::new(true);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let before = snapshot(&app, &store);
    // Never polled.
    drop(app.feed_wait(25).wait());
    // Paused on the way, before the Dispatch saw it.
    s.gate.set(|mode| mode.paused = true);
    let mut wait = Box::pin(app.feed_wait(25).wait());
    assert!(poll_once(&mut wait).is_pending());
    assert_eq!(s.w.dispatch.held_reads(), 0);
    drop(wait);
    s.gate.set(|mode| mode.paused = false);
    // Held at the Dispatch.
    let mut wait = Box::pin(app.feed_wait(25).wait());
    assert!(poll_once(&mut wait).is_pending());
    assert_eq!(s.w.dispatch.held_reads(), 1);
    drop(wait);
    assert_eq!(s.w.dispatch.held_reads(), 0, "the read is held no more");
    assert_eq!(snapshot(&app, &store), before);
    // The app reads on as before.
    let note = s.note(app.app_id());
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(received(&report.events), vec![note]);
}

#[tokio::test]
async fn test_feed_wait_doesnt_hold_the_app_while_it_writes_and_sends() {
    // A host task waits through a handle while it writes a record and sends a message on
    // the same app: both finish while the read is held, and the record's write, on the
    // feed, wakes the wait.
    let s = Setup::new(true);
    let mut app = s.join("wallet").await;
    let waiting = tokio::spawn(app.feed_wait(25).wait());
    held(&s.w, 1).await;
    let mut body = Map::new();
    body.insert("text".into(), json!("done"));
    let host = async {
        let (_, delivery) = app
            .send(OutgoingMessage::new(s.w.bob.public(), "sample.note", body))
            .await
            .unwrap();
        assert!(matches!(delivery, crate::app::Delivery::Accepted { .. }));
        app.put_record(&RecordTarget::new(items(), b"n1"), &value(&["a"]), vec![])
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(10), host)
        .await
        .expect("the calls finish while the read is held");
    let woken = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("woken")
        .unwrap();
    assert_eq!(woken, Woken::Ready);
    app.receive(None).await.unwrap();
}

#[test]
fn test_feed_wait_is_send_and_static_and_shows_no_key() {
    fn assert_owned<T: Send + 'static>(_: &T) {}
    let w = World::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let app = runtime.block_on(w.join("wallet"));
    let wait: FeedWait = app.feed_wait(25);
    let shown = format!("{wait:?}");
    assert!(shown.starts_with("FeedWait"), "{shown}");
    assert!(!shown.contains(&pubky_dispatch_core::enc::b64(
        &app_keys("wallet").signing_public()
    )));
    assert!(!shown.to_lowercase().contains("cert"), "{shown}");
    assert_owned(&wait);
    assert_owned(&wait.wait());
}

// -------------------------------------------------------------------------------------
// Per-call budgets

/// A reply grant for `pubky`.
fn reply_grant(pubky: [u8; 32]) -> OpBatch {
    OpBatch::new().op(OpKind::AllowPut {
        pubky,
        reason: PeerReason::Reply,
    })
}

/// The peers of the `allow.put` operations the Dispatch applied, in order.
fn allow_puts(w: &World) -> Vec<[u8; 32]> {
    w.dispatch
        .applied()
        .iter()
        .filter_map(|op| match op.body().kind {
            OpKind::AllowPut { pubky, .. } => Some(pubky),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn test_receive_sends_kept_batches_again_oldest_first_within_its_budget() {
    // Six writes queued while the account was frozen are kept, each sent once and answered
    // `410 moved`. Once the move is called off, a read sends the four oldest and says more
    // are left; the next read sends the rest.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let next = SigningKey::from_bytes(&seed("service/alice/next"));
    let freeze = Freeze::sign(
        &s.w.alice,
        FreezeBody {
            identity: s.w.alice.public(),
            inbox: Inbox::new("https://next.example", next.verifying_key().to_bytes()),
            next_generation: 2,
            issued_at: s.w.clock.now_ms(),
            nonce: [2; 16],
        },
    )
    .unwrap();
    s.w.dispatch.freeze(&freeze).unwrap();
    let before = allow_puts(&s.w).len();
    for n in 0..6u8 {
        s.w.clock.advance_ms(1_000);
        let error = app
            .submit_batch(reply_grant([n + 10; 32]))
            .await
            .unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
    }
    assert_eq!(app.kept_batches().await.unwrap().len(), 6);
    s.w.dispatch.unfreeze(&freeze).unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    let oldest: Vec<[u8; 32]> = (10..14).map(|n| [n; 32]).collect();
    assert_eq!(allow_puts(&s.w)[before..], oldest[..KEPT_RESENDS_PER_READ]);
    assert_eq!(app.kept_batches().await.unwrap().len(), 2);
    let report = app.receive(None).await.unwrap();
    assert!(!report.more, "{:?}", report.events);
    let all: Vec<[u8; 32]> = (10..16).map(|n| [n; 32]).collect();
    assert_eq!(allow_puts(&s.w)[before..], all[..]);
    assert!(app.kept_batches().await.unwrap().is_empty());
}

/// The kept batches go to the own Dispatch alone, four a call: a message one of them queues
/// waits for a flush, and its recipient is asked for nothing before.
#[tokio::test]
async fn test_send_kept_batches_sends_no_message() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    let freeze = s.freeze();
    let granted = allow_puts(&s.w).len();
    let message = app.sign_message(note_to_bob(&s, "hello")).unwrap();
    let msg_id = message.msg_id().to_owned();
    let mut batch = reply_grant([10; 32]).queue(message);
    for n in 11..16u8 {
        s.w.clock.advance_ms(1_000);
        let error = app.submit_batch(batch).await.unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
        batch = reply_grant([n; 32]);
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    let (reads, requests) = (s.reads_of(&bob), s.router.log().len());
    for sent in [KEPT_RESENDS_PER_READ, 5] {
        app.send_kept_batches().await.unwrap();
        let all: Vec<[u8; 32]> = (10..15).map(|n| [n; 32]).collect();
        assert_eq!(allow_puts(&s.w)[granted..], all[..sent]);
        assert_eq!(app.kept_batches().await.unwrap().len(), 5 - sent);
    }
    assert_eq!(s.reads_of(&bob), reads);
    let asked = s.router.log().split_off(requests);
    assert!(
        !asked.iter().any(|line| line.contains(PEER_ORIGIN)),
        "{asked:?}"
    );
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(crate::app::Delivery::Queued { tries: 0, .. })
    ));
    app.flush_outbox().await.unwrap();
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(crate::app::Delivery::Accepted { .. })
    ));
}

/// A kept batch that can't be sent now stays kept and fails nothing, nor does a copy of another
/// message, which the call doesn't look at. A stopped app sends none.
#[tokio::test]
async fn test_send_kept_batches_keeps_one_that_gets_no_answer() {
    use crate::app::Refusal;
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let lost = s.lose_answers();
    app.submit_batch(reply_grant([10; 32])).await.unwrap_err();
    let mut tx = app.tx().unwrap();
    tx.put("sent/unread", &json!({})).unwrap();
    app.commit(tx).await.unwrap();
    app.send_kept_batches().await.unwrap();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    lost.found();
    app.raise_rollback("sample", "older copy").await.unwrap();
    let requests = s.router.log().len();
    assert_eq!(
        app.send_kept_batches().await.unwrap_err(),
        AppError::Refused(Refusal::Stopped)
    );
    assert_eq!(s.router.log().len(), requests);
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_receive_lists_within_its_page_budget_and_goes_on_at_the_next_read() {
    // A `missed` item owes a listing; with one record a page, ten records take ten pages.
    // The first read lists four after the item and stops there; the next lists four more
    // before the feed, and hands nothing over either; the third lists the last two and
    // only then takes the entry after the item.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    for n in 0..10 {
        let target = RecordTarget::new(items(), format!("n{n}").as_bytes());
        app.put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
    }
    s.settle(&mut app).await;
    s.w.dispatch.lock().max_page_bytes = 1;
    s.w.dispatch.push_missed(1, START, START);
    let note = s.note(app.app_id());
    let pages = || {
        s.router
            .log()
            .iter()
            .filter(|line| line.contains("/records?"))
            .count()
    };
    let before = pages();
    let budget = LISTING_PAGES_PER_READ as usize;
    for read in 1..=2 {
        let report = app.receive_known(None).await.unwrap();
        assert!(report.more, "read {read}");
        assert_eq!(pages() - before, read * budget, "read {read}");
        assert!(received(&report.events).is_empty(), "{:?}", report.events);
        assert!(app.listing_owed().await.unwrap());
    }
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.more);
    assert_eq!(pages() - before, 10, "the listing goes on, not again");
    assert!(!app.listing_owed().await.unwrap());
    assert_eq!(received(&report.events), vec![note]);
}

// -------------------------------------------------------------------------------------
// The host's loop

/// What the host's loop of the [`FeedWait`] docs did.
#[derive(Debug, Default)]
struct LoopRun {
    /// The reads and the waits it made, the steps it was given.
    steps: usize,
    /// The reads among them.
    reads: usize,
    /// The requests the app and its handles sent.
    requests: usize,
    /// The pauses [`WaitPace`] gave, in order.
    pauses: Vec<Duration>,
    /// The loop came to a wait the Dispatch holds, and waits there.
    held: bool,
}

/// The host's loop of the [`FeedWait`] docs, for `steps` reads and waits. Its pauses are
/// recorded, not slept, and no time passes: every wait that ends took no time, and one the
/// Dispatch holds ends the run, the loop waiting there.
async fn host_loop(s: &Setup, app: &mut App, steps: usize) -> LoopRun {
    let before = s.router.log().len();
    let mut pace = WaitPace::new();
    let mut run = LoopRun::default();
    'reads: while run.steps < steps {
        run.steps += 1;
        run.reads += 1;
        match app.receive_known(None).await {
            Ok(report) if report.more => continue,
            Ok(_) => {}
            Err(_) => {
                run.pauses.push(pace.after_failed_read());
                continue;
            }
        }
        while run.steps < steps {
            run.steps += 1;
            let wait = app.feed_wait(MAX_WAIT_SECONDS);
            let asked = wait.seconds();
            let Ok(woken) = tokio::time::timeout(Duration::from_millis(200), wait.wait()).await
            else {
                run.held = true;
                break 'reads;
            };
            if let Some(pause) = pace.after_wait(woken, asked, Duration::ZERO) {
                run.pauses.push(pause);
            }
            if woken != Woken::Quiet {
                break;
            }
        }
    }
    run.requests = s.router.log().len() - before;
    run
}

/// Every round of `run` paused, the pauses doubling to [`MAX_PAUSE_MS`]: the loop doesn't
/// spin, however many rounds it is given.
fn paced(run: &LoopRun, rounds: usize) {
    assert!(!run.held, "{run:?}");
    assert_eq!(run.pauses.len(), rounds, "{run:?}");
    assert_eq!(run.pauses[0], Duration::from_millis(MIN_PAUSE_MS));
    assert_eq!(
        run.pauses.last(),
        Some(&Duration::from_millis(MAX_PAUSE_MS)),
        "{run:?}"
    );
}

fn waits_for_key(report: &crate::app::ReceiveReport) -> bool {
    report
        .events
        .iter()
        .any(|e| matches!(e, AppEvent::ListingWaitsForKey))
}

/// The wallet with no scope key, and a `missed` item it has read past: its listing waits
/// for the key, and every read says so.
async fn listing_waiting_for_a_key(s: &Setup, store: &Arc<MemoryStore>) -> App {
    let mut app = s
        .join_on("wallet", Arc::clone(store) as Arc<dyn StateStore>)
        .await;
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    s.note(app.app_id());
    app.receive_known(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    let report = app.receive_known(None).await.unwrap();
    assert!(waits_for_key(&report), "{:?}", report.events);
    app
}

#[tokio::test]
async fn test_feed_wait_loop_waits_on_a_quiet_feed_with_no_pause() {
    let s = Setup::new(true);
    let mut app = s.join("wallet").await;
    let run = host_loop(&s, &mut app, 100).await;
    assert!(run.held, "{run:?}");
    assert!(run.pauses.is_empty(), "{run:?}");
    assert_eq!(run.reads, 1);
}

#[tokio::test]
async fn test_feed_wait_loop_on_a_removed_app_pauses_every_round_and_sends_nothing() {
    let s = Setup::new(true);
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadLater);
    let run = host_loop(&s, &mut app, 40).await;
    paced(&run, 20);
    assert_eq!(run.requests, 0, "{:?}", s.router.log());
}

#[tokio::test]
async fn test_feed_wait_loop_on_an_app_that_left_pauses_every_round_and_sends_nothing() {
    let s = Setup::new(true);
    let mut app = s.join("wallet").await;
    assert_eq!(
        app.leave(LeaveMode::TwoStep).await.unwrap(),
        LeaveReport::AwaitingRemoval
    );
    let before = s.router.log().len();
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadLater);
    assert_eq!(s.router.log().len(), before, "no wait is sent");
    // Every read is refused for good, with no request: each pauses.
    let run = host_loop(&s, &mut app, 20).await;
    paced(&run, 20);
    assert_eq!(run.requests, 0, "{:?}", s.router.log());
}

#[tokio::test]
async fn test_feed_wait_loop_awaiting_device_sync_pauses_every_round() {
    let s = Setup::new(true);
    let mut app = s.join("wallet").await;
    app.set_multi_device(true).await.unwrap();
    let foreign = ReceiveKey::from_secret(1, [44; 32]);
    let record = ReceiveKeyRecord::sign(
        &app_keys("wallet"),
        app.cert(),
        ReceiveKeyBody::new(app.cert(), &foreign),
    )
    .unwrap();
    s.w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::ReceiveKeyPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    assert!(app.receive(None).await.unwrap().stopped);
    let cursor = app.cursor();
    let waits = s.gate.waits().len();
    let run = host_loop(&s, &mut app, 40).await;
    paced(&run, 20);
    // No wait is sent, and each read stops where the last did.
    assert_eq!(s.gate.waits().len(), waits);
    assert_eq!(app.cursor(), cursor);
    assert!(run.requests <= 2 * run.reads, "{run:?}");
}

#[tokio::test]
async fn test_feed_wait_loop_with_a_listing_waiting_for_a_key_pauses_after_an_entry() {
    let s = Setup::new(true);
    let store = Arc::new(MemoryStore::new());
    let mut app = listing_waiting_for_a_key(&s, &store).await;
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadLater);
    // A new entry doesn't make the loop read again and again: no wait can show the key.
    s.note(app.app_id());
    let waits = s.gate.waits().len();
    let run = host_loop(&s, &mut app, 40).await;
    paced(&run, 20);
    assert_eq!(s.gate.waits().len(), waits);
    assert!(run.requests <= 2 * run.reads, "{run:?}");
}

#[tokio::test]
async fn test_feed_wait_loop_with_a_listing_waiting_for_a_key_pauses_after_a_restart() {
    let s = Setup::new(true);
    let store = Arc::new(MemoryStore::new());
    let app = listing_waiting_for_a_key(&s, &store).await;
    let id = app.app_id();
    drop(app);
    let env =
        s.w.signer
            .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
    let mut app = App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let waits = s.gate.waits().len();
    let run = host_loop(&s, &mut app, 40).await;
    paced(&run, 20);
    assert_eq!(s.gate.waits().len(), waits);
    assert!(run.requests <= 2 * run.reads, "{run:?}");
}

#[tokio::test]
async fn test_feed_wait_loop_pauses_when_the_dispatch_ends_every_wait_at_once() {
    // A Dispatch, or a proxy before it, that answers a wait at once with an empty page, and
    // one that refuses every wait: each wait ends sooner than it asked, and pauses.
    for refuse in [false, true] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        s.gate.set(|mode| mode.refuse_waits = refuse);
        let waits = s.gate.waits().len();
        let run = host_loop(&s, &mut app, 40).await;
        let sent = s.gate.waits().len() - waits;
        assert_eq!(run.pauses.len(), sent, "{run:?}");
        assert!(run.pauses.len() >= 20, "{run:?}");
        assert_eq!(
            run.pauses.last(),
            Some(&Duration::from_millis(MAX_PAUSE_MS)),
            "{run:?}"
        );
    }
}

#[tokio::test]
async fn test_feed_wait_reads_a_quiet_feed_once_the_upkeep_interval_has_passed() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.settle(&mut app).await;
    // A wait that ends before the interval is quiet; one that ends at it is a read.
    s.w.clock.advance_ms(UPKEEP_READ_MS - 25_000 - 1);
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    s.w.clock.advance_ms(1);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    app.receive(None).await.unwrap();
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    // An app loaded and not read since: a quiet wait is a read.
    let store = Arc::new(MemoryStore::new());
    let app = s
        .join_on("phone", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let id = app.app_id();
    drop(app);
    let env =
        s.w.signer
            .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
    let app = App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
}

#[tokio::test]
async fn test_feed_wait_asks_a_second_once_a_deferred_move_is_due() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let phone = s.join("phone").await;
    s.settle(&mut app).await;
    s.notice(&phone, app.app_id());
    app.receive(None).await.unwrap();
    assert!(app.state.cursor.deferred_since_ms.is_some());
    // Due, and not sent yet: the wait is one second, and a read.
    s.w.clock.advance_ms(5_000);
    let wait = app.feed_wait(25);
    assert_eq!(wait.seconds(), 1);
    assert_eq!(wait.wait().await, Woken::ReadNow);
    assert_eq!(s.gate.last("wait"), "1");
}

#[tokio::test]
async fn test_feed_wait_cut_to_exactly_its_seconds_is_a_read() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let phone = s.join("phone").await;
    s.settle(&mut app).await;
    s.notice(&phone, app.app_id());
    app.receive(None).await.unwrap();
    assert!(app.state.cursor.deferred_since_ms.is_some());
    // The move falls due in 2 s, the wait asked for: the wait ends with it.
    let wait = app.feed_wait(2);
    assert_eq!(wait.seconds(), 2);
    assert_eq!(wait.wait().await, Woken::ReadNow);
    let wait = app.feed_wait(3);
    assert_eq!(wait.seconds(), 2);
    assert_eq!(wait.wait().await, Woken::ReadNow);
}

#[tokio::test]
async fn test_feed_wait_never_goes_from_before_the_cursor() {
    // A read records a position at or past the cursor. Should the cursor be past it all
    // the same, the wait goes from the cursor, never from behind it.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let cursor = app.cursor();
    assert!(cursor.seq > 0);
    let behind = Position {
        seq: cursor.seq - 1,
        ..cursor
    };
    app.next_wait = crate::app::wait::NextWait::From(crate::app::wait::WaitFrom {
        position: behind,
        again: false,
    });
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("after"), cursor.to_string());
}

#[tokio::test]
async fn test_feed_wait_on_a_frozen_account_is_read_now() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.settle(&mut app).await;
    let next = SigningKey::from_bytes(&seed("service/alice/next"));
    let freeze = Freeze::sign(
        &s.w.alice,
        FreezeBody {
            identity: s.w.alice.public(),
            inbox: Inbox::new("https://next.example", next.verifying_key().to_bytes()),
            next_generation: 2,
            issued_at: s.w.clock.now_ms(),
            nonce: [2; 16],
        },
    )
    .unwrap();
    s.w.dispatch.freeze(&freeze).unwrap();
    let sent = s.gate.waits().len();
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    assert_eq!(s.gate.waits().len(), sent + 1, "the wait was sent");
}

#[tokio::test]
async fn test_feed_wait_on_a_page_of_items_not_shown_with_more_is_ready() {
    // The Dispatch scans one item a page, here an entry for another app of the account: the
    // page shows nothing and says there is more, which only a read can follow.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let phone = s.join("phone").await;
    s.settle(&mut app).await;
    s.note(phone.app_id());
    s.note(app.app_id());
    s.w.dispatch.lock().max_page_scan = Some(1);
    assert_eq!(app.feed_wait(25).wait().await, Woken::Ready);
    s.w.dispatch.lock().max_page_scan = None;
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(received(&report.events).len(), 1, "{:?}", report.events);
}

// -------------------------------------------------------------------------------------
// The read's budgets, at their edges and across a restart

/// The Dispatch applies a write, and its answer is lost to a timeout.
struct LostAnswers {
    inner: Arc<dyn Transport>,
    on: std::sync::atomic::AtomicBool,
}

impl Transport for LostAnswers {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let lose = self.on.load(std::sync::atomic::Ordering::SeqCst)
                && request.method == "POST"
                && request.path_and_query.ends_with("/ops");
            let answer = self.inner.send(request).await;
            if lose {
                return Err(TransportError::Timeout);
            }
            answer
        })
    }
}

impl Setup {
    /// Lose the answer of every batch the Dispatch applies, until `found` is called.
    fn lose_answers(&self) -> Arc<LostAnswers> {
        let lost = Arc::new(LostAnswers {
            inner: Arc::clone(&self.gate) as Arc<dyn Transport>,
            on: std::sync::atomic::AtomicBool::new(true),
        });
        self.router
            .add(ORIGIN, Arc::clone(&lost) as Arc<dyn Transport>);
        lost
    }
}

impl LostAnswers {
    fn found(&self) {
        self.on.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn test_receive_settles_a_write_whose_answer_timed_out_as_applied_once() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let lost = s.lose_answers();
    let target = RecordTarget::new(items(), b"n1");
    let puts = || {
        s.w.dispatch
            .applied()
            .iter()
            .filter(|op| matches!(op.body().kind, OpKind::RecordPut(_)))
            .count()
    };
    let error = app
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(error.unkept(), AppError::Transport(TransportError::Timeout)),
        "{error:?}"
    );
    let id = error.kept_batch().expect("kept");
    assert_eq!(puts(), 1, "applied at the Dispatch");
    lost.found();
    app.receive(None).await.unwrap();
    assert!(matches!(
        app.kept_batch(id).await.unwrap(),
        Some(crate::app::KeptBatchStatus::Applied { .. })
    ));
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(puts(), 1, "applied once");
    let key = app.record_key(&target).unwrap();
    let held = app.shared_record(&key).await.unwrap().expect("cached");
    assert_eq!(super::shared_flows::ids(held.content.value()), vec!["a"]);
}

#[tokio::test]
async fn test_receive_goes_on_with_a_listing_across_a_restart() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let id = app.app_id();
    for n in 0..10 {
        let target = RecordTarget::new(items(), format!("n{n}").as_bytes());
        app.put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
    }
    s.settle(&mut app).await;
    s.w.dispatch.lock().max_page_bytes = 1;
    s.w.dispatch.push_missed(1, START, START);
    let note = s.note(app.app_id());
    let pages = || {
        s.router
            .log()
            .iter()
            .filter(|line| line.contains("/records?"))
            .count()
    };
    let before = pages();
    assert!(app.receive_known(None).await.unwrap().more);
    assert_eq!(pages() - before, 4);
    drop(app);
    let env =
        s.w.signer
            .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
    let mut app = App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert!(app.receive_known(None).await.unwrap().more);
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.more);
    assert_eq!(pages() - before, 10, "the listing goes on, not again");
    assert_eq!(received(&report.events), vec![note]);
}

#[tokio::test]
async fn test_receive_says_more_only_past_the_kept_batch_budget() {
    for (writes, more) in [
        (KEPT_RESENDS_PER_READ, false),
        (KEPT_RESENDS_PER_READ + 1, true),
    ] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let next = SigningKey::from_bytes(&seed("service/alice/next"));
        let freeze = Freeze::sign(
            &s.w.alice,
            FreezeBody {
                identity: s.w.alice.public(),
                inbox: Inbox::new("https://next.example", next.verifying_key().to_bytes()),
                next_generation: 2,
                issued_at: s.w.clock.now_ms(),
                nonce: [2; 16],
            },
        )
        .unwrap();
        s.w.dispatch.freeze(&freeze).unwrap();
        for n in 0..writes {
            s.w.clock.advance_ms(1_000);
            let pubky = [u8::try_from(n).unwrap() + 10; 32];
            let error = app.submit_batch(reply_grant(pubky)).await.unwrap_err();
            assert!(error.kept_batch().is_some(), "{error:?}");
        }
        s.w.dispatch.unfreeze(&freeze).unwrap();
        let report = app.receive(None).await.unwrap();
        assert_eq!(report.more, more, "{writes} kept");
    }
}

#[tokio::test]
async fn test_receive_with_kept_batches_whose_answers_are_lost_says_no_more() {
    // The read reports the batches waiting and no `more`, so the host doesn't read again at
    // once.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let _lost = s.lose_answers();
    for n in 0..6u8 {
        s.w.clock.advance_ms(1_000);
        let error = app
            .submit_batch(reply_grant([n + 10; 32]))
            .await
            .unwrap_err();
        // The first is kept; each later write first sends the kept ones, times out, and
        // keeps nothing of its own.
        assert!(
            matches!(error.unkept(), AppError::Transport(TransportError::Timeout)),
            "{error:?}"
        );
    }
    let report = app.receive(None).await.unwrap();
    assert!(!report.more);
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
}

// -------------------------------------------------------------------------------------
// Bounded calls: a write's kept batches, and a read's time budget

/// The Dispatch's transport, each request of which takes `ms` of the app's clock, as a Dispatch
/// that answers each request just inside its timeout.
struct Slow {
    inner: Arc<dyn Transport>,
    clock: Arc<crate::clock::TestClock>,
    ms: std::sync::atomic::AtomicU64,
}

impl Transport for Slow {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let answer = self.inner.send(request).await;
            self.clock
                .advance_ms(self.ms.load(std::sync::atomic::Ordering::SeqCst));
            answer
        })
    }
}

impl Setup {
    /// From now on each request to alice's Dispatch takes `ms` of the app's clock.
    fn slow(&self, ms: u64) -> Arc<Slow> {
        let slow = Arc::new(Slow {
            inner: Arc::clone(&self.gate) as Arc<dyn Transport>,
            clock: Arc::clone(&self.w.clock),
            ms: std::sync::atomic::AtomicU64::new(ms),
        });
        self.router
            .add(ORIGIN, Arc::clone(&slow) as Arc<dyn Transport>);
        slow
    }

    /// The requests sent to alice's Dispatch since `from`, the router's log length then.
    fn sent_since(&self, from: usize) -> Vec<String> {
        self.router.log()[from..]
            .iter()
            .filter(|line| line.contains(ORIGIN))
            .cloned()
            .collect()
    }

    /// Freeze alice's account, so every write is kept and answered `410 moved`.
    fn freeze(&self) -> Freeze {
        let next = SigningKey::from_bytes(&seed("service/alice/next"));
        let freeze = Freeze::sign(
            &self.w.alice,
            FreezeBody {
                identity: self.w.alice.public(),
                inbox: Inbox::new("https://next.example", next.verifying_key().to_bytes()),
                next_generation: 2,
                issued_at: self.w.clock.now_ms(),
                nonce: [2; 16],
            },
        )
        .unwrap();
        self.w.dispatch.freeze(&freeze).unwrap();
        freeze
    }
}

#[tokio::test]
async fn test_write_sends_one_kept_batch_again_and_keeps_its_own_behind_the_rest() {
    // Three writes kept while the account was frozen: the first sent and refused, the two
    // after it kept unsent behind it. The next write sends the oldest again, and, two still
    // kept, keeps its own behind them and says which one is ahead; reads then send them all,
    // in the order they were kept.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let freeze = s.freeze();
    for n in 0..3u8 {
        s.w.clock.advance_ms(1_000);
        let error = app
            .submit_batch(reply_grant([n + 10; 32]))
            .await
            .unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    let before = allow_puts(&s.w).len();
    let error = app.submit_batch(reply_grant([13; 32])).await.unwrap_err();
    let own = error.kept_batch().expect("its own batch kept");
    let AppError::Refused(crate::app::Refusal::KeptBatchesAhead(ahead)) = error.unkept() else {
        panic!("{error:?}");
    };
    assert_eq!(ahead.kept, 2, "the two still kept from before");
    assert!(
        ahead.kept_since_ms.is_none() && ahead.answer_until_ms.is_none(),
        "never sent, so no window: {ahead:?}"
    );
    assert_eq!(
        allow_puts(&s.w)[before..],
        [[10; 32]],
        "one sent again first"
    );
    assert!(app.kept_batch(own).await.unwrap().is_some());
    app.receive(None).await.unwrap();
    let all: Vec<[u8; 32]> = (10..14).map(|n| [n; 32]).collect();
    assert_eq!(allow_puts(&s.w)[before..], all[..], "in the order kept");
    assert!(app.kept_batches().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_write_behind_a_failing_kept_batch_names_it() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let lost = s.lose_answers();
    s.w.clock.advance_ms(1_000);
    let first = app
        .submit_batch(reply_grant([10; 32]))
        .await
        .unwrap_err()
        .kept_batch()
        .expect("kept");
    s.w.clock.advance_ms(1_000);
    let error = app.submit_batch(reply_grant([11; 32])).await.unwrap_err();
    let AppError::Ahead { ahead, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(ahead.batch_id, first);
    assert_eq!(ahead.kept, 1);
    let since = ahead.kept_since_ms.expect("sent before");
    assert_eq!(
        ahead.answer_until_ms,
        Some(since + crate::app::KEPT_BATCH_ANSWER_MS)
    );
    assert!(
        matches!(error.unkept(), AppError::Transport(TransportError::Timeout)),
        "{error:?}"
    );
    assert_eq!(error.kept_batch(), None, "nothing of this write is kept");
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    lost.found();
}

#[tokio::test]
async fn test_write_on_a_slow_dispatch_sends_at_most_three_requests() {
    // Each request takes just under the short timeout: a write with one batch kept ahead
    // sends it again, takes its time sample and sends its own, and so ends within about
    // 30 s at the default timeouts.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let freeze = s.freeze();
    s.w.clock.advance_ms(1_000);
    app.submit_batch(reply_grant([10; 32])).await.unwrap_err();
    s.w.dispatch.unfreeze(&freeze).unwrap();
    s.slow(9_900);
    let from = s.router.log().len();
    let started = s.w.clock.now_ms();
    app.submit_batch(reply_grant([11; 32])).await.unwrap();
    let sent = s.sent_since(from);
    assert!(sent.len() <= 3, "{sent:?}");
    assert!(s.w.clock.now_ms() - started <= 30_000);
}

#[tokio::test]
async fn test_receive_on_a_slow_dispatch_stops_on_its_time_budget_and_goes_on() {
    // A feed of many pages, each request taking 9 s of the app's clock: a read stops once its
    // 20 s are spent, says more, and the next read goes on from where it got, not from the
    // cursor; across a restart too. Every entry is handed over once.
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let id = app.app_id();
    let notes: Vec<u64> = (0..12).map(|_| s.note(app.app_id())).collect();
    app.config.page_size = 1;
    s.slow(9_000);
    let mut handed = Vec::new();
    let started = s.w.clock.now_ms();
    let report = app.receive_known(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    handed.extend(received(&report.events));
    assert!(
        s.w.clock.now_ms() - started <= crate::app::DEFAULT_CALL_BUDGET_MS + 3 * 9_000,
        "within the budget and the read's last requests"
    );
    assert!(
        !handed.is_empty() && handed.len() < notes.len(),
        "{handed:?}"
    );
    drop(app);
    let env =
        s.w.signer
            .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
    let mut config = World::config();
    config.page_size = 1;
    let mut app = App::load(env, s.protocol.clone(), config, id)
        .await
        .unwrap();
    for _ in 0..20 {
        let from = s.router.log().len();
        let report = app.receive_known(None).await.unwrap();
        handed.extend(received(&report.events));
        // Each read goes on past what the one before handed over.
        let after = s.sent_since(from);
        assert!(after.len() <= 8, "{after:?}");
        if !report.more {
            break;
        }
    }
    assert_eq!(handed, notes, "each once, in order");
}

#[tokio::test]
async fn test_receive_reads_at_most_its_page_budget() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let notes: Vec<u64> = (0..6).map(|_| s.note(app.app_id())).collect();
    app.config.page_size = 1;
    let from = s.router.log().len();
    let report = app.receive_known(None).await.unwrap();
    assert!(report.more);
    let pages = s
        .sent_since(from)
        .iter()
        .filter(|line| line.contains("/feed?"))
        .count();
    assert_eq!(pages, crate::app::FEED_PAGES_PER_READ as usize);
    let mut handed = received(&report.events);
    for _ in 0..4 {
        let report = app.receive_known(None).await.unwrap();
        handed.extend(received(&report.events));
        if !report.more {
            break;
        }
    }
    assert_eq!(handed, notes);
}

#[tokio::test]
async fn test_update_record_reads_the_service_time_once_for_all_its_tries() {
    // The phone writes the record after the wallet's last read: the wallet's first try is
    // refused `409 conflict`, the next builds on the phone's write, and the call, which
    // holds no recent service time, reads one once: a feed page with no items.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = RecordTarget::new(items(), b"n1");
    app.put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    s.settle(&mut app).await;
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["p"]), vec![])
        .await
        .unwrap();
    let samples = |from: usize| {
        s.sent_since(from)
            .iter()
            .filter(|line| line.contains("/feed?") && line.ends_with("limit=0"))
            .count()
    };
    let puts = |from: usize| {
        s.sent_since(from)
            .iter()
            .filter(|line| line.contains("/ops"))
            .count()
    };
    s.w.clock
        .advance_ms(crate::app::provider::RECENT_SERVICE_TIME_MS + 1);
    let from = s.router.log().len();
    let updated = app
        .update_record(&target, vec![], |_| Some(value(&["w"])))
        .await
        .unwrap();
    assert!(updated.is_some());
    assert!(
        puts(from) >= 2,
        "a conflict, then the write: {:?}",
        s.sent_since(from)
    );
    assert_eq!(samples(from), 1, "{:?}", s.sent_since(from));
}

// -------------------------------------------------------------------------------------
// Bounded calls: the order of batches kept behind others, a read that goes on past a held
// entry, and calls whose time is spent

impl Setup {
    /// Freeze alice's account again, under a freeze of its own `nonce`.
    fn freeze_again(&self, nonce: u8) -> Freeze {
        let next = SigningKey::from_bytes(&seed("service/alice/next"));
        let freeze = Freeze::sign(
            &self.w.alice,
            FreezeBody {
                identity: self.w.alice.public(),
                inbox: Inbox::new("https://next.example", next.verifying_key().to_bytes()),
                next_generation: 2,
                issued_at: self.w.clock.now_ms(),
                nonce: [nonce; 16],
            },
        )
        .unwrap();
        self.w.dispatch.freeze(&freeze).unwrap();
        freeze
    }
}

fn kept_behind(error: &AppError) -> bool {
    matches!(
        error.unkept(),
        AppError::Refused(crate::app::Refusal::KeptBatchesAhead(_))
    )
}

#[tokio::test]
async fn test_kept_batches_behind_others_go_out_in_creation_order() {
    // Three writes kept while the account was frozen. Each later write sends the oldest
    // again and keeps its own behind the rest, never sent: the batches never sent go in
    // the order they were kept, whatever their random IDs.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let before = allow_puts(&s.w).len();
    let freeze = s.freeze();
    for n in 10..13u8 {
        s.w.clock.advance_ms(1_000);
        app.submit_batch(reply_grant([n; 32])).await.unwrap_err();
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    for n in 20..26u8 {
        s.w.clock.advance_ms(1_000);
        let error = app.submit_batch(reply_grant([n; 32])).await.unwrap_err();
        assert!(kept_behind(&error), "{error:?}");
    }
    let unsent = app
        .kept_batches()
        .await
        .unwrap()
        .iter()
        .filter(|(_, pending)| pending.kept_ms.is_none())
        .count();
    assert_eq!(unsent, 3, "the last three writes are kept, never sent");
    for _ in 0..8 {
        if !app.receive(None).await.unwrap().more {
            break;
        }
    }
    let order: Vec<[u8; 32]> = [10u8, 11, 12, 20, 21, 22, 23, 24, 25]
        .iter()
        .map(|n| [*n; 32])
        .collect();
    assert_eq!(allow_puts(&s.w)[before..], order[..]);
    assert!(app.kept_batches().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_write_during_a_freeze_goes_after_a_batch_kept_behind() {
    // A write kept behind an earlier one, never sent; then the account is frozen again,
    // and a later write's resend of the earlier one is answered `410 moved`, the write kept
    // too. Once the freeze is called off, every batch goes in the order the calls kept
    // them.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let before = allow_puts(&s.w).len();
    let freeze = s.freeze();
    for n in 10..12u8 {
        s.w.clock.advance_ms(1_000);
        app.submit_batch(reply_grant([n; 32])).await.unwrap_err();
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    s.w.clock.advance_ms(1_000);
    let error = app.submit_batch(reply_grant([12; 32])).await.unwrap_err();
    assert!(kept_behind(&error), "{error:?}");
    let again = s.freeze_again(3);
    s.w.clock.advance_ms(1_000);
    let error = app.submit_batch(reply_grant([13; 32])).await.unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.unfreeze(&again).unwrap();
    for _ in 0..4 {
        if !app.receive(None).await.unwrap().more {
            break;
        }
    }
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(
        allow_puts(&s.w)[before..],
        [[10; 32], [11; 32], [12; 32], [13; 32]],
        "in the order the calls kept them"
    );
}

#[tokio::test]
async fn test_receive_stopped_on_its_budget_goes_on_past_a_held_entry() {
    // An entry whose sender can't be checked is held, the cursor before it, and the read
    // stops on its page budget past it. The next read goes on from where it got, so the
    // held entry takes none of its budget; the read after the end starts at the cursor
    // again, and takes the held entry once its sender can be checked. Each once, in order.
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let id = app.app_id();
    let phone = s.join("phone").await;
    s.settle(&mut app).await;
    s.w.homeserver.set_down(true);
    let held = s.note(app.app_id());
    let notices: Vec<u64> = (0..6).map(|_| s.notice(&phone, app.app_id())).collect();
    app.config.page_size = 1;
    let first = app.receive_and_look_up(None).await.unwrap();
    assert!(first.more, "{:?}", first.events);
    assert!(
        first
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Held { seq } if *seq == held)),
        "{:?}",
        first.events
    );
    assert!(app.cursor().seq < held);
    let mut handed = received(&first.events);
    assert_eq!(handed, notices[..3], "{:?}", first.events);
    // Across a restart too.
    drop(app);
    let env =
        s.w.signer
            .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
    let mut config = World::config();
    config.page_size = 1;
    let mut app = App::load(env, s.protocol.clone(), config, id)
        .await
        .unwrap();
    let from = s.router.log().len();
    let second = app.receive_and_look_up(None).await.unwrap();
    assert!(
        !second
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Held { .. })),
        "{:?}",
        second.events
    );
    assert!(
        s.sent_since(from)
            .iter()
            .any(|line| line.contains(&format!("after=1%3A{}", notices[2]))
                || line.contains(&format!("after=1:{}", notices[2]))),
        "{:?}",
        s.sent_since(from)
    );
    handed.extend(received(&second.events));
    assert_eq!(handed, notices, "{:?}", second.events);
    assert!(!second.more, "{:?}", second.events);
    assert!(app.cursor().seq < held);
    s.w.homeserver.set_down(false);
    let mut later = Vec::new();
    for _ in 0..4 {
        let report = app.receive_and_look_up(None).await.unwrap();
        later.extend(received(&report.events));
        if !report.more {
            break;
        }
    }
    assert_eq!(later, vec![held]);
    assert!(app.cursor().seq >= notices[5]);
}

#[tokio::test]
async fn test_receive_with_its_time_spent_stops_only_between_batches() {
    // With no time left, a read processes one item and stops at the next batch boundary:
    // never inside a batch's items. The next reads go on from there.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    s.settle(&mut app).await;
    let kept_peer = |n: u8| OpKind::AllowPut {
        pubky: [n; 32],
        reason: PeerReason::Kept,
    };
    phone
        .submit_batch(
            OpBatch::new()
                .op(kept_peer(41))
                .op(kept_peer(42))
                .op(kept_peer(43)),
        )
        .await
        .unwrap();
    let end_of_batch = s.w.dispatch.seq();
    phone
        .submit_batch(OpBatch::new().op(kept_peer(44)))
        .await
        .unwrap();
    let last = s.w.dispatch.seq();
    assert!(last > end_of_batch);
    app.config.call_budget_ms = 0;
    let report = app.receive(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    assert_eq!(app.cursor().seq, end_of_batch, "at the batch's end");
    for _ in 0..4 {
        if !app.receive(None).await.unwrap().more {
            break;
        }
    }
    assert!(app.alarm().is_none(), "{:?}", app.alarm());
    assert_eq!(app.cursor().seq, last);
}

#[tokio::test]
async fn test_receive_with_its_time_spent_sends_one_kept_batch_again() {
    // With no time left, a read sends the oldest kept batch again and leaves the rest for
    // the next read, saying so.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let before = allow_puts(&s.w).len();
    let freeze = s.freeze();
    for n in 10..13u8 {
        s.w.clock.advance_ms(1_000);
        app.submit_batch(reply_grant([n; 32])).await.unwrap_err();
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    app.config.call_budget_ms = 0;
    let report = app.receive(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    assert_eq!(allow_puts(&s.w)[before..], [[10; 32]]);
    assert_eq!(app.kept_batches().await.unwrap().len(), 2);
}

#[tokio::test]
async fn test_update_record_with_its_time_spent_tries_once() {
    // The phone writes the record after the wallet's last read: with no time left, the
    // wallet's update makes its one try and returns the `409 conflict` it met.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = RecordTarget::new(items(), b"n1");
    app.put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    s.settle(&mut app).await;
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["p"]), vec![])
        .await
        .unwrap();
    app.config.call_budget_ms = 0;
    let from = s.router.log().len();
    let error = app
        .update_record(&target, vec![], |_| Some(value(&["w"])))
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        Some(pubky_dispatch_core::http::ErrorCode::Conflict),
        "{error:?}"
    );
    let puts = s
        .sent_since(from)
        .iter()
        .filter(|line| line.contains("/ops"))
        .count();
    assert_eq!(puts, 1, "{:?}", s.sent_since(from));
}

#[tokio::test]
async fn test_receive_with_its_time_spent_still_retries_every_stored_entry() {
    // Thirty-two entries stored because their senders couldn't be checked: bob's stay so,
    // carol's fifth can be checked now. With no time left each read retries one stored
    // entry; every one of them still comes up within a bound of reads, carol's included.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let carol = PeerDispatch::new(
        identity("carol"),
        "https://carol.example",
        Arc::clone(&s.w.clock),
        Arc::clone(&s.w.homeserver),
    );
    let carol_shop = carol
        .add_app(
            "shop",
            &AppSpec::new(&["sample-a"]),
            &["sample.note"],
            false,
        )
        .unwrap();
    s.w.homeserver.set_down(true);
    let mut carols = 0;
    for n in 0..32 {
        if n == 4 {
            carol
                .send_to(
                    &s.w.dispatch,
                    carol_shop,
                    "sample.note",
                    json!({ "text": "from carol" }),
                    &[app.app_id()],
                )
                .unwrap();
            carols += 1;
        } else {
            s.note(app.app_id());
        }
    }
    assert_eq!(carols, 1);
    app.receive_and_look_up(None).await.unwrap();
    s.w.clock.advance_ms(app.config.park_after_ms + 1);
    let report = app.receive_and_look_up(None).await.unwrap();
    let parked = report
        .events
        .iter()
        .filter(|e| matches!(e, AppEvent::Parked { .. }))
        .count();
    assert_eq!(parked, 32, "{:?}", report.events);
    // Bob's identity.json is gone; carol's reads.
    s.w.homeserver.remove(
        identity("bob").public(),
        pubky_dispatch_core::records::IDENTITY_PATH,
    );
    s.w.homeserver.set_down(false);
    app.config.call_budget_ms = 0;
    let mut unparked = 0;
    for _ in 0..64 {
        let report = app.receive_and_look_up(None).await.unwrap();
        unparked += report
            .events
            .iter()
            .filter(|e| matches!(e, AppEvent::Unparked { .. }))
            .count();
        if unparked > 0 {
            break;
        }
    }
    assert_eq!(unparked, 1, "carol's entry is retried at last");
}

/// The Dispatch's transport, which calls a freeze off once the first batch sent through it is
/// answered, as a signer that calls a move off while a write is under way.
struct CallsOff {
    inner: Arc<dyn Transport>,
    dispatch: Arc<crate::testing::ScriptedDispatch>,
    freeze: Mutex<Option<Freeze>>,
}

impl Transport for CallsOff {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let batch = request.method == "POST" && request.path_and_query.ends_with("/ops");
            let answer = self.inner.send(request).await;
            if batch && let Some(freeze) = self.freeze.lock().unwrap().take() {
                self.dispatch.unfreeze(&freeze).unwrap();
            }
            answer
        })
    }
}

#[tokio::test]
async fn test_write_during_a_freeze_called_off_goes_after_the_kept_batch() {
    // A write kept during a freeze; the next write's resend of it is answered `410 moved`,
    // and the freeze is called off right after. The write keeps its own batch unsent behind
    // the kept one and reports the `410 moved`: sent at once it would be applied first.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let before = allow_puts(&s.w).len();
    let freeze = s.freeze();
    s.w.clock.advance_ms(1_000);
    app.submit_batch(reply_grant([10; 32])).await.unwrap_err();
    s.router.add(
        ORIGIN,
        Arc::new(CallsOff {
            inner: Arc::clone(&s.gate) as Arc<dyn Transport>,
            dispatch: Arc::clone(&s.w.dispatch),
            freeze: Mutex::new(Some(freeze)),
        }) as Arc<dyn Transport>,
    );
    let from = s.router.log().len();
    s.w.clock.advance_ms(1_000);
    let error = app.submit_batch(reply_grant([11; 32])).await.unwrap_err();
    let own = error.kept_batch().expect("its own batch kept");
    assert_eq!(
        error.code(),
        Some(pubky_dispatch_core::http::ErrorCode::Moved),
        "{error:?}"
    );
    let batches = s
        .sent_since(from)
        .iter()
        .filter(|line| line.contains("/ops"))
        .count();
    assert_eq!(batches, 1, "only the kept batch: {:?}", s.sent_since(from));
    let kept = app.kept_batches().await.unwrap();
    assert!(
        kept.iter()
            .any(|(id, pending)| *id == own && pending.kept_ms.is_none()),
        "kept unsent"
    );
    assert!(allow_puts(&s.w)[before..].is_empty());
    for _ in 0..4 {
        if !app.receive(None).await.unwrap().more {
            break;
        }
    }
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert_eq!(allow_puts(&s.w)[before..], [[10; 32], [11; 32]]);
}

#[tokio::test]
async fn test_outbox_writes_no_reply_grant_behind_kept_batches() {
    // Two batches kept while the account is frozen. A message to a new peer keeps no
    // reply grant behind them, since their settlement may hold the message; once
    // the freeze is called off and every batch goes, the next flush writes the entry once.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let freeze = s.freeze();
    for n in 10..12u8 {
        s.w.clock.advance_ms(1_000);
        app.submit_batch(reply_grant([n; 32])).await.unwrap_err();
    }
    let peer = identity("carol").public();
    let mut body = Map::new();
    body.insert("text".into(), json!("hello"));
    app.queue(OutgoingMessage::new(peer, "sample.note", body))
        .await
        .unwrap();
    for _ in 0..3 {
        s.w.clock.advance_ms(1_000);
        app.flush_outbox().await.unwrap();
    }
    assert_eq!(app.kept_batches().await.unwrap().len(), 2, "no entry kept");
    s.w.dispatch.unfreeze(&freeze).unwrap();
    for _ in 0..4 {
        if !app.receive(None).await.unwrap().more {
            break;
        }
    }
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(!allow_puts(&s.w).contains(&peer));
    for _ in 0..2 {
        s.w.clock.advance_ms(60_000);
        app.flush_outbox().await.unwrap();
    }
    let applied = allow_puts(&s.w);
    assert_eq!(applied.iter().filter(|pubky| **pubky == peer).count(), 1);
}

// -------------------------------------------------------------------------------------
// Bounded calls: the outbox and a peek

/// A note from alice's app to bob.
pub(super) fn note_to_bob(s: &Setup, text: &str) -> OutgoingMessage {
    let mut body = Map::new();
    body.insert("text".into(), json!(text));
    OutgoingMessage::new(s.w.bob.public(), "sample.note", body)
}

/// How many times each of `ids`, all queued, was tried, in order.
async fn tries(app: &App, ids: &[String]) -> Vec<u64> {
    let mut out = Vec::new();
    for id in ids {
        match app.delivery(id).await.unwrap() {
            Some(crate::app::Delivery::Queued { tries, .. }) => out.push(tries),
            other => panic!("{other:?}"),
        }
    }
    out
}

impl Setup {
    /// From now on each request to bob's Dispatch takes `ms` of the app's clock.
    fn slow_peer(&self, ms: u64) -> Arc<Slow> {
        let slow = Arc::new(Slow {
            inner: self.peer.transport(),
            clock: Arc::clone(&self.w.clock),
            ms: std::sync::atomic::AtomicU64::new(ms),
        });
        self.router
            .add(PEER_ORIGIN, Arc::clone(&slow) as Arc<dyn Transport>);
        slow
    }

    /// Flush while a flush says more, at most `rounds` times; returns the messages done.
    async fn flush_all(&self, app: &mut App, rounds: usize) -> Vec<String> {
        let mut done = Vec::new();
        for _ in 0..rounds {
            let report = app.flush_outbox().await.unwrap();
            done.extend(report.done.iter().cloned());
            if !report.more {
                return done;
            }
        }
        panic!("still more after {rounds} flushes");
    }
}

#[tokio::test]
async fn test_flush_outbox_tries_at_most_its_budget_and_goes_round() {
    // Six messages to bob, whose Dispatch answers `503 staged`: a flush tries four and says
    // more, and the next tries the two left and ends the pass. A new pass starts after the
    // last one tried. Once bob's Dispatch serves, flushes until none says more deliver each
    // once.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..6 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    let report = app.flush_outbox().await.unwrap();
    assert!(report.more, "{report:?}");
    assert_eq!(report.queued.len(), 6, "{report:?}");
    assert_eq!(tries(&app, &ids).await, [1, 1, 1, 1, 0, 0]);
    // The pass goes on with the two left, and ends.
    let report = app.flush_outbox().await.unwrap();
    assert!(!report.more, "{report:?}");
    assert_eq!(tries(&app, &ids).await, [1, 1, 1, 1, 1, 1]);
    // The next flush starts a new pass, after the last one tried.
    let report = app.flush_outbox().await.unwrap();
    assert!(report.more, "{report:?}");
    assert_eq!(tries(&app, &ids).await, [2, 2, 2, 2, 1, 1]);
    s.peer.set_staged(false);
    // The pass under way ends with the two it hadn't tried; the next trigger's pass takes
    // the rest.
    let mut done = s.flush_all(&mut app, 3).await;
    done.extend(s.flush_all(&mut app, 3).await);
    done.sort();
    let mut all = ids.clone();
    all.sort();
    assert_eq!(done, all);
    let received = s.peer.received();
    for id in &ids {
        assert_eq!(received.iter().filter(|m| *m == id).count(), 1, "{id}");
    }
}

#[tokio::test]
async fn test_flush_outbox_on_a_slow_dispatch_stops_on_its_time_budget() {
    // Each request to bob's Dispatch takes 9 s of the app's clock: a flush tries no message
    // past its 20 s once one went, and says more. Later flushes deliver the rest, each once.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut ids = Vec::new();
    for n in 0..3 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    s.slow_peer(9_000);
    let started = s.w.clock.now_ms();
    let report = app.flush_outbox().await.unwrap();
    assert!(report.more, "{report:?}");
    assert!(
        !report.done.is_empty() && report.done.len() < ids.len(),
        "{report:?}"
    );
    assert!(
        s.w.clock.now_ms() - started <= crate::app::DEFAULT_CALL_BUDGET_MS + 2 * 9_000,
        "within the budget and one message's try"
    );
    let mut done = report.done.clone();
    done.extend(s.flush_all(&mut app, 3).await);
    done.sort();
    let mut all = ids.clone();
    all.sort();
    assert_eq!(done, all);
    let received = s.peer.received();
    for id in &ids {
        assert_eq!(received.iter().filter(|m| *m == id).count(), 1, "{id}");
    }
}

/// A Homeserver whose reads of some identities each take a time of their own on the app's
/// clock. Reads under way together end together: each ends its own time after it began.
pub(super) struct Latent {
    inner: Arc<crate::testing::TestHomeserver>,
    clock: Arc<crate::clock::TestClock>,
    ms: Mutex<std::collections::HashMap<[u8; 32], u64>>,
    /// The identity whose reads don't end, while it is set.
    pub(super) hangs: Mutex<Option<[u8; 32]>>,
    /// The gate closed once this identity was read.
    pauses: Mutex<Option<([u8; 32], Arc<Gate>)>>,
    /// The identities whose reads don't end, while they are in it.
    pub(super) silent: Mutex<BTreeSet<[u8; 32]>>,
    /// The reads under way, and the most there were at once.
    pub(super) under_way: Mutex<(usize, usize)>,
}

/// One read under way.
struct UnderWay<'a>(&'a Mutex<(usize, usize)>);

impl<'a> UnderWay<'a> {
    fn new(reads: &'a Mutex<(usize, usize)>) -> Self {
        let mut now = reads.lock().unwrap();
        now.0 += 1;
        now.1 = now.1.max(now.0);
        Self(reads)
    }
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().0 -= 1;
    }
}

impl Latent {
    fn pause_after(&self, identity: [u8; 32], gate: Arc<Gate>) {
        *self.pauses.lock().unwrap() = Some((identity, gate));
    }
}

impl crate::app::HomeserverReader for Latent {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let ms = self.ms.lock().unwrap().get(&identity).copied();
        Box::pin(async move {
            let _under_way = UnderWay::new(&self.under_way);
            if let Some(ms) = ms {
                let ends = self.clock.now_ms() + ms;
                tokio::task::yield_now().await;
                self.clock.set_ms(ends.max(self.clock.now_ms()));
            }
            let answer = self.inner.get(identity, path).await;
            while *self.hangs.lock().unwrap() == Some(identity)
                || self.silent.lock().unwrap().contains(&identity)
            {
                tokio::task::yield_now().await;
            }
            if let Some((paused, gate)) = &*self.pauses.lock().unwrap()
                && *paused == identity
            {
                gate.set(|mode| mode.paused = true);
            }
            answer
        })
    }
}

/// A note from alice's app to `to`.
fn note_to(to: [u8; 32], text: &str) -> OutgoingMessage {
    let mut body = Map::new();
    body.insert("text".into(), json!(text));
    OutgoingMessage::new(to, "sample.note", body)
}

impl Setup {
    /// The wallet, joined on `store` and loaded again with a [`Latent`] Homeserver, with its
    /// own entry looked at since.
    pub(super) async fn join_latent(&self, store: Arc<dyn StateStore>) -> (App, Arc<Latent>) {
        drop(self.join_on("wallet", Arc::clone(&store)).await);
        let (mut app, latent) = self.load_latent(store).await;
        self.settle(&mut app).await;
        (app, latent)
    }

    pub(super) async fn load_latent(&self, store: Arc<dyn StateStore>) -> (App, Arc<Latent>) {
        let latent = Arc::new(Latent {
            inner: Arc::clone(&self.w.homeserver),
            clock: Arc::clone(&self.w.clock),
            ms: Mutex::default(),
            hangs: Mutex::default(),
            pauses: Mutex::default(),
            silent: Mutex::default(),
            under_way: Mutex::default(),
        });
        let mut env = self
            .w
            .signer
            .env_with(store, Arc::clone(&self.router) as Arc<dyn Transport>);
        env.homeserver = Arc::clone(&latent) as Arc<dyn crate::app::HomeserverReader>;
        let id = app_keys("wallet").app_id_bytes();
        let app = App::load(env, self.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        (app, latent)
    }

    /// How many times `pubky`'s `identity.json` was read.
    pub(super) fn reads_of(&self, pubky: &[u8; 32]) -> u64 {
        self.w.homeserver.identity_reads(pubky)
    }
}

/// Queue a note to each of `to`, in order.
async fn queue_to(s: &Setup, app: &mut App, to: &[[u8; 32]]) -> Vec<String> {
    let mut ids = Vec::new();
    for pubky in to {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to(*pubky, "hello")).await.unwrap());
    }
    ids
}

/// Four recipients that publish no `identity.json`, each read taking 3.6 s: a flush waits for
/// one read, not four, reads each once, and tries each message. Nothing of it is kept: the
/// next flush reads them again.
#[tokio::test]
async fn test_flush_outbox_waits_for_the_slowest_recipient_read() {
    let s = Setup::new(false);
    let (mut app, latent) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let to = ["carol", "dave", "erin", "frank"].map(|name| identity(name).public());
    for pubky in to {
        latent.ms.lock().unwrap().insert(pubky, 3_600);
    }
    let ids = queue_to(&s, &mut app, &to).await;
    for flush in 1..=2 {
        let started = s.w.clock.now_ms();
        let report = app.flush_outbox().await.unwrap();
        assert!(!report.more, "{report:?}");
        assert_eq!(s.w.clock.now_ms() - started, 3_600);
        assert_eq!(to.map(|pubky| s.reads_of(&pubky)), [flush; 4]);
        assert_eq!(tries(&app, &ids).await, [flush; 4]);
    }
}

/// A recipient of several messages of one flush is read once, one whose copy is fresh not at
/// all, and a message past the flush's four not yet.
#[tokio::test]
async fn test_flush_outbox_reads_each_recipient_it_tries_once() {
    let s = Setup::new(false);
    let (mut app, _) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    let bob_reads = s.reads_of(&bob);
    let [carol, dave, erin] = ["carol", "dave", "erin"].map(|name| identity(name).public());
    let ids = queue_to(&s, &mut app, &[carol, bob, carol, dave, erin]).await;
    let report = app.flush_outbox().await.unwrap();
    assert!(report.more, "{report:?}");
    assert_eq!(report.done, [ids[1].clone()]);
    assert_eq!([carol, dave, erin].map(|p| s.reads_of(&p)), [1, 1, 0]);
    assert_eq!(s.reads_of(&bob), bob_reads);
    assert!(!app.flush_outbox().await.unwrap().more);
    assert_eq!([carol, dave, erin].map(|p| s.reads_of(&p)), [1, 1, 1]);
}

/// The copy held of a recipient routes its message when its Homeserver can't be read, after
/// one read in all.
#[tokio::test]
async fn test_flush_outbox_routes_on_a_held_copy_after_one_failed_read() {
    let s = Setup::new(false);
    let (mut app, latent) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.homeserver.set_down(true);
    latent.ms.lock().unwrap().insert(bob, 3_600);
    let ids = queue_to(&s, &mut app, &[bob]).await;
    let (reads, started) = (s.reads_of(&bob), s.w.clock.now_ms());
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, ids);
    assert_eq!(s.reads_of(&bob), reads + 1);
    assert_eq!(s.w.clock.now_ms() - started, 3_600);
}

/// A read that outlasts the flush's time budget leaves no message untried: the reads don't
/// count towards it.
#[tokio::test]
async fn test_flush_outbox_slow_recipient_read_leaves_the_budget_to_the_tries() {
    let s = Setup::new(false);
    let (mut app, latent) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let carol = identity("carol").public();
    latent
        .ms
        .lock()
        .unwrap()
        .insert(carol, crate::app::DEFAULT_CALL_BUDGET_MS + 5_000);
    let bob = s.w.bob.public();
    let ids = queue_to(&s, &mut app, &[carol, bob, bob, bob]).await;
    let report = app.flush_outbox().await.unwrap();
    assert!(!report.more, "{report:?}");
    assert_eq!(report.done, ids[1..]);
    assert_eq!(report.queued, ids[..1]);
}

/// Held messages and the messages of an app whose own Dispatch doesn't answer have no
/// recipient read, as their tries make no request to one.
#[tokio::test]
async fn test_flush_outbox_reads_no_recipient_it_wont_send_to() {
    let s = Setup::new(false);
    let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    app.hold_queued(&carol).await.unwrap();
    queue_to(&s, &mut app, &[carol, dave]).await;
    app.flush_outbox().await.unwrap();
    assert_eq!([carol, dave].map(|p| s.reads_of(&p)), [0, 1]);
    drop(app);
    // Loaded again, the app looks at its own entry before it sends anything.
    let (mut app, _) = s.load_latent(store).await;
    let down = SlowFailing {
        clock: Arc::clone(&s.w.clock),
        ms: 0,
    };
    s.router.add(ORIGIN, Arc::new(down) as Arc<dyn Transport>);
    app.flush_outbox().await.unwrap();
    assert_eq!([carol, dave].map(|p| s.reads_of(&p)), [0, 1]);
}

/// Loaded again, the app looks at its own entry once before it looks up the four recipients of a
/// flush, not once for each. When its Dispatch is silent it looks up nobody, and the look and
/// the first message's own spend the time budget. When the Dispatch shows nothing of the app,
/// it looks them up, and each try looks at the entry again.
#[tokio::test]
async fn test_flush_outbox_looks_at_the_own_entry_once_before_its_lookups() {
    for silent in [true, false] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
        let to = ["carol", "dave", "erin", "frank"].map(|name| identity(name).public());
        let ids = queue_to(&s, &mut app, &to).await;
        // Their reply grants are written now, so a later try asks for its delivery alone.
        app.flush_outbox().await.unwrap();
        drop(app);
        let (mut app, _) = s.load_latent(store).await;
        if silent {
            let silent = SlowFailing {
                clock: Arc::clone(&s.w.clock),
                ms: crate::app::DEFAULT_CALL_BUDGET_MS / 2,
            };
            s.router.add(ORIGIN, Arc::new(silent) as Arc<dyn Transport>);
        } else {
            for _ in 0..8 {
                s.w.dispatch.fail_next(Fault::Error {
                    path: "directory".into(),
                    code: ErrorCode::NotCurrent,
                    current: Value::Null,
                });
            }
        }
        let (requests, started) = (s.router.log().len(), s.w.clock.now_ms());
        let report = app.flush_outbox().await.unwrap();
        let looks = s.sent_since(requests);
        let looks = looks
            .iter()
            .filter(|line| line.contains("directory"))
            .count();
        let waited = s.w.clock.now_ms() - started;
        if silent {
            assert_eq!((looks, waited), (2, crate::app::DEFAULT_CALL_BUDGET_MS));
            assert_eq!(to.map(|pubky| s.reads_of(&pubky)), [1; 4]);
            assert_eq!(tries(&app, &ids).await, [2, 1, 1, 1]);
        } else {
            assert_eq!((looks, waited), (1 + ids.len(), 0));
            assert_eq!(to.map(|pubky| s.reads_of(&pubky)), [2; 4]);
            assert_eq!(tries(&app, &ids).await, [2; 4]);
        }
        assert_eq!(report.more, silent);
    }
}

/// A flush dropped midway leaves nothing behind: the next call reads a recipient it couldn't.
#[tokio::test]
async fn test_flush_outbox_dropped_midway_forgets_its_failed_reads() {
    let s = Setup::new(false);
    let (mut app, latent) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let bob = s.w.bob.public();
    let ids = queue_to(&s, &mut app, &[bob]).await;
    s.w.homeserver.set_down(true);
    // Let everything before the recipient's read through, and stop the flush at its next
    // request to the own Dispatch, the message's reply grant.
    latent.pause_after(bob, Arc::clone(&s.gate));
    {
        let mut flush = Box::pin(app.flush_outbox());
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..100 {
            assert!(flush.as_mut().poll(&mut cx).is_pending());
        }
    }
    assert_eq!(s.reads_of(&bob), 1);
    assert!(s.gate.mode().paused);
    s.gate.set(|mode| mode.paused = false);
    s.w.homeserver.set_down(false);
    let delivery = app.flush_message(&ids[0]).await.unwrap();
    assert!(
        matches!(delivery, Some(crate::app::Delivery::Accepted { .. })),
        "{delivery:?}"
    );
}

/// One send on an old copy, with the recipient's Homeserver down, asks it once and goes on
/// the copy held. The next send asks again.
#[tokio::test]
async fn test_send_on_an_old_copy_asks_a_homeserver_that_is_down_once() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.homeserver.set_down(true);
    let reads = s.reads_of(&bob);
    for send in 1..=2 {
        let (_, delivery) = app.send(note_to_bob(&s, "again")).await.unwrap();
        assert!(
            matches!(delivery, crate::app::Delivery::Accepted { .. }),
            "{delivery:?}"
        );
        assert_eq!(s.reads_of(&bob), reads + send);
    }
}

/// A failed read counts for the call it was made in, also for a read that takes no held copy
/// and for the calls made within that call; a call that fails ends it as one that is done.
#[tokio::test]
async fn test_failed_read_counts_until_the_outer_call_ends() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let carol = identity("carol").public();
    s.w.homeserver.set_down(true);
    let outer = app.begin_reads();
    app.peer_identity(&carol, false).await.unwrap_err();
    app.peer_identity(&carol, true).await.unwrap_err();
    app.send(note_to(carol, "within")).await.unwrap();
    app.flush_outbox().await.unwrap();
    app.peer_identity(&carol, true).await.unwrap_err();
    assert_eq!(s.reads_of(&carol), 1);
    drop(outer);
    for call in 2..=3 {
        app.ask_to_connect(&carol).await.unwrap_err();
        assert_eq!(s.reads_of(&carol), call);
    }
}

/// A send dropped after its recipient's Homeserver couldn't be read leaves nothing behind: the
/// next call reads it.
#[tokio::test]
async fn test_send_dropped_midway_forgets_its_failed_read() {
    let s = Setup::new(false);
    let (mut app, latent) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.homeserver.set_down(true);
    // The send stops at its first request to bob's Dispatch, after the failed read.
    let peer = Gate::over(s.peer.transport());
    s.router
        .add(PEER_ORIGIN, Arc::clone(&peer) as Arc<dyn Transport>);
    latent.pause_after(bob, Arc::clone(&peer));
    let ids = queue_to(&s, &mut app, &[bob]).await;
    let reads = s.reads_of(&bob);
    {
        let mut send = Box::pin(app.flush_message(&ids[0]));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..100 {
            assert!(send.as_mut().poll(&mut cx).is_pending());
        }
    }
    assert!(peer.mode().paused);
    assert_eq!(s.reads_of(&bob), reads + 1);
    *latent.pauses.lock().unwrap() = None;
    peer.set(|mode| mode.paused = false);
    let delivery = app.flush_message(&ids[0]).await.unwrap();
    assert!(
        matches!(delivery, Some(crate::app::Delivery::Accepted { .. })),
        "{delivery:?}"
    );
    assert_eq!(s.reads_of(&bob), reads + 2);
}

/// A recipient whose documents equivocate is refused as in a try of its own, and one whose
/// document the store can't take has its message given up; the others' messages go.
#[tokio::test]
async fn test_flush_outbox_refused_recipient_copies_hold_up_no_other() {
    let s = Setup::new(false);
    let store = Arc::new(crate::store::FaultStore::new(
        Arc::new(MemoryStore::new()),
        crate::store::Fault::None,
    ));
    let (mut app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let document = |name: &str, origin: &str| {
        let key = identity(name);
        let body = pubky_dispatch_core::records::IdentityBody::first(
            key.public(),
            key.signer_id(),
            Inbox::new(origin, [3; 32]),
            pubky_dispatch_core::records::IdentityPolicy::default(),
        );
        pubky_dispatch_core::records::IdentityDoc::sign(key.key(), body).unwrap()
    };
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    s.w.homeserver
        .publish(&document("carol", "https://one.example"))
        .unwrap();
    app.peer_identity(&carol, false).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.homeserver
        .publish(&document("carol", "https://two.example"))
        .unwrap();
    s.w.homeserver
        .publish(&document("dave", "https://one.example"))
        .unwrap();
    let ids = queue_to(&s, &mut app, &[carol, dave, s.w.bob.public()]).await;
    app.take_events();
    store.refuse_puts_as_too_large(Some(crate::app::state::key::ident_doc(&dave).as_bytes()));
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, ids[..1], "{report:?}");
    assert_eq!(report.undelivered, ids[1..2], "{report:?}");
    assert_eq!(report.done, ids[2..], "{report:?}");
    assert!(
        app.take_events().iter().any(
            |e| matches!(e, AppEvent::PeerEquivocation { identity, .. } if *identity == carol)
        )
    );
    // One known to equivocate isn't read again.
    let reads = s.reads_of(&carol);
    app.flush_outbox().await.unwrap();
    assert_eq!(s.reads_of(&carol), reads);
}

/// `name`'s `identity.json` at `version`, naming a Dispatch at `origin`.
fn document(name: &str, version: u64, origin: &str) -> pubky_dispatch_core::records::IdentityDoc {
    let key = identity(name);
    let mut body = pubky_dispatch_core::records::IdentityBody::first(
        key.public(),
        key.signer_id(),
        Inbox::new(origin, [3; 32]),
        pubky_dispatch_core::records::IdentityPolicy::default(),
    );
    body.version = version;
    pubky_dispatch_core::records::IdentityDoc::sign(key.key(), body).unwrap()
}

/// The version of `pubky`'s `identity.json` the app holds, and when it was last read.
async fn held_of(app: &App, pubky: &[u8; 32]) -> Option<(u64, Option<u64>)> {
    let reader = app.reader();
    let (doc, reads) = crate::app::identity::held_copy(&reader, pubky)
        .await
        .unwrap()?;
    Some((doc.version(), reads.latest()))
}

/// Look up `recipient` without the app, and return what was read.
async fn look_up(app: &mut App, recipient: &[u8; 32]) -> crate::app::PeerAnswer {
    let lookup = app.recipient_lookup(recipient).await.unwrap();
    lookup.expect("due").ask().await
}

/// While a recipient's Homeserver doesn't answer, the app sends, reads and queues. The flush
/// that takes the answer reads that recipient no more, but one whose message was queued
/// meanwhile. The failed read counts only while the caller holds it.
#[tokio::test]
async fn test_recipient_lookup_leaves_the_app_free() {
    let s = Setup::new(false);
    let (mut app, latent) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    let mut ids = queue_to(&s, &mut app, &[carol]).await;
    *latent.hangs.lock().unwrap() = Some(carol);
    let lookup = app.recipient_lookup(&carol).await.unwrap().unwrap();
    assert_eq!(format!("{lookup:?}"), "PeerAsk");
    let reading = tokio::spawn(lookup.ask());
    while s.reads_of(&carol) == 0 {
        tokio::task::yield_now().await;
    }
    let (_, sent) = app.send(note_to_bob(&s, "meanwhile")).await.unwrap();
    assert!(
        matches!(sent, crate::app::Delivery::Accepted { .. }),
        "{sent:?}"
    );
    app.receive(None).await.unwrap();
    ids.extend(queue_to(&s, &mut app, &[dave]).await);
    assert_eq!(s.reads_of(&carol), 1);
    assert!(!reading.is_finished());
    *latent.hangs.lock().unwrap() = None;
    let copy = reading.await.unwrap();
    assert_eq!(format!("{copy:?}"), "PeerAnswer");
    let unread = app.take_recipient(copy).await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!([carol, dave].map(|p| s.reads_of(&p)), [1, 1]);
    assert_eq!(tries(&app, &ids).await, [1, 1]);
    // The flush's own reads leave it standing.
    app.flush_message(&ids[0]).await.unwrap();
    assert_eq!(s.reads_of(&carol), 1);
    drop(unread);
    app.flush_message(&ids[0]).await.unwrap();
    assert_eq!(s.reads_of(&carol), 2);
}

/// A flush that asks no Homeserver tries what it can, however many messages before those need
/// a lookup, and leaves these to the host in order, with those to a recipient the host is
/// asking already. They keep no pass open, and a try the host makes in a pass is their one in
/// it. A held one is neither tried nor left, and a flush that only goes on with the deliveries
/// of the own `identity.json` leaves nothing.
#[tokio::test]
async fn test_flush_outbox_apart_leaves_whom_it_would_look_up() {
    let s = Setup::new(false);
    let (mut app, _) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    let [carol, dave, erin] = ["carol", "dave", "erin"].map(|name| identity(name).public());
    app.hold_queued(&dave).await.unwrap();
    let to = [
        carol, carol, erin, carol, erin, dave, bob, bob, bob, bob, bob,
    ];
    let ids = queue_to(&s, &mut app, &to).await;
    let nobody = std::collections::BTreeSet::new();
    let left = |report: &crate::app::OutboxReport| -> Vec<_> {
        let apart = report.apart.iter();
        apart.map(|d| (d.msg_id.clone(), d.to, d.tries)).collect()
    };
    let expected: Vec<_> = (0..5).map(|n| (ids[n].clone(), to[n], 0)).collect();
    let first = app.flush_outbox_apart(&nobody).await.unwrap();
    assert_eq!((&first.done[..], first.more), (&ids[6..10], true));
    assert_eq!(left(&first), expected);
    // Tried by the host while the pass is under way: not again in it.
    let copy = look_up(&mut app, &carol).await;
    let looked_up = app.take_recipient(copy).await.unwrap();
    app.flush_message(&ids[0]).await.unwrap();
    drop(looked_up);
    let second = app.flush_outbox_apart(&nobody).await.unwrap();
    assert_eq!((&second.done[..], second.more), (&ids[10..], false));
    assert_eq!(left(&second), expected[1..]);
    assert_eq!([carol, dave, erin].map(|p| s.reads_of(&p)), [1, 0, 0]);
    assert_eq!(tries(&app, &ids[..6]).await, [1, 0, 0, 0, 0, 0]);
    let one = app.outbox_delivery(&ids[0]).await.unwrap().unwrap();
    assert!(one.unreached && !one.waits, "{one:?}");
    assert!(app.outbox_delivery(&ids[5]).await.unwrap().unwrap().waits);
    assert_eq!(app.outbox_delivery(&ids[6]).await.unwrap(), None);

    let again = queue_to(&s, &mut app, &[bob]).await;
    let busy = app.flush_outbox_apart(&[bob].into()).await.unwrap();
    assert_eq!((busy.done.len(), busy.apart.len()), (0, 6));
    assert!(busy.apart.iter().any(|d| d.msg_id == again[0]));
    let mut tx = app.tx().unwrap();
    let own_version = app.state.own_doc.version();
    let going_on = json!({
        "version": own_version, "removed": [], "closed": [], "owed": [""], "untried": 1,
    });
    tx.put("peers_doc", &going_on).unwrap();
    app.commit(tx).await.unwrap();
    let peers = app.flush_outbox_apart(&nobody).await.unwrap();
    assert_eq!((peers.done.len(), peers.apart.len()), (0, 0));
}

/// A message whose recipient's copy is due to be read by the time its turn comes, the try before
/// it having taken long, is left to the host as well.
#[tokio::test]
async fn test_flush_outbox_apart_leaves_a_recipient_whose_copy_grew_old_meanwhile() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let (bob, carol) = (s.w.bob.public(), identity("carol").public());
    s.slow_failing_counterparty(&app, &store, "carol", 0).await;
    app.peer_identity(&carol, false).await.unwrap();
    s.w.clock.advance_ms(5_000);
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS - 5_500);
    let ids = queue_to(&s, &mut app, &[bob, carol]).await;
    s.slow_peer(1_000);
    let reads = s.reads_of(&carol);
    let nobody = std::collections::BTreeSet::new();
    let report = app.flush_outbox_apart(&nobody).await.unwrap();
    assert_eq!((&report.done[..], report.more), (&ids[..1], false));
    assert_eq!(report.queued, ids[1..]);
    assert!(report.apart.iter().map(|d| &d.msg_id).eq(&ids[1..]));
    assert_eq!(tries(&app, &ids[1..]).await, [0]);
    assert_eq!(s.reads_of(&carol), reads);
}

/// A payee's document looked up just now, whose Homeserver didn't answer, isn't asked for again
/// while the answer is held, also not for its app records.
#[tokio::test]
async fn test_identity_of_asks_for_nobody_just_looked_up() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    app.identity_of(&bob, false).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.homeserver.set_down(true);
    let copy = look_up(&mut app, &bob).await;
    let looked_up = app.take_recipient(copy).await.unwrap();
    let reads = s.reads_of(&bob);
    let held = app.identity_of(&bob, true).await.unwrap();
    assert_eq!(held.homeserver, crate::app::HomeserverCopy::Unavailable);
    assert_eq!(s.reads_of(&bob), reads);
    drop(looked_up);
    app.identity_of(&bob, true).await.unwrap();
    assert_eq!(s.reads_of(&bob), reads + 1);
}

/// A copy taken late, after a reload too, replaces no newer one, whose version stays the
/// floor. One the app holds nothing newer than counts from when its read began.
#[tokio::test]
async fn test_recipient_lookup_taken_late_keeps_the_newer_copy() {
    let s = Setup::new(false);
    let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    let publish = |doc| s.w.homeserver.publish(&doc).unwrap();
    publish(document("carol", 1, "https://one.example"));
    publish(document("dave", 1, "https://one.example"));
    let first = look_up(&mut app, &carol).await;
    let second = [
        look_up(&mut app, &carol).await,
        look_up(&mut app, &dave).await,
    ];
    let began = s.w.clock.now_ms();
    s.w.clock.advance_ms(1_000);
    publish(document("carol", 2, "https://two.example"));
    app.peer_identity(&carol, false).await.unwrap();
    let newer = held_of(&app, &carol).await;
    assert_eq!(newer, Some((2, Some(began + 1_000))));
    let _ = app.take_recipient(first).await.unwrap();
    assert_eq!(held_of(&app, &carol).await, newer);
    drop(app);
    let (mut app, _) = s.load_latent(store).await;
    s.w.clock.set_ms(began + crate::app::DOC_CACHE_MS - 1);
    for copy in second {
        let _ = app.take_recipient(copy).await.unwrap();
    }
    assert_eq!(held_of(&app, &carol).await, newer);
    assert_eq!(held_of(&app, &dave).await, Some((1, Some(began))));
    app.peer_identity(&dave, false).await.unwrap();
    assert_eq!(s.reads_of(&dave), 1);
    s.w.clock.advance_ms(1);
    app.peer_identity(&dave, false).await.unwrap();
    assert_eq!(s.reads_of(&dave), 2);
}

/// A failed read stands for one the app would make now for as long as a copy read with it
/// would, and not at all once the app holds a fresh copy.
#[tokio::test]
async fn test_recipient_lookup_failed_long_ago_or_read_since_is_made_again() {
    let s = Setup::new(false);
    let (mut app, _) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    let carols = look_up(&mut app, &carol).await;
    let daves = look_up(&mut app, &dave).await;
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS - 1);
    s.w.homeserver
        .publish(&document("dave", 1, "https://one.example"))
        .unwrap();
    app.peer_identity(&dave, false).await.unwrap();
    assert_eq!([carol, dave].map(|p| s.reads_of(&p)), [1, 2]);
    let _carol = app.take_recipient(carols).await.unwrap();
    let _dave = app.take_recipient(daves).await.unwrap();
    app.peer_identity(&carol, false).await.unwrap_err();
    app.peer_identity(&dave, true).await.unwrap();
    assert_eq!([carol, dave].map(|p| s.reads_of(&p)), [1, 3]);
    s.w.clock.advance_ms(1);
    app.peer_identity(&carol, false).await.unwrap_err();
    assert_eq!(s.reads_of(&carol), 2);
}

/// A message to a recipient written to before, looked up without the app while its Homeserver
/// didn't answer: its try finds the recipient away, though nothing else was asked meanwhile
/// and the recipient's Dispatch answers on the copy held.
#[tokio::test]
async fn test_recipient_lookup_that_failed_marks_the_message_it_was_for() {
    let s = Setup::new(false);
    let (mut app, _) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    s.w.homeserver.set_down(true);
    s.peer.set_staged(true);
    let ids = queue_to(&s, &mut app, &[bob]).await;
    let requests = s.router.log().len();
    let nobody = std::collections::BTreeSet::new();
    let left = app.flush_outbox_apart(&nobody).await.unwrap().apart;
    assert!(left.len() == 1 && !left[0].unreached, "{left:?}");
    let copy = look_up(&mut app, &bob).await;
    let looked_up = app.take_recipient(copy).await.unwrap();
    app.flush_message(&ids[0]).await.unwrap();
    drop(looked_up);
    let owed = app.outbox_delivery(&ids[0]).await.unwrap().unwrap();
    assert!(owed.unreached && owed.tries == 1, "{owed:?}");
    assert_eq!(s.sent_since(requests), Vec::<String>::new());
    assert!(s.router.log().len() > requests);
}

/// A lookup that read a document says its recipient is there, also when the copy is older than
/// the one held, so the next send reads again, and when one that failed before it is held too.
#[tokio::test]
async fn test_recipient_lookup_that_read_a_copy_marks_no_message() {
    for failed_before in [false, true] {
        let s = Setup::new(false);
        let (mut app, _) = s.join_latent(Arc::new(MemoryStore::new())).await;
        let carol = identity("carol").public();
        let publish = |version| {
            let doc = document("carol", version, "https://one.example");
            s.w.homeserver.publish(&doc).unwrap();
        };
        publish(2);
        app.peer_identity(&carol, false).await.unwrap();
        s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        let ids = queue_to(&s, &mut app, &[carol]).await;
        s.w.homeserver.set_down(true);
        let failed = look_up(&mut app, &carol).await;
        s.w.homeserver.set_down(false);
        s.w.clock.advance_ms(1);
        publish(1);
        let read = look_up(&mut app, &carol).await;
        let mut held = vec![app.take_recipient(read).await.unwrap()];
        if failed_before {
            held.push(app.take_recipient(failed).await.unwrap());
        }
        let reads = s.reads_of(&carol);
        app.flush_message(&ids[0]).await.unwrap();
        drop(held);
        let owed = app.outbox_delivery(&ids[0]).await.unwrap().unwrap();
        assert!(!owed.unreached && owed.tries == 1, "{owed:?}");
        assert!(s.reads_of(&carol) > reads);
    }
}

/// While the answer to a lookup is held, no other lookup asks for the same recipient, also
/// where the app couldn't take the copy, so a host that looks up until nobody is left ends.
#[tokio::test]
async fn test_recipient_lookup_asks_for_nobody_twice_while_held() {
    let s = Setup::new(false);
    let store = Arc::new(crate::store::FaultStore::new(
        Arc::new(MemoryStore::new()),
        crate::store::Fault::None,
    ));
    let (mut app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    s.w.homeserver
        .publish(&document("dave", 1, "https://one.example"))
        .unwrap();
    store.refuse_puts_as_too_large(Some(crate::app::state::key::ident_doc(&dave).as_bytes()));
    let mut held = Vec::new();
    for pubky in [carol, dave] {
        let copy = look_up(&mut app, &pubky).await;
        held.push(app.take_recipient(copy).await.unwrap());
    }
    for asked in [true, false] {
        for pubky in [carol, dave] {
            let again = app.recipient_lookup(&pubky).await.unwrap();
            assert_eq!(again.is_none(), asked);
        }
        held.clear();
    }
}

/// No copy is taken of an identity that equivocated meanwhile, nor by an app stopped
/// meanwhile, which looks up nobody either.
#[tokio::test]
async fn test_recipient_lookup_leaves_equivocating_and_stopped_alone() {
    let s = Setup::new(false);
    let (mut app, _) = s.join_latent(Arc::new(MemoryStore::new())).await;
    let [carol, dave] = ["carol", "dave"].map(|name| identity(name).public());
    let publish = |doc| s.w.homeserver.publish(&doc).unwrap();
    publish(document("carol", 2, "https://one.example"));
    publish(document("dave", 1, "https://one.example"));
    let carols = look_up(&mut app, &carol).await;
    let daves = look_up(&mut app, &dave).await;
    publish(document("carol", 1, "https://one.example"));
    app.peer_identity(&carol, true).await.unwrap();
    publish(document("carol", 1, "https://two.example"));
    app.peer_identity(&carol, true).await.unwrap_err();
    let held = held_of(&app, &carol).await;
    let _ = app.take_recipient(carols).await.unwrap();
    assert_eq!(held_of(&app, &carol).await, held);
    let nobody = app.recipient_lookup(&carol).await.unwrap();
    assert!(nobody.is_none(), "{nobody:?}");
    app.raise_rollback("sample", "a rule").await.unwrap();
    let stopped = AppError::Refused(crate::app::Refusal::Stopped);
    assert_eq!(app.take_recipient(daves).await.unwrap_err(), stopped);
    assert_eq!(held_of(&app, &dave).await, None);
    let refused = app.recipient_lookup(&dave).await;
    assert_eq!(refused.unwrap_err(), stopped);
}

/// A lookup dropped before or during its read changes nothing, and one whose app's own
/// Dispatch doesn't answer the check before a send reads nobody.
#[tokio::test]
async fn test_recipient_lookup_dropped_changes_nothing() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, latent) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = identity("carol").public();
    queue_to(&s, &mut app, &[carol]).await;
    *latent.hangs.lock().unwrap() = Some(carol);
    let unread = app.recipient_lookup(&carol).await.unwrap();
    let lookup = app.recipient_lookup(&carol).await.unwrap().unwrap();
    let before = snapshot(&app, &store);
    drop(unread);
    assert_eq!(s.reads_of(&carol), 0);
    let mut read = Box::pin(lookup.ask());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    drop(read);
    *latent.hangs.lock().unwrap() = None;
    assert_eq!(snapshot(&app, &store), before);
    app.flush_outbox().await.unwrap();
    assert_eq!(s.reads_of(&carol), 2);
    drop(app);
    // Loaded again, the app looks at its own entry before it sends anything.
    let (mut app, _) = s.load_latent(store).await;
    let down = SlowFailing {
        clock: Arc::clone(&s.w.clock),
        ms: 0,
    };
    s.router.add(ORIGIN, Arc::new(down) as Arc<dyn Transport>);
    let nobody = app.recipient_lookup(&carol).await.unwrap();
    assert!(nobody.is_none(), "{nobody:?}");
}

#[tokio::test]
async fn test_flush_message_past_its_time_budget_writes_its_record_job_in_the_same_try() {
    // Bob's Dispatch takes 25 s to answer: the message is accepted past the call's budget, and
    // its record job still goes in the same try, which is one unit and goes whole.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let target = RecordTarget::new(items(), b"n1");
    let signed = app
        .sign_message(note_to_bob(&s, "hello"))
        .unwrap()
        .with_record(crate::app::RecordJob {
            target: target.clone(),
            tag: b"sent".to_vec(),
        });
    let msg_id = app.queue_signed(signed).await.unwrap();
    s.slow_peer(25_000);
    let delivery = app.flush_message(&msg_id).await.unwrap();
    assert!(
        matches!(delivery, Some(crate::app::Delivery::Accepted { .. })),
        "{delivery:?}"
    );
    let key = app.record_key(&target).unwrap();
    let record = app.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        record.content,
        crate::app::RecordContent::Value(value(&[msg_id.as_str()]))
    );
    assert!(app.outbox_record(&msg_id).await.is_none(), "every job done");
}

#[tokio::test]
async fn test_peek_reads_at_most_its_page_budget() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    for _ in 0..3 {
        s.note(app.app_id());
    }
    app.config.page_size = 1;
    let from = s.router.log().len();
    let report = app.peek().await.unwrap();
    assert!(report.more, "{report:?}");
    assert_eq!(report.items.len(), crate::app::PEEK_PAGES);
    let pages = s
        .sent_since(from)
        .iter()
        .filter(|line| line.contains("/feed?"))
        .count();
    assert_eq!(pages, crate::app::PEEK_PAGES);
    // One page holds them all: no more.
    app.config.page_size = 100;
    let report = app.peek().await.unwrap();
    assert!(!report.more, "{report:?}");
    assert_eq!(report.items.len(), 3);
}

#[tokio::test]
async fn test_flush_outbox_while_more_stops_after_one_pass() {
    // Six messages to bob, whose Dispatch answers `503 staged`, as in an outage: a host that
    // flushes while a flush says more stops after one pass, each message tried once. Only a
    // later flush, on the host's own triggers, tries them again.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..6 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    let mut flushes = 0;
    loop {
        flushes += 1;
        let report = app.flush_outbox().await.unwrap();
        if !report.more {
            assert_eq!(report.queued.len(), ids.len(), "{report:?}");
            break;
        }
        assert!(flushes < 10, "the loop settles");
    }
    assert_eq!(flushes, 2);
    assert_eq!(tries(&app, &ids).await, [1; 6]);
}

/// Ten messages to a counterparty whose Dispatch fails each request, and a pass over them under
/// way that has tried four. With `second` it is the second one over the first nine: the tenth
/// was queued since, and went first.
async fn failing_pass(s: &Setup, second: bool) -> (App, Vec<String>) {
    let store = Arc::new(MemoryStore::new());
    let (mut app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = s.slow_failing_counterparty(&app, &store, "carol", 0).await;
    let mut ids = Vec::new();
    let earlier = if second { 9 } else { 10 };
    ids.extend(queue_to(s, &mut app, &[carol; 10][..earlier]).await);
    if second {
        s.flush_while_more(&mut app).await;
    }
    ids.extend(queue_to(s, &mut app, &[carol; 10][earlier..]).await);
    assert!(app.flush_outbox().await.unwrap().more);
    let tried = if second {
        [2, 2, 2, 1, 1, 1, 1, 1, 1, 1]
    } else {
        [1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
    };
    assert_eq!(tries(&app, &ids).await, tried);
    (app, ids)
}

/// The tries of the messages of [`failing_pass`] once that pass is over.
fn tried_once_more(second: bool) -> [u64; 10] {
    let mut tries = [1; 10];
    if second {
        tries[..9].fill(2);
    }
    tries
}

/// A message queued while a pass over others that keep failing is under way goes before each of
/// them that was tried, and after the older ones that weren't. The pass still tries each of the others once, and ends.
#[tokio::test]
async fn test_flush_outbox_tries_a_new_message_before_those_that_keep_failing() {
    for second in [false, true] {
        let s = Setup::new(false);
        let (mut app, ids) = failing_pass(&s, second).await;
        let new = queue_to(&s, &mut app, &[s.w.bob.public()]).await;
        if !second {
            // Six of the others were never tried either, and are older.
            assert_eq!(app.flush_outbox().await.unwrap().done, [""; 0]);
        }
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.done, new, "{second}");
        // The first pass ends with it.
        assert_eq!(report.more, second);
        if second {
            s.flush_while_more(&mut app).await;
        }
        assert_eq!(tries(&app, &ids).await, tried_once_more(second));
    }
}

/// A pass with none of the others left to try is still under way: a new message goes with it.
#[tokio::test]
async fn test_flush_outbox_tries_a_new_message_in_a_pass_with_nothing_else_left() {
    let s = Setup::new(false);
    let (mut app, ids) = failing_pass(&s, true).await;
    for (id, tries) in ids.iter().zip(tries(&app, &ids).await) {
        if tries == 1 && *id != ids[9] {
            assert!(app.withdraw_message("sample", id).await.unwrap());
        }
    }
    let new = queue_to(&s, &mut app, &[s.w.bob.public()]).await;
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, new);
    assert!(!report.more);
}

/// New messages that fail take each one try before the others, and hold them up no further:
/// the pass ends with each of them all tried once.
#[tokio::test]
async fn test_flush_outbox_new_messages_that_fail_leave_the_pass_to_the_others() {
    for second in [false, true] {
        let s = Setup::new(false);
        let (mut app, ids) = failing_pass(&s, second).await;
        let before = tries(&app, &ids).await;
        let new = queue_to(&s, &mut app, &[identity("carol").public(); 5]).await;
        // The new ones go by their place in the queue, after those the pass hasn't tried yet
        // either.
        let first = ids.iter().zip(&before).filter(|(_, tries)| **tries == 0);
        let mut first: Vec<_> = first.map(|(id, _)| id.clone()).collect();
        first.extend(new.clone());
        assert!(app.flush_outbox().await.unwrap().more);
        let tried = tries(&app, &first).await;
        assert_eq!(tried.iter().sum::<u64>(), 4);
        assert_eq!(tried[..4], [1; 4]);
        s.flush_while_more(&mut app).await;
        assert_eq!(tries(&app, &ids).await, tried_once_more(second));
        assert_eq!(tries(&app, &new).await, [1; 5], "{second}");
    }
}

/// Many new messages queued at once after a pass, as when a set shared with every contact
/// changes, are the next pass's first: they go in queue order, each tried once in the pass,
/// and the earlier ones after them.
#[tokio::test]
async fn test_flush_outbox_many_new_messages_keep_the_order_of_the_queue() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.peer.set_staged(true);
    let bob = s.w.bob.public();
    let earlier = queue_to(&s, &mut app, &[bob; 6]).await;
    s.flush_while_more(&mut app).await;
    let new = queue_to(&s, &mut app, &[bob; 50]).await;
    let all = [&new[..], &earlier[..]].concat();
    for flushes in 1..=14 {
        let more = app.flush_outbox().await.unwrap().more;
        assert_eq!(more, flushes < 14);
        let expected = (0..all.len()).map(|n| u64::from(n < flushes * 4) + u64::from(n >= 50));
        assert_eq!(tries(&app, &all).await, expected.collect::<Vec<_>>());
    }
}

/// The network of the app: its own Dispatch, bob's and every Homeserver answer, or nothing
/// does.
fn network(s: &Setup, up: bool) {
    s.w.homeserver.set_down(!up);
    for (origin, dispatch) in [
        (ORIGIN, Arc::clone(&s.gate) as Arc<dyn Transport>),
        (PEER_ORIGIN, s.peer.transport()),
    ] {
        let down = SlowFailing {
            clock: Arc::clone(&s.w.clock),
            ms: 0,
        };
        s.router
            .add(origin, if up { dispatch } else { Arc::new(down) });
    }
}

/// A message queued again counts as never tried, whether the outbox still holds it for its
/// record job or only the sent copy is left: it goes before those a pass keeps failing on.
#[tokio::test]
async fn test_flush_outbox_tries_a_message_queued_again_as_a_new_one() {
    let s = Setup::new(false);
    let (mut app, _) = failing_pass(&s, true).await;
    let (sent, _) = app.send(note_to_bob(&s, "sent")).await.unwrap();
    let lost = s.lose_answers();
    let mut message = note_to_bob(&s, "with a job");
    message.record = Some(crate::app::RecordJob {
        target: RecordTarget::new(items(), b"n1"),
        tag: b"sent".to_vec(),
    });
    let (owed, _) = app.send(message).await.unwrap();
    lost.found();
    assert!(app.outbox_record(&owed).await.is_some());
    // The copy of `sent` is queued now, after `owed`.
    s.w.clock.advance_ms(1);
    let before = s.peer.received().len();
    for id in [&owed, &sent] {
        app.queue_again(id).await.unwrap();
        assert!(matches!(
            app.delivery(id).await.unwrap(),
            Some(crate::app::Delivery::Queued {
                tries: 0,
                last_error: None,
                ..
            })
        ));
    }
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received()[before..], [owed, sent]);
}

/// Four recipients whose Homeserver doesn't answer, each read taking 3.6 s, and messages to them
/// older than one to another that was tried as well. All were written to before, so nothing
/// but their Homeservers is asked. From the pass after the one that finds them away, a flush
/// tries the other message first and waits for none of the four.
#[tokio::test]
async fn test_flush_outbox_waits_for_no_recipient_that_cant_be_read() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, latent) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let mut away = Vec::new();
    for name in ["carol", "dave", "erin", "frank"] {
        away.push(s.slow_failing_counterparty(&app, &store, name, 0).await);
    }
    let bob = s.w.bob.public();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.peer.set_staged(true);
    let mut ids = queue_to(&s, &mut app, &away).await;
    ids.extend(queue_to(&s, &mut app, &[bob]).await);
    s.flush_while_more(&mut app).await;
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    for pubky in &away {
        s.w.homeserver
            .remove(*pubky, pubky_dispatch_core::records::IDENTITY_PATH);
        latent.ms.lock().unwrap().insert(*pubky, 3_600);
    }
    let requests = s.router.log().len();
    let started = s.w.clock.now_ms();
    assert!(app.flush_outbox().await.unwrap().more);
    assert_eq!(tries(&app, &ids).await, [2, 2, 2, 2, 1]);
    assert_eq!(s.w.clock.now_ms() - started, 3_600);
    assert_eq!(s.sent_since(requests), Vec::<String>::new());
    assert!(!app.flush_outbox().await.unwrap().more);
    s.peer.set_staged(false);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!((&report.done[..], report.more), (&ids[4..], true));
    assert_eq!(tries(&app, &ids[..4]).await, [2; 4]);
    assert_eq!(s.w.clock.now_ms() - started, 3_600);
    assert!(!app.flush_outbox().await.unwrap().more);
    assert_eq!(tries(&app, &ids[..4]).await, [3; 4]);
    assert_eq!(s.w.clock.now_ms() - started, 2 * 3_600);
}

/// The messages an app tried while it was offline itself, one to a recipient that can't be
/// reached either: the first flush once it is back looks up both kinds, and all but that one
/// go in the first pass.
#[tokio::test]
async fn test_flush_outbox_after_an_outage_sends_every_message_that_can_go() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, latent) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = s.slow_failing_counterparty(&app, &store, "carol", 0).await;
    let (first, _) = app.send(note_to(carol, "first")).await.unwrap();
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    network(&s, false);
    let mut ids = vec![first];
    ids.extend(queue_to(&s, &mut app, &[s.w.bob.public(); 5]).await);
    s.flush_while_more(&mut app).await;
    assert_eq!(tries(&app, &ids).await, [2, 1, 1, 1, 1, 1]);
    network(&s, true);
    s.w.homeserver
        .remove(carol, pubky_dispatch_core::records::IDENTITY_PATH);
    latent.ms.lock().unwrap().insert(carol, 3_600);
    let started = s.w.clock.now_ms();
    assert_eq!(s.flush_all(&mut app, 2).await, ids[1..]);
    assert_eq!(tries(&app, &ids[..1]).await, [3]);
    assert_eq!(s.w.clock.now_ms() - started, 3_600);
}

/// The order of a pass over new messages, some that keep failing and some to recipients that
/// can't be read: no flush tries one of the last kind with others, and the pass ends with each
/// message tried once. A recipient that can be read again goes with the others in the pass
/// after.
#[tokio::test]
async fn test_flush_outbox_pass_over_a_mix_ends_with_each_message_tried_once() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let (mut app, _) = s
        .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let [dave, erin] = ["dave", "erin"].map(|name| identity(name).public());
    let carol = s.slow_failing_counterparty(&app, &store, "carol", 0).await;
    let bob = s.w.bob.public();
    // The copy held of bob routes his message, and he counts as one that can't be read.
    app.send(note_to_bob(&s, "first")).await.unwrap();
    s.w.clock.advance_ms(crate::app::DOC_CACHE_MS);
    let path = pubky_dispatch_core::records::IDENTITY_PATH;
    let published = s.w.homeserver.file(bob, path).unwrap();
    s.w.homeserver.remove(bob, path);
    s.peer.set_staged(true);
    let earlier = queue_to(&s, &mut app, &[dave, carol, bob, erin, carol]).await;
    s.flush_while_more(&mut app).await;
    let new = queue_to(&s, &mut app, &[carol; 5]).await;
    let all = [&new[..], &earlier[..]].concat();
    let passes: [&[&[usize]]; 3] = [
        &[&[0, 1, 2, 3], &[4, 6, 9], &[5, 7, 8]],
        // Bob can be read again from here on, which his try shows.
        &[&[6, 9, 0, 1], &[2, 3, 4], &[5, 7, 8]],
        &[&[6, 7, 9, 0], &[1, 2, 3, 4], &[5, 8]],
    ];
    let mut expected = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1];
    for (n, flushes) in passes.iter().enumerate() {
        if n == 1 {
            s.w.homeserver.put(bob, path, published.clone());
        }
        for (at, tried) in flushes.iter().enumerate() {
            let more = app.flush_outbox().await.unwrap().more;
            assert_eq!(more, at + 1 < flushes.len());
            tried.iter().for_each(|n| expected[*n] += 1);
            assert_eq!(tries(&app, &all).await, expected, "{n} {at}");
        }
    }
}

/// A store an earlier version wrote, its pass kept as the last and the first message tried and
/// its messages without the pass that tried them: the pass begins again, and ends.
#[tokio::test]
async fn test_flush_outbox_begins_the_pass_of_an_earlier_version_again() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.peer.set_staged(true);
    let ids = queue_to(&s, &mut app, &[s.w.bob.public(); 6]).await;
    app.flush_outbox().await.unwrap();
    let mut tx = app.tx().unwrap();
    for id in &ids {
        let key = format!("out/{id}");
        let mut item: Map<String, serde_json::Value> =
            app.reader().get(&key).await.unwrap().unwrap();
        item.remove("pass");
        tx.put(&key, &item).unwrap();
    }
    let next = json!({"last": [2, ids[3]], "pass_first": [1, ids[0]], "open": true});
    tx.put("outnext", &next).unwrap();
    app.commit(tx).await.unwrap();
    assert_eq!(tries(&app, &ids).await, [1, 1, 1, 1, 0, 0]);
    assert!(app.flush_outbox().await.unwrap().more);
    assert!(!app.flush_outbox().await.unwrap().more);
    assert_eq!(tries(&app, &ids).await, [2, 2, 2, 2, 1, 1]);
}

/// A flush cut short while it sends, as by the end of the process, leaves the message to the
/// same pass, which the next flush goes on with: it tries none the pass tried before.
#[tokio::test]
async fn test_flush_outbox_tries_a_message_cut_short_again_in_its_pass() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = s.slow_failing_counterparty(&app, &store, "carol", 0).await;
    let failing = queue_to(&s, &mut app, &[carol]).await;
    let ids = queue_to(&s, &mut app, &[s.w.bob.public()]).await;
    let gate = Gate::over(s.peer.transport());
    gate.set(|mode| mode.paused = true);
    s.router
        .add(PEER_ORIGIN, Arc::clone(&gate) as Arc<dyn Transport>);
    {
        let mut flush = Box::pin(app.flush_outbox());
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..100 {
            assert!(flush.as_mut().poll(&mut cx).is_pending());
        }
    }
    gate.set(|mode| mode.paused = false);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, ids);
    assert!(!report.more);
    assert_eq!(tries(&app, &failing).await, [1]);
}

/// A message whose try ends for want of the service time counts no try, and still isn't taken
/// for one never tried: a host that flushes while a flush says more ends.
#[tokio::test]
async fn test_flush_outbox_without_the_service_time_ends_its_pass() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut ids = Vec::new();
    for n in 0..6 {
        s.w.clock.advance_ms(1);
        let signed = app.sign_message(note_to_bob(&s, &format!("n{n}"))).unwrap();
        ids.push(app.queue_stored(signed.plaintext()).await.unwrap());
    }
    s.w.clock
        .advance_ms(crate::app::provider::FRESH_SERVICE_TIME_MS + 1);
    let down = SlowFailing {
        clock: Arc::clone(&s.w.clock),
        ms: 0,
    };
    s.router.add(ORIGIN, Arc::new(down) as Arc<dyn Transport>);
    assert_eq!(s.flush_while_more(&mut app).await, 2);
    assert_eq!(tries(&app, &ids).await, [0; 6]);
}

// -------------------------------------------------------------------------------------
// Checks: owed identity deliveries before the outbox, and passes under way

/// A Dispatch that takes `ms` of the app's clock for each request, then fails to connect.
struct SlowFailing {
    clock: Arc<crate::clock::TestClock>,
    ms: u64,
}

impl Transport for SlowFailing {
    fn send(&self, _: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            self.clock.advance_ms(self.ms);
            Err(TransportError::Connect("down".into()))
        })
    }
}

impl Setup {
    /// The app in `store` wrote to `pubky`'s Dispatch just now, which holds an older own
    /// `identity.json`.
    async fn mark_recent(&self, app: &App, store: &Arc<MemoryStore>, pubky: &[u8; 32]) {
        let ns = crate::store::client_namespace(&app.app_id());
        let mut tx = crate::app::state::Tx::new(&ns);
        crate::app::directory::put_peer(
            &mut tx,
            pubky,
            &crate::app::directory::PeerDispatch {
                known_version: Some(1),
                last_sent_ms: Some(self.w.clock.now_ms()),
            },
        )
        .unwrap();
        tx.commit(&crate::store::StoreHandle::inline(
            Arc::clone(store) as Arc<dyn StateStore>
        ))
        .await
        .unwrap();
    }

    /// A counterparty `name` whose Dispatch takes `ms` for each request and fails, recent for
    /// the app in `store`. Returns its Pubky ID.
    async fn slow_failing_counterparty(
        &self,
        app: &App,
        store: &Arc<MemoryStore>,
        name: &str,
        ms: u64,
    ) -> [u8; 32] {
        let key = identity(name);
        let pubky = key.public();
        let origin = format!("https://{name}.example");
        let published = PeerDispatch::new(
            key,
            &origin,
            Arc::clone(&self.w.clock),
            Arc::clone(&self.w.homeserver),
        );
        published
            .add_app(
                "shop",
                &AppSpec::new(&["sample-a"]),
                &["sample.note"],
                false,
            )
            .unwrap();
        self.router.add(
            &origin,
            Arc::new(SlowFailing {
                clock: Arc::clone(&self.w.clock),
                ms,
            }) as Arc<dyn Transport>,
        );
        self.mark_recent(app, store, &pubky).await;
        pubky
    }

    /// An own `identity.json` that removes an app, taken by `app`.
    async fn remove_an_app(&self, app: &mut App) {
        let now = self.w.clock.now_ms();
        self.w.next_doc(|body| {
            body.removed.push(RemovedApp {
                app_id: [9; 16],
                distrust_from: now,
            })
        });
        app.refresh_identity().await.unwrap();
    }

    /// One trigger of the host: flush while a flush says more.
    async fn flush_while_more(&self, app: &mut App) -> usize {
        for flushes in 1..=10 {
            if !app.flush_outbox().await.unwrap().more {
                return flushes;
            }
        }
        panic!("still more after 10 flushes");
    }
}

/// A record job owed while a slow Dispatch that keeps failing is owed the own `identity.json`:
/// the owed delivery spends each flush's budget before the outbox. The message's try, record
/// job included, goes whole in the joint pass, so the host's triggers have the record written.
#[tokio::test]
async fn test_flush_outbox_record_job_behind_a_slow_failing_peer_is_written() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    s.slow_failing_counterparty(&app, &store, "carol", 25_000)
        .await;
    s.remove_an_app(&mut app).await;
    let target = RecordTarget::new(items(), b"n1");
    let signed = app
        .sign_message(note_to_bob(&s, "hello"))
        .unwrap()
        .with_record(crate::app::RecordJob {
            target: target.clone(),
            tag: b"sent".to_vec(),
        });
    let msg_id = app.queue_signed(signed).await.unwrap();
    let key = app.record_key(&target).unwrap();
    for _ in 0..5 {
        s.flush_while_more(&mut app).await;
        s.w.clock.advance_ms(60_000);
    }
    assert!(
        matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(crate::app::Delivery::Accepted { .. })
        ),
        "delivered"
    );
    assert!(
        app.shared_record(&key).await.unwrap().is_some(),
        "the record job owed is written within five triggers"
    );
}

/// The same record job, its counterparty's Dispatch still written to (recent) all along:
/// it isn't given up at the retention without a single try of its write.
#[tokio::test]
async fn test_flush_outbox_record_job_behind_a_slow_failing_peer_isnt_given_up() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let carol = s
        .slow_failing_counterparty(&app, &store, "carol", 25_000)
        .await;
    s.remove_an_app(&mut app).await;
    let target = RecordTarget::new(items(), b"n1");
    let signed = app
        .sign_message(note_to_bob(&s, "hello"))
        .unwrap()
        .with_record(crate::app::RecordJob {
            target: target.clone(),
            tag: b"sent".to_vec(),
        });
    let msg_id = app.queue_signed(signed).await.unwrap();
    s.flush_while_more(&mut app).await;
    let Some(crate::app::Delivery::Accepted { accepted_at_ms }) =
        app.delivery(&msg_id).await.unwrap()
    else {
        panic!("accepted");
    };
    // The host flushes once a day for the 30 days of the retention.
    for day in 1..=30u64 {
        s.w.clock
            .set_ms(accepted_at_ms + day * pubky_dispatch_core::records::DAY_MS);
        s.mark_recent(&app, &store, &carol).await;
        s.flush_while_more(&mut app).await;
    }
    let dropped = app
        .unacknowledged_events()
        .await
        .unwrap()
        .iter()
        .any(|e| matches!(e, AppEvent::RecordJobDropped { msg_id: m, .. } if *m == msg_id));
    let key = app.record_key(&target).unwrap();
    assert!(
        !dropped || app.shared_record(&key).await.unwrap().is_some(),
        "the record job was given up without its write ever being tried"
    );
}

/// The worst case of a flush: the budget and one unit started within it. Two owed
/// deliveries of the own `identity.json` and one message, each request 25 s: the first
/// delivery is the flush's one unit, and the rest wait for the next flushes of the loop.
#[tokio::test]
async fn test_flush_outbox_worst_case_is_the_budget_and_one_unit() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    s.slow_failing_counterparty(&app, &store, "carol", 25_000)
        .await;
    s.slow_failing_counterparty(&app, &store, "dave", 25_000)
        .await;
    s.remove_an_app(&mut app).await;
    app.queue(note_to_bob(&s, "n0")).await.unwrap();
    s.slow_peer(25_000);
    let started = s.w.clock.now_ms();
    let report = app.flush_outbox().await.unwrap();
    let took = s.w.clock.now_ms() - started;
    assert!(
        took <= crate::app::DEFAULT_CALL_BUDGET_MS + 25_000,
        "the budget and one unit past it, took {took} ms"
    );
    // The message waits for the rest of the pass, in the same loop.
    let mut done = report.done.clone();
    let mut more = report.more;
    while more {
        let report = app.flush_outbox().await.unwrap();
        done.extend(report.done.iter().cloned());
        more = report.more;
    }
    assert_eq!(done.len(), 1, "delivered in the same loop");
}

/// A pass under way survives a restart, its first message leaving the outbox, and a message
/// queued meanwhile: the next flush tries only what the pass hasn't reached, the new message
/// included, and ends it; the flush after starts a new pass after the last one tried.
#[tokio::test]
async fn test_flush_outbox_pass_survives_a_restart_and_changes_under_way() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..6 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    assert!(app.flush_outbox().await.unwrap().more);
    assert_eq!(tries(&app, &ids).await, [1, 1, 1, 1, 0, 0]);
    // The pass's first message is delivered on its own.
    s.peer.set_staged(false);
    assert!(matches!(
        app.flush_message(&ids[0]).await.unwrap(),
        Some(crate::app::Delivery::Accepted { .. })
    ));
    s.peer.set_staged(true);
    s.w.clock.advance_ms(1);
    ids.push(app.queue(note_to_bob(&s, "n6")).await.unwrap());
    drop(app);
    let env = s.w.signer.env_with(
        Arc::clone(&store) as Arc<dyn StateStore>,
        Arc::clone(&s.router) as Arc<dyn Transport>,
    );
    let mut app = App::load(
        env,
        s.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap();
    let report = app.flush_outbox().await.unwrap();
    assert!(!report.more, "{report:?}");
    assert_eq!(tries(&app, &ids[1..]).await, [1, 1, 1, 1, 1, 1]);
    let report = app.flush_outbox().await.unwrap();
    assert!(report.more, "{report:?}");
    assert_eq!(tries(&app, &ids[1..]).await, [2, 2, 2, 2, 1, 1]);
}

/// Two messages whose tries fail, each past the time budget, then a healthy one: one
/// trigger's loop "flush while more" delivers the healthy one, each tried once.
#[tokio::test]
async fn test_flush_outbox_two_slow_failures_then_a_healthy_message_in_one_loop() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut ids = Vec::new();
    for n in 0..3 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    s.slow_peer(25_000);
    for _ in 0..2 {
        s.peer.fail_next(
            "inbox",
            pubky_dispatch_core::http::ErrorCode::Unavailable,
            json!(null),
        );
    }
    let mut done = Vec::new();
    let mut flushes = 0;
    loop {
        flushes += 1;
        let report = app.flush_outbox().await.unwrap();
        done.extend(report.done.iter().cloned());
        if !report.more {
            break;
        }
        assert!(flushes < 10, "the loop settles");
    }
    assert_eq!(done, vec![ids[2].clone()]);
    assert_eq!(tries(&app, &ids[..2]).await, [1, 1]);
    assert_eq!(flushes, 3);
}

/// Held messages make no request and don't count: a flush of six held messages ends the
/// pass at once.
#[tokio::test]
async fn test_flush_outbox_held_messages_end_the_pass_without_a_request() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..6 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    app.hold_queued(&s.w.bob.public()).await.unwrap();
    let from = s.router.log().len();
    let report = app.flush_outbox().await.unwrap();
    assert!(!report.more, "{report:?}");
    assert!(
        !s.router.log()[from..]
            .iter()
            .any(|line| line.contains(PEER_ORIGIN)),
        "no request to bob's Dispatch"
    );
    assert_eq!(tries(&app, &ids).await, [0; 6]);
}

/// Three slow Dispatches that keep failing are owed the own `identity.json`, each spending a
/// flush's budget, and four messages wait on a Dispatch that answers `503 staged`: a host
/// that flushes while a flush says more stops after one pass, each message tried once.
#[tokio::test]
async fn test_flush_outbox_while_more_tries_each_message_once_with_owed_peers() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    for name in ["carol", "dave", "erin"] {
        s.slow_failing_counterparty(&app, &store, name, 25_000)
            .await;
    }
    s.remove_an_app(&mut app).await;
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..4 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    let mut flushes = 0;
    while app.flush_outbox().await.unwrap().more {
        flushes += 1;
        assert!(flushes < 50, "the loop settles");
    }
    flushes += 1;
    assert_eq!(
        tries(&app, &ids).await,
        [1, 1, 1, 1],
        "each message tried once in one loop, of {flushes} flushes"
    );
}

/// A message to a new counterparty whose reply grant's batch was kept, its answer
/// lost: the host's flushes alone, with no read, still have it delivered.
#[tokio::test]
async fn test_flush_outbox_message_behind_its_kept_reply_grant_goes_without_a_read() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    let (msg_id, delivery) = app.send(note_to_bob(&s, "hello")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Queued { .. }),
        "{delivery:?}"
    );
    assert_eq!(
        app.kept_batches().await.unwrap().len(),
        1,
        "the entry is kept"
    );
    for _ in 0..3 {
        s.w.clock.advance_ms(60_000);
        s.flush_while_more(&mut app).await;
    }
    let delivery = app.delivery(&msg_id).await.unwrap();
    assert!(
        matches!(delivery, Some(crate::app::Delivery::Accepted { .. })),
        "{delivery:?}, kept {}",
        app.kept_batches().await.unwrap().len()
    );
}

/// Three slow failing Dispatches owed the own `identity.json` and four messages answered
/// `503`. A joint pass under way across a restart, with a Dispatch newly owed and a message
/// queued after the pass began: the host's loop tries each Dispatch and each message of the
/// pass once, the new message with them, and leaves the new Dispatch to the next pass, which
/// tries every one once more.
#[tokio::test]
async fn test_flush_outbox_joint_pass_across_a_restart_with_newcomers() {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s
        .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
        .await;
    let slow = ["carol", "dave", "erin"];
    for name in slow {
        s.slow_failing_counterparty(&app, &store, name, 25_000)
            .await;
    }
    s.remove_an_app(&mut app).await;
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..4 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    let requests = |name: &str| {
        let origin = format!("https://{name}.example");
        s.router
            .log()
            .iter()
            .filter(|line| line.contains(&origin))
            .count()
    };
    assert!(app.flush_outbox().await.unwrap().more);
    // After the pass began: a Dispatch newly owed, by a second removal, and a new message.
    s.slow_failing_counterparty(&app, &store, "frank", 25_000)
        .await;
    let now = s.w.clock.now_ms();
    s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [8; 16],
            distrust_from: now,
        })
    });
    app.refresh_identity().await.unwrap();
    s.w.clock.advance_ms(1);
    ids.push(app.queue(note_to_bob(&s, "n4")).await.unwrap());
    drop(app);
    let env = s.w.signer.env_with(
        Arc::clone(&store) as Arc<dyn StateStore>,
        Arc::clone(&s.router) as Arc<dyn Transport>,
    );
    let mut app = App::load(
        env,
        s.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap();
    let mut flushes = 1;
    while app.flush_outbox().await.unwrap().more {
        flushes += 1;
        assert!(flushes < 20, "the loop settles");
    }
    assert_eq!(tries(&app, &ids).await, [1; 5], "{flushes} flushes");
    for name in slow {
        assert_eq!(requests(name), 1, "{name}");
    }
    assert_eq!(
        requests("frank"),
        0,
        "the new Dispatch waits for the next pass"
    );
    s.flush_while_more(&mut app).await;
    assert_eq!(tries(&app, &ids).await, [2; 5]);
    for name in slow {
        assert_eq!(requests(name), 2, "{name}");
    }
    assert_eq!(requests("frank"), 1);
}

/// A delivery answered `409 stale_key` once its round's budget has passed: the reseal waits
/// for the next try, which reseals and delivers. The message stays queued, not failed, and
/// is sent once.
#[tokio::test]
async fn test_flush_outbox_stale_key_past_the_round_budget_is_resolved_by_the_next_try() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, delivery) = app.send(note_to_bob(&s, "one")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    // Bob rotates; the cached directory still names the old key.
    s.peer.rotate(0).unwrap();
    let slow = s.slow_peer(21_000);
    let (second, delivery) = app.send(note_to_bob(&s, "two")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Queued { .. }),
        "{delivery:?}"
    );
    slow.ms.store(1_000, std::sync::atomic::Ordering::SeqCst);
    s.w.clock.advance_ms(60_000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![second.clone()], "{report:?}");
    assert_eq!(
        s.peer.received().iter().filter(|m| **m == second).count(),
        1
    );
}

/// A message whose reply grant is owed behind a batch kept while the account was
/// frozen: no entry is kept behind it, since its settlement may hold the message. The pass
/// that sends that batch again writes the entry and delivers the message.
#[tokio::test]
async fn test_flush_outbox_message_entry_waits_for_the_kept_batch_ahead() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let freeze = s.freeze();
    s.w.clock.advance_ms(1_000);
    app.submit_batch(reply_grant([10; 32])).await.unwrap_err();
    s.w.clock.advance_ms(1_000);
    let msg_id = app.queue(note_to_bob(&s, "hello")).await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1, "no entry kept");
    s.w.dispatch.unfreeze(&freeze).unwrap();
    s.w.clock.advance_ms(60_000);
    s.flush_while_more(&mut app).await;
    assert!(
        matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(crate::app::Delivery::Accepted { .. })
        ),
        "the pass that sends the batch ahead writes the entry and delivers"
    );
    assert!(app.kept_batches().await.unwrap().is_empty());
}

/// A kept batch whose resend takes 25 s and fails, sent again first in every pass: the
/// messages of each pass still go, each once, in the same loop.
#[tokio::test]
async fn test_flush_outbox_slow_failing_kept_batch_starves_no_message() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, delivery) = app.send(note_to_bob(&s, "first")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    for _ in 0..12 {
        s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
    }
    app.submit_batch(reply_grant([10; 32])).await.unwrap_err();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    s.peer.set_staged(true);
    let mut ids = Vec::new();
    for n in 0..3 {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to_bob(&s, &format!("n{n}"))).await.unwrap());
    }
    s.slow(25_000);
    for round in 1..=2u64 {
        s.w.clock.advance_ms(60_000);
        let flushes = s.flush_while_more(&mut app).await;
        assert_eq!(tries(&app, &ids).await, [round; 3], "{flushes} flushes");
    }
    assert_eq!(app.kept_batches().await.unwrap().len(), 1, "still kept");
}

/// The same with bob's Dispatch slow at every try, so no round ever has time to reseal: the
/// key the `409 stale_key` named is taken when the reseal is skipped, and the next try's
/// first attempt seals to it and delivers.
#[tokio::test]
async fn test_flush_outbox_stale_key_skipped_every_time_is_sealed_at_the_next_try() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, delivery) = app.send(note_to_bob(&s, "one")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    s.peer.rotate(0).unwrap();
    s.slow_peer(21_000);
    let (second, delivery) = app.send(note_to_bob(&s, "two")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Queued { .. }),
        "{delivery:?}"
    );
    s.w.clock.advance_ms(60_000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![second.clone()], "{report:?}");
    assert_eq!(
        s.peer.received().iter().filter(|m| **m == second).count(),
        1
    );
}

/// `409 identity_needed` once the round's budget has passed: the next try delivers the own
/// `identity.json` once, on its first attempt, then the message; a later send delivers it
/// no more.
#[tokio::test]
async fn test_flush_outbox_identity_needed_past_the_round_budget_is_delivered_once_next_try() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, delivery) = app.send(note_to_bob(&s, "one")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    let peers_puts = || {
        s.peer
            .routes()
            .iter()
            .filter(|route| *route == "PUT peers")
            .count()
    };
    let slow = s.slow_peer(21_000);
    s.peer.fail_next(
        "inbox",
        pubky_dispatch_core::http::ErrorCode::IdentityNeeded,
        json!(null),
    );
    let before = peers_puts();
    let (second, delivery) = app.send(note_to_bob(&s, "two")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Queued { .. }),
        "{delivery:?}"
    );
    assert_eq!(peers_puts(), before, "no redelivery past the round's time");
    slow.ms.store(1_000, std::sync::atomic::Ordering::SeqCst);
    s.w.clock.advance_ms(60_000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![second.clone()], "{report:?}");
    assert_eq!(peers_puts(), before + 1, "delivered once at the next try");
    let (_, delivery) = app.send(note_to_bob(&s, "three")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    assert_eq!(peers_puts(), before + 1, "not again");
    assert_eq!(
        s.peer.received().iter().filter(|m| **m == second).count(),
        1
    );
}

/// The process dies between taking the keys a `409 stale_key` named and dropping the
/// envelope: the item keeps its old envelope, and the next try is refused again, reseals
/// within its own round and delivers once.
#[tokio::test]
async fn test_flush_outbox_stale_key_skip_cut_before_the_drop_is_delivered_once() {
    use crate::store::{Fault as StoreFault, FaultStore};
    let s = Setup::new(false);
    let faulty = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut app = s
        .join_on("wallet", Arc::clone(&faulty) as Arc<dyn StateStore>)
        .await;
    let (_, delivery) = app.send(note_to_bob(&s, "one")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    // Sealed under bob's old key, its first try answered `503 staged`.
    s.peer.set_staged(true);
    let (second, _) = app.send(note_to_bob(&s, "two")).await.unwrap();
    s.peer.set_staged(false);
    s.peer.rotate(0).unwrap();
    let slow = s.slow_peer(21_000);
    faulty.fail_put_once(format!("out/{second}").as_bytes());
    let error = app.flush_outbox().await.unwrap_err();
    assert!(matches!(error, crate::app::AppError::Store(_)), "{error:?}");
    slow.ms.store(1_000, std::sync::atomic::Ordering::SeqCst);
    s.w.clock.advance_ms(60_000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![second.clone()], "{report:?}");
    assert_eq!(
        s.peer.received().iter().filter(|m| **m == second).count(),
        1
    );
}

/// A Dispatch answering `409 stale_key` to every append: each try sends a bounded number of
/// appends, and the message stays queued.
#[tokio::test]
async fn test_flush_outbox_stale_key_every_time_is_bounded_per_try() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (_, delivery) = app.send(note_to_bob(&s, "one")).await.unwrap();
    assert!(
        matches!(delivery, crate::app::Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    for _ in 0..40 {
        s.peer.fail_next(
            "inbox",
            pubky_dispatch_core::http::ErrorCode::StaleKey,
            json!(null),
        );
    }
    let appends = || {
        s.peer
            .routes()
            .iter()
            .filter(|route| *route == "POST inbox")
            .count()
    };
    let msg_id = app.queue(note_to_bob(&s, "two")).await.unwrap();
    for _ in 0..3 {
        let before = appends();
        s.w.clock.advance_ms(60_000);
        app.flush_outbox().await.unwrap();
        assert!(
            appends() - before <= 3,
            "{} appends in one try",
            appends() - before
        );
        assert!(matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(crate::app::Delivery::Queued { .. })
        ));
    }
}

/// The stack a send runs on in `test_send_runs_on_a_small_stack`. A debug build of a send,
/// with its service on the same thread, measured on macOS arm64 at 438 KiB (Rust
/// 1.100.0), 486 KiB (1.91.1) and 502 KiB (1.98.1); before its futures were boxed where
/// they are made, 774 KiB and 1,030 KiB. This leaves 40% over the largest for platforms
/// whose debug frames are larger, such as Linux x86_64. An overflow aborts the whole test
/// binary, before the thread's join can report it.
const SEND_STACK_BYTES: usize = 704 * 1024;

#[test]
fn test_send_runs_on_a_small_stack() {
    // In a debug build, one send of a note to another identity, accepted there, on a
    // thread of `SEND_STACK_BYTES`: the app is joined on an ordinary thread, so only the
    // send runs on the small one.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let s = Setup::new(false);
    let app = runtime.block_on(s.join("wallet"));
    let to = s.w.bob.public();
    let mut app = std::thread::Builder::new()
        .stack_size(SEND_STACK_BYTES)
        .spawn(move || {
            let mut app = app;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut body = Map::new();
                    body.insert("text".into(), json!("done"));
                    let (_, delivery) = app
                        .send(OutgoingMessage::new(to, "sample.note", body))
                        .await
                        .unwrap();
                    assert!(matches!(delivery, crate::app::Delivery::Accepted { .. }));
                });
            app
        })
        .unwrap()
        .join()
        .expect("the send runs within the stack");
    runtime.block_on(app.receive(None)).unwrap();
}

#[test]
fn test_flush_with_a_record_job_runs_on_a_one_mebibyte_stack() {
    // In a debug build, one flush of the outbox that delivers a queued note and writes its
    // record job in the same try, on a 1 MiB thread: the app is joined and the note queued
    // on an ordinary thread, so only the flush runs on the small one. It needed 624 KiB in a
    // debug build and 144 KiB in a release one, macOS arm64, Rust 1.100.0. An overflow aborts
    // the whole test binary, before the thread's join can report it.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let s = Setup::new(false);
    let mut app = runtime.block_on(s.join("wallet"));
    let target = RecordTarget::new(items(), b"n1");
    let signed = app
        .sign_message(note_to_bob(&s, "hello"))
        .unwrap()
        .with_record(crate::app::RecordJob {
            target: target.clone(),
            tag: b"sent".to_vec(),
        });
    let msg_id = runtime.block_on(app.queue_signed(signed)).unwrap();
    let app = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            let mut app = app;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let report = app.flush_outbox().await.unwrap();
                    assert!(!report.more, "{report:?}");
                });
            app
        })
        .unwrap()
        .join()
        .expect("the flush runs within the stack");
    assert!(matches!(
        runtime.block_on(app.delivery(&msg_id)).unwrap(),
        Some(crate::app::Delivery::Accepted { .. })
    ));
    let key = app.record_key(&target).unwrap();
    assert!(runtime.block_on(app.shared_record(&key)).unwrap().is_some());
    assert!(
        runtime.block_on(app.outbox_record(&msg_id)).is_none(),
        "every job done"
    );
}
