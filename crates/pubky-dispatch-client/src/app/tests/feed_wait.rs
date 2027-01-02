//! Waiting for the feed with a handle that doesn't hold the app (Dispatch wire 7.4.4): what it
//! wakes with, the position and the wait it sends, a Dispatch that refuses every wait, the
//! held read across a recovery in place, dropping it at each await, and a host that writes
//! and sends while it waits. Then the read's per-call budgets, which keep a read short: the
//! kept batches it sends again and the pages of an owed listing.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::{OpKind, Position};
use pubky_dispatch_core::records::{
    DAY_MS, Freeze, FreezeBody, Inbox, ReceiveKeyBody, ReceiveKeyRecord, RemovedApp,
};
use pubky_dispatch_core::scopes::Permission;
use serde_json::{Map, json};

use super::held_reads::Recording;
use super::shared_flows::{ItemsProtocol, items, value};
use super::*;
use crate::app::{
    AppError, AppEvent, FeedWait, KEPT_RESENDS_PER_READ, LISTING_PAGES_PER_READ, LeaveMode,
    LeaveReport, MAX_PAUSE_MS, MAX_WAIT_SECONDS, MIN_PAUSE_MS, OpBatch, OutgoingMessage,
    RecordTarget, ReplyGrantOnRelease, UPKEEP_READ_MS, WaitPace, Woken,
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
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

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
    pub(super) peer: Arc<PeerDispatch>,
    shop: [u8; 16],
    gate: Arc<Gate>,
    pub(super) router: Arc<Router>,
    pub(super) protocol: Arc<ItemsProtocol>,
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

    /// The app's own Dispatch, as [`Setup::new`] routes it.
    pub(super) fn own_dispatch(&self) -> Arc<dyn Transport> {
        Arc::clone(&self.gate) as Arc<dyn Transport>
    }

    pub(super) async fn join_on(&self, name: &str, store: Arc<dyn StateStore>) -> App {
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

    pub(super) async fn join(&self, name: &str) -> App {
        self.join_on(name, Arc::new(MemoryStore::new())).await
    }

    /// A settled app whose protocol files each note ([`ItemsProtocol::files_notes`]).
    async fn filing(&self) -> App {
        let mut app = self.join("wallet").await;
        app.know(&self.w.bob.public()).await;
        self.settle(&mut app).await;
        self.protocol.files_notes.store(true, Relaxed);
        app
    }

    /// What an app of alice's opens its store with again.
    fn env(&self) -> AppEnv {
        let store = Arc::new(MemoryStore::new());
        let router = Arc::clone(&self.router) as Arc<dyn Transport>;
        self.w.signer.env_with(store, router)
    }

    /// Alice's account is recovered in place, and its sequence starts again.
    fn recover(&self) {
        let key = self.w.dispatch.service_key();
        let prev = self.w.dispatch.identity_doc().unwrap().hash();
        let next = self.w.signer.sign_next(|body| {
            body.generation = 2;
            body.inbox = Inbox::new(ORIGIN, key);
            body.recovery_from = Some(1);
        });
        self.w
            .dispatch
            .recover_in_place(&next.unwrap(), prev)
            .unwrap();
    }

    /// A note from bob's shop to `to`.
    pub(super) fn note(&self, to: [u8; 16]) -> u64 {
        self.note_saying(to, "hello")
    }

    fn note_saying(&self, to: [u8; 16], text: &str) -> u64 {
        let body = json!({ "text": text });
        self.peer
            .send_to(&self.w.dispatch, self.shop, "sample.note", body, &[to])
            .unwrap()
            .0
    }

    /// A notice from alice's other app `phone` to `to`: an entry that applies nothing, so
    /// its cursor move is deferred.
    fn notice(&self, phone: &App, to: [u8; 16]) -> u64 {
        super::flows::notice(&self.w, phone, to, "hi").0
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

/// The host's loop of reads and waits until a wait is quiet, the time of each wait that had
/// nothing to show passing on the clock: the reads it made, and its requests.
async fn reads_until_quiet(s: &Setup, app: &mut App) -> (usize, usize) {
    let before = s.router.log().len();
    for reads in 1..=10 {
        assert!(!app.receive_known(None).await.unwrap().more);
        let wait = app.feed_wait(MAX_WAIT_SECONDS);
        let asked = u64::from(wait.seconds()) * 1000;
        match wait.wait().await {
            Woken::Ready => {}
            Woken::Quiet => return (reads, s.router.log().len() - before),
            _ => {
                s.w.clock.advance_ms(asked);
            }
        }
    }
    panic!("no wait is quiet");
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
pub(super) fn snapshot(app: &App, store: &MemoryStore) -> (Vec<crate::store::KeyValue>, String) {
    let stored = store.scan(app.session.ns(), b"", None, u32::MAX).unwrap();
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

/// The records and claims a read writes for the messages it takes wake no wait: the host reads
/// once for them (Dispatch wire 7.4.4, "Passing own writes").
#[tokio::test]
async fn test_feed_wait_passes_what_a_read_wrote_for_its_messages() {
    let s = Setup::new(false);
    let mut app = s.filing().await;
    for notes in [1, 2] {
        for _ in 0..notes {
            s.note(app.app_id());
        }
        let applied = s.w.dispatch.applied().len();
        let counts = reads_until_quiet(&s, &mut app).await;
        assert_eq!(s.w.dispatch.applied().len(), applied + 2 * notes);
        assert_eq!(counts, (1, 2 + notes), "{notes} notes: reads, requests");
        assert_eq!(
            s.gate.last("after"),
            format!("1:{}", s.w.dispatch.tip_seq())
        );
    }
}

/// What comes around the writes of a read's effect.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Around {
    /// A note right behind them.
    NoteBehind,
    /// A note between what the read was shown and the first of them.
    NoteBefore,
    /// Another own app's write there.
    OwnAppBefore,
    /// Another own app's write between those for one note and those for the next.
    OwnAppBetween,
    /// The host's own write behind them.
    HostWrite,
    /// The effect wrote something else than a record or a claim.
    OtherWrite,
}

/// A wait passes only the writes that directly follow what the read was shown: it ends at once
/// for whatever else is there, and the next read gets it.
#[tokio::test]
async fn test_feed_wait_ends_at_once_for_what_is_around_a_reads_writes() {
    use Around::*;
    for around in [
        NoteBehind,
        NoteBefore,
        OwnAppBefore,
        OwnAppBetween,
        HostWrite,
        OtherWrite,
    ] {
        let s = Setup::new(false);
        let phone = s.w.other_app("phone", &Permission::ALL);
        let mut app = s.filing().await;
        let me = app.app_id();
        let deny = {
            let dispatch = Arc::clone(&s.w.dispatch);
            Box::new(move || {
                let deny = OpKind::DenyPut { pubky: [9; 32] };
                dispatch.app_op(&phone, deny).unwrap();
            })
        };
        let came = Arc::new(Mutex::new(Vec::new()));
        let shown = s.note(me);
        let mut while_filing = std::collections::VecDeque::new();
        match around {
            NoteBefore => {
                let (peer, dispatch) = (Arc::clone(&s.peer), Arc::clone(&s.w.dispatch));
                let (shop, came) = (s.shop, Arc::clone(&came));
                while_filing.push_back(Box::new(move || {
                    let body = json!({ "text": "hello" });
                    let sent = peer.send_to(&dispatch, shop, "sample.note", body, &[me]);
                    came.lock().unwrap().push(sent.unwrap().0);
                }) as Box<dyn FnOnce() + Send>);
            }
            OwnAppBefore => while_filing.push_back(deny),
            OwnAppBetween => {
                s.note(me);
                while_filing.push_back(Box::new(|| {}));
                while_filing.push_back(deny);
            }
            OtherWrite => s.protocol.files_notes.store(false, Relaxed),
            NoteBehind | HostWrite => {}
        }
        *s.protocol.while_filing.lock().unwrap() = while_filing;
        let report = app.receive_known(None).await.unwrap();
        assert!(received(&report.events).contains(&shown), "{around:?}");
        let written = s.w.dispatch.tip_seq();
        match around {
            NoteBehind => came.lock().unwrap().push(s.note(me)),
            HostWrite => {
                let target = RecordTarget::new(items(), b"host");
                app.put_record(&target, &value(&["host"]), vec![])
                    .await
                    .unwrap();
            }
            _ => {}
        }
        assert_eq!(app.feed_wait(25).wait().await, Woken::Ready, "{around:?}");
        // Only where all of the writes directly follow what was shown does the wait pass them.
        let passed = matches!(around, NoteBehind | HostWrite);
        let after = s.gate.last("after");
        assert_eq!(
            after == format!("1:{written}"),
            passed,
            "{around:?}: {after}"
        );
        let report = app.receive_known(None).await.unwrap();
        let came = came.lock().unwrap().clone();
        assert_eq!(received(&report.events), came, "{around:?}");
    }
}

/// What the next read has to do beside reading the feed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Owed {
    /// Try an entry stored locally again.
    StoredEntry,
    /// Try an entry held behind the cursor again.
    HeldEntry,
    /// Go on with a reconciliation.
    Reconciliation,
    /// Read to the feed's end after a restored app's cursor move.
    RestoredChain,
    /// Read what another device with the same cursor did.
    SharedCursor,
}

/// While the next read has something else to do, a wait ends at once for the writes too.
#[tokio::test]
async fn test_feed_wait_ends_for_a_reads_writes_while_a_read_is_owed() {
    use super::peers::Sender;
    use crate::app::state::RestorePending;
    use Owed::*;
    for owed in [
        StoredEntry,
        HeldEntry,
        Reconciliation,
        RestoredChain,
        SharedCursor,
    ] {
        let s = Setup::new(false);
        let mut app = s.filing().await;
        let me = app.app_id();
        let pending = |app: &App| app.state.chain.as_ref().unwrap().restore;
        let mut waiting = None;
        match owed {
            StoredEntry => waiting = Some(s.note_saying(me, "after")),
            HeldEntry => {
                let carol = Sender::new(&s.w, "carol");
                s.w.homeserver.set_down(true);
                waiting = Some(carol.note(&s.w, me));
            }
            Reconciliation | RestoredChain => {
                let backup = app.backup().await.unwrap();
                drop(app);
                app = App::restore(s.env(), s.protocol.clone(), World::config(), &backup)
                    .await
                    .unwrap();
                while app.receive_known(None).await.unwrap().more {}
                if owed == RestoredChain {
                    app.end_reconcile_all().await.unwrap();
                    assert_eq!(pending(&app), Some(RestorePending::Cursor));
                } else {
                    app.flush_cursor().await.unwrap();
                    while app.receive_known(None).await.unwrap().more {}
                    assert_eq!(pending(&app), None);
                }
            }
            SharedCursor => app.set_multi_device(true).await.unwrap(),
        }
        assert_eq!(app.reconcile_mode(), owed == Reconciliation);
        let shown = s.note(me);
        let applied = s.w.dispatch.applied().len();
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(received(&report.events), [shown], "{owed:?}");
        assert!(s.w.dispatch.applied().len() > applied, "{owed:?}");
        assert_eq!(app.feed_wait(25).wait().await, Woken::Ready, "{owed:?}");
        assert_eq!(s.gate.last("after"), format!("1:{shown}"), "{owed:?}");

        s.w.homeserver.set_down(false);
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(
            received(&report.events),
            Vec::from_iter(waiting),
            "{owed:?}"
        );
        assert_eq!(pending(&app), None, "{owed:?}");
    }
}

/// An effect whose answer was lost is settled by the next read, which the wait asks for at once.
/// That read is shown the writes itself.
#[tokio::test]
async fn test_feed_wait_reads_at_once_after_the_answer_to_a_reads_writes_was_lost() {
    let s = Setup::new(false);
    let mut app = s.filing().await;
    let shown = s.note(app.app_id());
    s.w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    app.receive_known(None).await.unwrap_err();
    let (sent, written) = (s.gate.waits().len(), s.w.dispatch.tip_seq());
    assert!(written > shown);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    assert_eq!(s.gate.waits().len(), sent, "no wait was sent");
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(received(&report.events), [shown]);
    assert_eq!(s.w.dispatch.tip_seq(), written, "applied once");
    // The read was shown the writes, and only their deferred cursor move is left.
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    assert_eq!(s.gate.last("after"), format!("1:{written}"));
}

/// After a recovery in place the sequence starts again. Writes of the earlier one pass nothing
/// there, though their positions follow what the read was shown.
#[tokio::test]
async fn test_feed_wait_passes_no_writes_of_an_earlier_generation() {
    let s = Setup::new(false);
    let mut app = s.filing().await;
    let me = app.app_id();
    s.recover();
    app.receive_known(None).await.unwrap();
    app.end_reconcile_all().await.unwrap();
    s.settle(&mut app).await;
    let restore = app.state.chain.as_ref().unwrap().restore;
    assert!(!app.reconcile_mode() && restore.is_none());
    let read_through = s.w.dispatch.tip_seq();
    let writes = crate::app::wait::EffectWrites {
        generation: 1,
        first: read_through + 1,
        last: read_through + 2,
    };
    app.feed.set_effect_writes(Some(writes));
    let came = s.note(me);
    assert_eq!(app.feed_wait(25).wait().await, Woken::Ready);
    assert_eq!(s.gate.last("after"), format!("2:{read_through}"));
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(received(&report.events), [came]);
}

/// A wait passes a read's writes unread, and the upkeep read still comes. A service that went back
/// behind them is found by the next read, whether or not others' writes took their positions.
#[tokio::test]
async fn test_feed_wait_leaves_a_fork_behind_a_reads_writes_to_the_next_read() {
    use crate::app::Alarm;
    for others in [0, 2, 3] {
        let s = Setup::new(false);
        let phone = s.w.other_app("phone", &Permission::ALL);
        let mut app = s.filing().await;
        let shown = s.note(app.app_id());
        app.receive_known(None).await.unwrap();
        assert_eq!(s.w.dispatch.tip_seq(), shown + 2);
        assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
        s.w.clock.advance_ms(UPKEEP_READ_MS);
        assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
        assert_eq!(s.gate.last("after"), format!("1:{}", shown + 2));

        s.w.dispatch.roll_back_to(shown);
        for n in 0..others {
            let deny = OpKind::DenyPut { pubky: [n; 32] };
            s.w.dispatch.app_op(&phone, deny).unwrap();
        }
        let error = app.receive_known(None).await.unwrap_err();
        let rollback = matches!(error, AppError::Alarm(Alarm::Rollback { .. }));
        assert!(rollback, "{others}: {error:?}");
    }
}

/// A kept batch that was refused for a rate goes by itself on a quiet feed: a wait that ends after
/// the `retry_after` is a read.
#[tokio::test]
async fn test_feed_wait_reads_once_a_kept_batch_may_go() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (path, after) = ("/ops".to_owned(), 0);
    s.w.dispatch.fail_next(Fault::Unanswered { path, after });
    let deny = OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] });
    app.submit_batch(deny).await.unwrap_err();
    s.w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    app.receive(None).await.unwrap();
    let retry_ms = crate::testing::SCRIPTED_RETRY_AFTER_S * 1000;
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    s.w.clock.advance_ms(retry_ms - 25_000);
    assert_eq!(app.feed_wait(25).wait().await, Woken::ReadNow);
    s.w.clock.advance_ms(25_000);
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    s.settle(&mut app).await;
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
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
            assert!(app.state.commit.alarm.is_none());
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
    let env = app.env_for_test();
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
    let sent = s.gate.waits().len();
    s.recover();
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

/// [`reply_grant`] on a condition that holds: a write sends one such batch again before its own, and
/// not a few ([`crate::app::KEPT_RESENDS_PER_WRITE`]).
fn conditional_grant(pubky: [u8; 32]) -> OpBatch {
    reply_grant(pubky).when(Condition::ServerTimeIn {
        start: Some(0),
        end: Some(u64::MAX),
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
    let freeze = s.freeze();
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
    use crate::app::KeptBatchesLeft;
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
        let left = app.send_kept_batches().await.unwrap();
        let more = sent < 5;
        assert_eq!(left == KeptBatchesLeft::More, more, "{left:?}");
        assert_eq!(left == KeptBatchesLeft::Nothing, !more, "{left:?}");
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
    use crate::app::{KeptBatchesLeft, Refusal};
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let lost = s.lose_answers();
    app.submit_batch(reply_grant([10; 32])).await.unwrap_err();
    let mut tx = app.tx().unwrap();
    tx.put("sent/unread", &json!({})).unwrap();
    app.commit(tx).await.unwrap();
    let left = app.send_kept_batches().await.unwrap();
    assert_eq!(left, KeptBatchesLeft::Unsent);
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
    // A `missed` item owes a listing; with one record a page, each record takes a page.
    // The first read lists as many as its page budget after the item and stops there; the
    // next lists as many more before the feed, and hands nothing over either; the third
    // lists the last two and only then takes the entry after the item.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let budget = LISTING_PAGES_PER_READ as usize;
    let records = 2 * budget + 2;
    for n in 0..records {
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
    for read in 1..=2 {
        let report = app.receive_known(None).await.unwrap();
        assert!(report.more && !report.stopped, "read {read}: {report:?}");
        assert_eq!(pages() - before, read * budget, "read {read}");
        assert!(received(&report.events).is_empty(), "{:?}", report.events);
        assert!(app.listing_owed().await.unwrap());
    }
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.more);
    assert_eq!(pages() - before, records, "the listing goes on, not again");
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
    // First the missing key stops the walk at the missed item. Next it prevents
    // a walk altogether. Neither pass establishes coverage or waits on the feed.
    let during = app.receive_known(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    assert!(!during.more && !during.stopped, "{during:?}");
    assert!(during.held_cursor.is_some());
    assert!(during.coverage.is_none());
    assert_eq!(app.feed.next_wait(), crate::app::wait::NextWait::Later);
    let before = app.receive_known(None).await.unwrap();
    assert!(waits_for_key(&before), "{:?}", before.events);
    assert!(!before.more && !before.stopped, "{before:?}");
    assert_eq!(before.held_cursor, None);
    assert!(before.coverage.is_none());
    assert_eq!(app.feed.next_wait(), crate::app::wait::NextWait::Later);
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
    app.feed.set_next_wait(crate::app::wait::NextWait::From(
        crate::app::wait::WaitFrom {
            position: behind,
            again: false,
        },
    ));
    assert_eq!(app.feed_wait(25).wait().await, Woken::Quiet);
    assert_eq!(s.gate.last("after"), cursor.to_string());
}

#[tokio::test]
async fn test_feed_wait_on_a_frozen_account_is_read_now() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.settle(&mut app).await;
    s.freeze();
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
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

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
    let budget = LISTING_PAGES_PER_READ as usize;
    let records = 2 * budget + 2;
    for n in 0..records {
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
    assert_eq!(pages() - before, budget);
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
    assert_eq!(pages() - before, records, "the listing goes on, not again");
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
        let freeze = s.freeze();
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
async fn test_receive_that_reads_the_whole_feed_rotates_with_other_work_left() {
    // The read gets to the feed's end, and says `more` only for a kept batch past its budget: a
    // due rotation goes. So it does with an entry held, whose sender wasn't asked yet.
    for held in [false, true] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        s.note(app.app_id());
        app.receive_known(None).await.unwrap();
        s.w.clock.advance_ms(DAY_MS);
        if held {
            super::peers::Sender::new(&s.w, "carol").note(&s.w, app.app_id());
        } else {
            let freeze = s.freeze();
            for n in 10..15u8 {
                app.submit_batch(reply_grant([n; 32])).await.unwrap_err();
            }
            s.w.dispatch.unfreeze(&freeze).unwrap();
        }
        let report = app.receive(None).await.unwrap();
        assert_eq!(report.more, !held, "{:?}", report.events);
        assert_eq!(report.senders_awaited, usize::from(held));
        assert_eq!(app.receive_key_numbers(), [0, 1]);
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
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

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
    pub(super) fn sent_since(&self, from: usize) -> Vec<String> {
        self.router.log()[from..]
            .iter()
            .filter(|line| line.contains(ORIGIN))
            .cloned()
            .collect()
    }

    /// Freeze alice's account, so every write is kept and answered `410 moved`.
    pub(super) fn freeze(&self) -> Freeze {
        self.freeze_again(2)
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
            .submit_batch(conditional_grant([n + 10; 32]))
            .await
            .unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    let before = allow_puts(&s.w).len();
    let error = app
        .submit_batch(conditional_grant([13; 32]))
        .await
        .unwrap_err();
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
        app.submit_batch(conditional_grant([n; 32]))
            .await
            .unwrap_err();
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    for n in 20..26u8 {
        s.w.clock.advance_ms(1_000);
        let error = app
            .submit_batch(conditional_grant([n; 32]))
            .await
            .unwrap_err();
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
        app.submit_batch(conditional_grant([n; 32]))
            .await
            .unwrap_err();
    }
    s.w.dispatch.unfreeze(&freeze).unwrap();
    s.w.clock.advance_ms(1_000);
    let error = app
        .submit_batch(conditional_grant([12; 32]))
        .await
        .unwrap_err();
    assert!(kept_behind(&error), "{error:?}");
    let again = s.freeze_again(3);
    s.w.clock.advance_ms(1_000);
    let error = app
        .submit_batch(conditional_grant([13; 32]))
        .await
        .unwrap_err();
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
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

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
    let peer = s.w.bob.public();
    app.queue(note_to_bob(&s, "hello")).await.unwrap();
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
pub(super) async fn tries(app: &App, ids: &[String]) -> Vec<u64> {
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
}

#[tokio::test]
async fn test_flush_outbox_tries_every_message_once_in_order() {
    // Six messages to bob, whose Dispatch answers `503 staged`: each flush tries each of them
    // once. Once it serves, the next flush delivers them all, in the order they were queued and
    // each once, however long bob's Dispatch takes.
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.peer.set_staged(true);
    let ids = queue_to(&s, &mut app, &[s.w.bob.public(); 6]).await;
    for flush in 1..=2 {
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.queued, ids, "{report:?}");
        assert_eq!(tries(&app, &ids).await, [flush; 6]);
    }
    s.peer.set_staged(false);
    s.slow_peer(9_000);
    assert_eq!(app.flush_outbox().await.unwrap().done, ids);
    assert_eq!(s.peer.received(), ids);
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
    /// How long after its begin a read of these ends, by the clock.
    pub(super) slow_ms: Mutex<std::collections::HashMap<[u8; 32], u64>>,
    /// The reads under way, and the most there were at once.
    pub(super) under_way: Mutex<(usize, usize)>,
}

/// One read under way.
pub(super) struct UnderWay<'a>(&'a Mutex<(usize, usize)>);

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
    /// Count one more request under way until the result is dropped.
    pub(super) fn one_under_way(&self) -> impl Drop + Send + '_ {
        UnderWay::new(&self.under_way)
    }

    fn pause_after(&self, identity: [u8; 32], gate: Arc<Gate>) {
        *self.pauses.lock().unwrap() = Some((identity, gate));
    }
}

impl crate::app::HomeserverReader for Latent {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let ms = self.ms.lock().unwrap().get(&identity).copied();
        Box::pin(async move {
            let _under_way = UnderWay::new(&self.under_way);
            let began_ms = self.clock.now_ms();
            if let Some(ms) = ms {
                let ends = self.clock.now_ms() + ms;
                tokio::task::yield_now().await;
                self.clock.set_ms(ends.max(self.clock.now_ms()));
            }
            let answer = self.inner.get(identity, path, limit_ms).await;
            let slow_ms = self.slow_ms.lock().unwrap().get(&identity).copied();
            let took_ms = || self.clock.now_ms().saturating_sub(began_ms);
            while *self.hangs.lock().unwrap() == Some(identity)
                || self.silent.lock().unwrap().contains(&identity)
                || slow_ms.is_some_and(|slow_ms| took_ms() < slow_ms)
            {
                let took_ms = took_ms();
                if limit_ms.is_some_and(|limit_ms| took_ms >= limit_ms) {
                    return Err(TransportError::Timeout);
                }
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
pub(super) fn note_to(to: [u8; 32], text: &str) -> OutgoingMessage {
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
            slow_ms: Mutex::default(),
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
pub(super) async fn queue_to(s: &Setup, app: &mut App, to: &[[u8; 32]]) -> Vec<String> {
    let mut ids = Vec::new();
    for pubky in to {
        s.w.clock.advance_ms(1);
        ids.push(app.queue(note_to(*pubky, "hello")).await.unwrap());
    }
    ids
}

/// Four recipients that publish no `identity.json`, each read taking 3.6 s: a flush waits for
/// one read, not four, and reads each once. Nothing of it is kept but that each message was
/// tried: the next flush reads them again.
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
        app.flush_outbox().await.unwrap();
        assert_eq!(s.w.clock.now_ms() - started, 3_600);
        assert_eq!(to.map(|pubky| s.reads_of(&pubky)), [flush; 4]);
        assert_eq!(tries(&app, &ids).await, [1; 4]);
    }
}

/// A recipient of several messages of one flush is read once, and one whose copy is fresh not at
/// all.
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
    assert_eq!(report.done, [ids[1].clone()]);
    assert_eq!([carol, dave, erin].map(|p| s.reads_of(&p)), [1, 1, 1]);
    assert_eq!(s.reads_of(&bob), bob_reads);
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

/// Loaded again, the app looks at its own entry once before it asks for the four recipients of a
/// flush, not once for each. When its Dispatch gives no answer it asks nobody, the messages stay
/// queued untried, and the next flush begins with the own entry again. When the Dispatch shows
/// nothing of the app, it asks them all the same, and looks once more before its first write, a
/// reply grant.
#[tokio::test]
async fn test_flush_outbox_looks_at_the_own_entry_once_before_its_lookups() {
    for silent in [true, false] {
        let s = Setup::new(false);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (mut app, _) = s.join_latent(Arc::clone(&store)).await;
        let to = ["carol", "dave", "erin", "frank"].map(|name| identity(name).public());
        let ids = queue_to(&s, &mut app, &to).await;
        drop(app);
        let (mut app, _) = s.load_latent(store).await;
        if silent {
            let silent = SlowFailing {
                clock: Arc::clone(&s.w.clock),
                ms: 10_000,
            };
            s.router.add(ORIGIN, Arc::new(silent) as Arc<dyn Transport>);
        } else {
            s.w.dispatch.fail_next(Fault::Error {
                path: "directory".into(),
                code: ErrorCode::NotCurrent,
                current: Value::Null,
            });
        }
        let looks = |from| {
            let sent = s.sent_since(from);
            sent.iter()
                .filter(|line| line.contains("directory"))
                .count()
        };
        let (requests, started) = (s.router.log().len(), s.w.clock.now_ms());
        app.flush_outbox().await.unwrap();
        assert_eq!(looks(requests), if silent { 1 } else { 2 });
        if silent {
            assert_eq!(s.sent_since(requests).len(), 1);
            assert_eq!(s.w.clock.now_ms() - started, 10_000);
            assert_eq!(to.map(|pubky| s.reads_of(&pubky)), [0; 4]);
            assert_eq!(tries(&app, &ids).await, [0; 4]);
            s.router
                .add(ORIGIN, Arc::clone(&s.gate) as Arc<dyn Transport>);
            let requests = s.router.log().len();
            app.flush_outbox().await.unwrap();
            assert_eq!(looks(requests), 1);
        }
        assert_eq!(to.map(|pubky| s.reads_of(&pubky)), [1; 4]);
        assert_eq!(tries(&app, &ids).await, [1; 4]);
    }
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
    let outer = app.peer_requests.begin_reads();
    app.peer_identity(&carol, false).await.unwrap_err();
    app.peer_identity(&carol, true).await.unwrap_err();
    app.ask_to_connect(&carol).await.unwrap_err();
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
/// document the store can't take counts as not read: their messages stay queued, and the
/// others' go.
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
    assert_eq!(report.queued, ids[..2], "{report:?}");
    assert_eq!(report.done, ids[2..], "{report:?}");
    assert!(
        app.take_events().iter().any(
            |e| matches!(e, AppEvent::PeerEquivocation { identity, .. } if *identity == carol)
        )
    );
    // One known to equivocate isn't read again right after.
    let reads = s.reads_of(&carol);
    app.flush_outbox().await.unwrap();
    assert_eq!(s.reads_of(&carol), reads);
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

/// A message queued again counts as never tried, and goes with the next flush.
#[tokio::test]
async fn test_flush_outbox_sends_a_message_queued_again() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let (sent, _) = app.send(note_to_bob(&s, "sent")).await.unwrap();
    app.queue_again(&sent).await.unwrap();
    assert!(matches!(
        app.delivery(&sent).await.unwrap(),
        Some(crate::app::Delivery::Queued {
            tries: 0,
            last_error: None,
            ..
        })
    ));
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received(), [sent.clone(), sent]);
}

/// The messages an app tried while it was offline itself, one to a recipient that can't be
/// reached either: the first flush once it is back sends all but that one, and waits for one
/// read of that recipient.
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
    app.flush_outbox().await.unwrap();
    assert_eq!(tries(&app, &ids).await, [1; 6]);
    network(&s, true);
    s.w.homeserver
        .remove(carol, pubky_dispatch_core::records::IDENTITY_PATH);
    latent.ms.lock().unwrap().insert(carol, 3_600);
    let started = s.w.clock.now_ms();
    assert_eq!(app.flush_outbox().await.unwrap().done, ids[1..]);
    assert_eq!(tries(&app, &ids[..1]).await, [1]);
    assert_eq!(s.w.clock.now_ms() - started, 3_600);
}

/// A flush cut short while it sends, as by the end of the process, leaves its messages to the
/// next flush, and counts no try of the one it was sending.
#[tokio::test]
async fn test_flush_outbox_cut_short_leaves_its_messages_to_the_next() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let ids = queue_to(&s, &mut app, &[s.w.bob.public(); 2]).await;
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
    assert_eq!(tries(&app, &ids).await, [0, 0]);
    gate.set(|mode| mode.paused = false);
    assert_eq!(app.flush_outbox().await.unwrap().done, ids);
}

/// Six messages that need the service time, and an own Dispatch that gives no answer: a flush
/// asks it once, not once for each, and every message stays queued, untried.
#[tokio::test]
async fn test_flush_outbox_asks_a_silent_own_dispatch_once() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let mut ids = Vec::new();
    for n in 0..6 {
        s.w.clock.advance_ms(1);
        let signed = app.sign_message(note_to_bob(&s, &format!("n{n}"))).unwrap();
        ids.push(
            app.queue_stored(signed.plaintext(), ReplyGrantOnRelease::IfOwed, true)
                .await
                .unwrap(),
        );
    }
    s.w.clock
        .advance_ms(crate::app::provider::FRESH_SERVICE_TIME_MS + 1);
    let down = SlowFailing {
        clock: Arc::clone(&s.w.clock),
        ms: 10_000,
    };
    s.router.add(ORIGIN, Arc::new(down) as Arc<dyn Transport>);
    for _ in 0..2 {
        let started = s.w.clock.now_ms();
        app.flush_outbox().await.unwrap();
        assert_eq!(s.w.clock.now_ms() - started, 10_000);
        assert_eq!(tries(&app, &ids).await, [0; 6]);
    }
    assert!(s.peer.received().is_empty());
}

// -------------------------------------------------------------------------------------
// The deliveries of the own `identity.json` owed, and requests that fail

/// A Dispatch that takes `ms` of the app's clock for each request, then fails to connect.
pub(super) struct SlowFailing {
    clock: Arc<crate::clock::TestClock>,
    ms: u64,
}

impl SlowFailing {
    pub(super) fn new(s: &Setup, ms: u64) -> Self {
        Self {
            clock: Arc::clone(&s.w.clock),
            ms,
        }
    }
}

impl Transport for SlowFailing {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        Box::pin(Arc::clone(&self.clock).sleep(ms))
    }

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
    pub(super) async fn remove_an_app(&self, app: &mut App) {
        let now = self.w.clock.now_ms();
        self.w.next_doc(|body| {
            body.removed.push(RemovedApp {
                app_id: [9; 16],
                distrust_from: now,
            })
        });
        app.refresh_identity().await.unwrap();
    }
}

/// Three Dispatches that keep failing, each after 25 s, are owed the own `identity.json`, and
/// messages wait for bob: a flush delivers the messages, and asks each of the three once.
#[tokio::test]
async fn test_flush_outbox_asks_each_dispatch_owed_the_identity_once() {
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
    let requests = |name: &str| {
        let origin = format!("https://{name}.example");
        let log = s.router.log();
        log.iter().filter(|line| line.contains(&origin)).count()
    };
    for flush in 1..=2 {
        let ids = queue_to(&s, &mut app, &[s.w.bob.public(); 2]).await;
        assert_eq!(app.flush_outbox().await.unwrap().done, ids);
        assert_eq!(slow.map(requests), [flush; 3]);
    }
}

/// Two messages refused for now, each after 25 s, then one that isn't: one flush delivers it,
/// each tried once.
#[tokio::test]
async fn test_flush_outbox_goes_on_after_messages_that_fail() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let ids = queue_to(&s, &mut app, &[s.w.bob.public(); 3]).await;
    s.slow_peer(25_000);
    for _ in 0..2 {
        s.peer
            .fail_next("inbox", ErrorCode::Unavailable, json!(null));
    }
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, ids[2..]);
    assert_eq!(tries(&app, &ids[..2]).await, [1, 1]);
}

/// Held messages make no request and count no try.
#[tokio::test]
async fn test_flush_outbox_asks_nothing_for_held_messages() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    let ids = queue_to(&s, &mut app, &[bob; 6]).await;
    app.hold_queued(&bob).await.unwrap();
    let from = s.router.log().len();
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, ids);
    assert_eq!(s.router.log()[from..], Vec::<String>::new());
    assert_eq!(tries(&app, &ids).await, [0; 6]);
}

/// A message to a new counterparty whose reply grant's batch was kept, its answer
/// lost: the host's flushes alone, with no read, still have it delivered.
#[tokio::test]
async fn test_flush_outbox_message_behind_its_kept_reply_grant_goes_without_a_read() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.w.dispatch.fail_next(crate::testing::Fault::LoseAnswer {
        path: "/ops".into(),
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
        app.flush_outbox().await.unwrap();
    }
    let delivery = app.delivery(&msg_id).await.unwrap();
    assert!(
        matches!(delivery, Some(crate::app::Delivery::Accepted { .. })),
        "{delivery:?}, kept {}",
        app.kept_batches().await.unwrap().len()
    );
}

/// A delivery answered `409 stale_key` by a Dispatch that takes long for each request: the same
/// try seals it again to the key named, and it is sent once.
#[tokio::test]
async fn test_flush_outbox_stale_key_is_resolved_in_the_same_try_however_slow() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    app.send(note_to_bob(&s, "one")).await.unwrap();
    // Bob rotates; the cached directory still names the old key.
    s.peer.rotate(0).unwrap();
    s.slow_peer(21_000);
    let ids = queue_to(&s, &mut app, &[s.w.bob.public()]).await;
    assert_eq!(app.flush_outbox().await.unwrap().done, ids);
    assert_eq!(s.peer.received()[1..], ids);
}

/// A message whose reply grant is owed behind a batch kept while the account was
/// frozen: no entry is kept behind it, since its settlement may hold the message. The flush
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
    app.flush_outbox().await.unwrap();
    assert!(
        matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(crate::app::Delivery::Accepted { .. })
        ),
        "the flush that sends the batch ahead writes the entry and delivers"
    );
    assert!(app.kept_batches().await.unwrap().is_empty());
}

/// A kept batch whose resend takes 25 s and fails, sent again first by every flush: each
/// message is still tried.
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
        app.flush_outbox().await.unwrap();
        assert_eq!(tries(&app, &ids).await, [round; 3]);
    }
    assert_eq!(app.kept_batches().await.unwrap().len(), 1, "still kept");
}

/// `409 identity_needed` from a Dispatch that takes long for each request: the same try delivers
/// the own `identity.json` once, then the message. A later send delivers it no more.
#[tokio::test]
async fn test_flush_outbox_identity_needed_is_delivered_once_however_slow() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    app.send(note_to_bob(&s, "one")).await.unwrap();
    let deliveries = || {
        let routes = s.peer.routes();
        routes.iter().filter(|route| *route == "PUT peers").count()
    };
    s.slow_peer(21_000);
    s.peer
        .fail_next("inbox", ErrorCode::IdentityNeeded, json!(null));
    let before = deliveries();
    let ids = queue_to(&s, &mut app, &[s.w.bob.public(); 2]).await;
    assert_eq!(app.flush_outbox().await.unwrap().done, ids);
    assert_eq!(deliveries(), before + 1);
    assert_eq!(s.peer.received()[1..], ids);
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
    faulty.fail_put_once(format!("out/{second}").as_bytes());
    let error = app.flush_outbox().await.unwrap_err();
    assert!(matches!(error, crate::app::AppError::Store(_)), "{error:?}");
    s.w.clock.advance_ms(60_000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![second.clone()], "{report:?}");
    assert_eq!(
        s.peer.received().iter().filter(|m| **m == second).count(),
        1
    );
}

/// A Dispatch answering `409 stale_key` to every append: each try sends a bounded number of
/// appends, with at most one directory read before each, and the message stays queued. No
/// refused envelope goes again: the next try reads the directory before it seals.
#[tokio::test]
async fn test_flush_outbox_stale_key_every_time_is_bounded_per_try() {
    stale_key_every_time(&json!(null)).await;
    // Kids the service doesn't know, though the directory gives the same key again.
    stale_key_every_time(&json!({
        "receive_keys": [], "not_current": [], "added_apps": [], "apps_version": 1,
        "unknown_kids": [pubky_dispatch_core::enc::b64(&[7; 8])],
    }))
    .await;
}

async fn stale_key_every_time(current: &serde_json::Value) {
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
            current.clone(),
        );
    }
    let sent = |route: &str| s.peer.routes().iter().filter(|r| *r == route).count();
    let appends = || sent("POST inbox");
    let reads = || sent("GET directory");
    let msg_id = app.queue(note_to_bob(&s, "two")).await.unwrap();
    for round in 0..3 {
        let (before, read_before) = (appends(), reads());
        let asked = s.peer.routes().len();
        s.w.clock.advance_ms(60_000);
        app.flush_outbox().await.unwrap();
        let routes = s.peer.routes().split_off(asked);
        assert_eq!(
            routes.first().map(String::as_str),
            Some(if round == 0 {
                "POST inbox"
            } else {
                "GET directory"
            }),
            "round {round}: {routes:?}"
        );
        assert!(
            appends() - before <= 3,
            "{} appends in one try",
            appends() - before
        );
        assert!(
            reads() - read_before <= 3,
            "{} directory reads in one try",
            reads() - read_before
        );
        assert!(matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(crate::app::Delivery::Queued { .. })
        ));
    }
}

/// The app ends at each commit of a try whose every append is refused with `409 stale_key`:
/// once the last refused envelope is gone, the next flush reads the directory before it seals.
#[tokio::test]
async fn test_flush_outbox_last_stale_key_cut_at_any_commit_reads_the_directory_first() {
    use crate::store::{Fault as StoreFault, FaultStore};
    let mut dropped = 0;
    for n in 1.. {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let mut app = s.join_on("wallet", Arc::clone(&store)).await;
        let (_, delivery) = app.send(note_to_bob(&s, "one")).await.unwrap();
        assert!(
            matches!(delivery, crate::app::Delivery::Accepted { .. }),
            "{delivery:?}"
        );
        let msg_id = app.queue(note_to_bob(&s, "two")).await.unwrap();
        let id = app.app_id();
        drop(app);
        for _ in 0..3 {
            s.peer.fail_next("inbox", ErrorCode::StaleKey, json!(null));
        }
        let load = |store| {
            let env =
                s.w.signer
                    .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
            App::load(env, s.protocol.clone(), World::config(), id)
        };
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&store),
            StoreFault::StopAfter(n),
        ));
        let before = s.peer.routes().len();
        let flushed = async {
            let mut app = load(Arc::clone(&fault) as Arc<dyn StateStore>).await?;
            app.flush_outbox().await
        }
        .await;
        assert!(
            flushed.is_ok() || fault.stopped(),
            "commit {n}: {flushed:?}"
        );
        let routes = s.peer.routes().split_off(before);
        let refused = routes.iter().filter(|r| *r == "POST inbox").count();

        let mut app = load(store).await.unwrap();
        let row: serde_json::Value = app
            .reader()
            .get(&format!("out/{msg_id}"))
            .await
            .unwrap()
            .expect("the message stays queued");
        if refused == 3 && row["sealed"].is_null() {
            let before = s.peer.routes().len();
            s.w.clock.advance_ms(60_000);
            app.flush_outbox().await.unwrap();
            let routes = s.peer.routes().split_off(before);
            assert_eq!(routes, ["GET directory", "POST inbox"], "commit {n}");
            dropped += 1;
        }
        if !fault.stopped() {
            break;
        }
    }
    assert!(dropped > 1, "dropped at {dropped} commits");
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
fn test_flush_runs_on_a_one_mebibyte_stack() {
    // In a debug build, one flush of the outbox that delivers a queued note, on a 1 MiB
    // thread: the app is joined and the note queued on an ordinary thread, so only the flush
    // runs on the small one. An overflow aborts the whole test binary, before the thread's
    // join can report it.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let s = Setup::new(false);
    let mut app = runtime.block_on(s.join("wallet"));
    let msg_id = runtime
        .block_on(app.queue(note_to_bob(&s, "hello")))
        .unwrap();
    let app = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            let mut app = app;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    app.flush_outbox().await.unwrap();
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
    assert!(
        runtime.block_on(app.outbox_record(&msg_id)).is_none(),
        "delivered"
    );
}
