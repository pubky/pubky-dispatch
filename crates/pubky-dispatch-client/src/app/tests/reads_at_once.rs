//! Records and the signed lists read at the same time ([`App::read_at_once`]): one round, each
//! asked once, and each answer judged as if it had been read alone, whichever comes first.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Wake, Waker};

use futures_util::FutureExt;
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::records::CLOCK_TOLERANCE_MS;

use super::shared_flows::{items, value};
use super::*;
use crate::app::{
    Alarm, AppError, Collection, OpBatch, RecordContent, RecordRead, RecordTarget, Refusal,
    WaitingCalls,
};
use crate::client::Batch;
use crate::error::{ClientError, TransportError};
use crate::store::{Fault as StoreFault, FaultStore, KeyValue};
use crate::testing::Fault;
use crate::transport::{BoxFuture, Request, Response, Transport};

/// How often a request looks whether its turn has come. Past that it ends as a transport ends
/// one, so reads made one after the other fail instead of waiting forever.
const LOOKS: usize = 5_000;

/// How long each answer takes, and how much later the Dispatch gets the next request.
pub(super) const STEP_MS: u64 = 1_000;

type Between = Box<dyn FnOnce() + Send>;

/// What a test calls a request: its path, and for a batch of allow list entries the first byte of
/// the first one too.
fn name_of(request: &Request) -> String {
    let path = request.path_and_query.clone();
    let batch = Batch::from_body(request.body.clone()).ok();
    match batch.as_ref().and_then(|batch| batch.ops().first()) {
        Some(first) => match &first.body().kind {
            OpKind::AllowPut { pubky, .. } | OpKind::AllowDelete { pubky, .. } => {
                format!("{path}/{}", pubky[0])
            }
            _ => path,
        },
        None => path,
    }
}

/// The own Dispatch, which gets the requests of one call, and answers them, in a chosen order.
pub(super) struct Arrivals {
    inner: Arc<dyn Transport>,
    clock: Arc<TestClock>,
    /// The ends of the requests' names, in the order they are answered. None is before each of
    /// them was asked. Requests for anything else go through at once.
    order: Mutex<Vec<String>>,
    asked: Mutex<Vec<String>>,
    pub(super) answered: Mutex<usize>,
    /// How many are answered; the rest never are.
    pub(super) until: Mutex<usize>,
    /// Done before the request at this place in the order is answered.
    between: Mutex<Option<(usize, Between)>>,
    /// How long an answer takes: [`STEP_MS`] unless a test says otherwise.
    step_ms: AtomicU64,
    /// Nothing is ever answered, and no request wakes its caller to look again.
    silent: AtomicBool,
}

impl Arrivals {
    pub(super) fn arm(&self, order: &[&str]) {
        *self.order.lock().unwrap() = order.iter().map(|path| (*path).to_owned()).collect();
        self.asked.lock().unwrap().clear();
        *self.answered.lock().unwrap() = 0;
        *self.until.lock().unwrap() = usize::MAX;
    }

    pub(super) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// Whether the request at `place` is the next one to answer.
    fn turn_of(&self, place: usize) -> bool {
        let answered = *self.answered.lock().unwrap();
        self.asked.lock().unwrap().len() >= self.order.lock().unwrap().len()
            && answered == place
            && answered < *self.until.lock().unwrap()
    }
}

impl Transport for Arrivals {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let path = name_of(&request);
            self.asked.lock().unwrap().push(path.clone());
            if self.silent.load(Ordering::SeqCst) {
                return std::future::pending().await;
            }
            let place = {
                let order = self.order.lock().unwrap();
                order.iter().position(|end| path.ends_with(end.as_str()))
            };
            let Some(place) = place else {
                return self.inner.send(request).await;
            };
            let mut looks = 0;
            while !self.turn_of(place) {
                if looks == LOOKS {
                    return Err(TransportError::Timeout);
                }
                looks += 1;
                tokio::task::yield_now().await;
            }
            let between = self
                .between
                .lock()
                .unwrap()
                .take_if(|(before, _)| *before == place);
            if let Some((_, work)) = between {
                work();
            }
            let answer = self.inner.send(request).await;
            self.clock.advance_ms(self.step_ms.load(Ordering::SeqCst));
            *self.answered.lock().unwrap() += 1;
            answer
        })
    }
}

pub(super) fn target(name: &str) -> RecordTarget {
    RecordTarget::new(items(), name.as_bytes())
}

/// The wallet, which holds the records `a` and `b`, with its requests under `Arrivals`.
pub(super) struct Setup {
    pub(super) w: World,
    pub(super) app: App,
    pub(super) arrivals: Arc<Arrivals>,
    /// The ends of the paths of `a`, `b` and the lists.
    paths: [String; 3],
}

impl Setup {
    pub(super) async fn new(permissions: &[Permission]) -> Self {
        let w = World::new();
        let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
        Self::with_store(w, store, permissions).await
    }

    pub(super) async fn with_store(
        w: World,
        store: Arc<dyn StateStore>,
        permissions: &[Permission],
    ) -> Self {
        let inner = w.dispatch.transport();
        Self::through(w, store, inner, permissions).await
    }

    /// As [`Self::with_store`], with every request sent on through `inner`.
    pub(super) async fn through(
        w: World,
        store: Arc<dyn StateStore>,
        inner: Arc<dyn Transport>,
        permissions: &[Permission],
    ) -> Self {
        w.protocol.collections.lock().unwrap().push(items());
        let arrivals = Arc::new(Arrivals {
            inner,
            clock: Arc::clone(&w.clock),
            order: Mutex::default(),
            asked: Mutex::default(),
            answered: Mutex::default(),
            until: Mutex::new(usize::MAX),
            between: Mutex::default(),
            step_ms: AtomicU64::new(STEP_MS),
            silent: AtomicBool::default(),
        });
        let env = w
            .signer
            .env_with(store, Arc::clone(&arrivals) as Arc<dyn Transport>);
        let spec = AppSpec::new(&["sample-a"]).with_permissions(permissions);
        let request = w.signer.approve(&app_keys("wallet"), &spec).unwrap();
        let mut app = App::join(env, w.protocol.clone(), World::config(), request)
            .await
            .unwrap();
        for name in ["a", "b"] {
            app.put_record(&target(name), &value(&[name]), vec![])
                .await
                .unwrap();
        }
        app.receive(None).await.unwrap();
        let path = |name| format!("/records/{}", b64(&app.record_key(&target(name)).unwrap()));
        let paths = [path("a"), path("b"), "/allow".to_owned()];
        Self {
            w,
            app,
            arrivals,
            paths,
        }
    }

    /// Answer the requests for `a` (0), `b` (1) and the lists (2) in this order.
    fn arm(&self, order: [usize; 3]) {
        self.arrivals
            .arm(&order.map(|place| self.paths[place].as_str()));
    }

    /// Sign the next answer at this place with a head at `seq` of another chain.
    pub(super) fn fork(&self, place: usize, seq: u64) {
        self.w.dispatch.fail_next(Fault::Head {
            path: self.paths[place].clone(),
            at: Some(seq),
            forked: true,
        });
    }

    /// Do `work` before the request at `place` in the order is answered.
    pub(super) fn before(&self, place: usize, work: impl FnOnce() + Send + 'static) {
        *self.arrivals.between.lock().unwrap() = Some((place, Box::new(work)));
    }

    /// Before the request at `place` in the order is answered, set the clock of the Dispatch, which
    /// is the device's, to `now_ms`, also where it goes back.
    pub(super) fn set_clock_before(&self, place: usize, now_ms: u64) {
        self.set_times_before(place, now_ms, now_ms);
    }

    /// As [`Self::set_clock_before`], with `stamped_ms` as the last time the Dispatch stamped.
    fn set_times_before(&self, place: usize, now_ms: u64, stamped_ms: u64) {
        let (clock, dispatch) = (Arc::clone(&self.w.clock), Arc::clone(&self.w.dispatch));
        self.before(place, move || {
            clock.set_ms(now_ms);
            dispatch.lock().stamped_ms = stamped_ms;
        });
    }

    /// Start a read of both records and the lists, and drop it once `answered` of them are there.
    async fn read_and_drop(&mut self, answered: usize) {
        *self.arrivals.until.lock().unwrap() = answered;
        {
            let targets = both();
            let mut read = std::pin::pin!(self.app.read_at_once(&targets, true));
            for _ in 0..50 {
                assert!(read.as_mut().now_or_never().is_none());
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(*self.arrivals.answered.lock().unwrap(), answered);
    }

    fn asked(&self) -> Vec<String> {
        let mut asked = self.arrivals.asked();
        asked.sort();
        asked
    }

    /// Everything the app has stored.
    pub(super) fn stored(&self) -> Vec<KeyValue> {
        self.w
            .store
            .scan(self.app.session.ns(), b"", None, u32::MAX)
            .unwrap()
    }
}

/// Every order in which three requests can be answered.
pub(super) const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

fn ends_with(asked: &[String], paths: &[String]) -> bool {
    asked.len() == paths.len()
        && paths
            .iter()
            .all(|end| asked.iter().filter(|path| path.ends_with(end)).count() == 1)
}

fn both() -> [RecordTarget; 2] {
    [target("a"), target("b")]
}

/// A read that failed shows the copy held.
fn is_kept<T>(read: &Result<(RecordRead, T), AppError>) -> bool {
    matches!(read, Ok((RecordRead::Kept { .. }, _)))
}

fn is_fresh<T>(read: &Result<(RecordRead, T), AppError>, value_of: &[u8]) -> bool {
    matches!(read, Ok((RecordRead::Fresh(record), _))
        if matches!(&record.content, RecordContent::Value(value) if value == value_of))
}

/// None is answered before each was asked, each is asked once and nothing else is. The Dispatch
/// stamps them in the order it gets them, which is no order of theirs: no answer is held against
/// another's time.
#[tokio::test]
async fn test_reads_at_once_take_each_answer_in_any_order() {
    for order in ORDERS {
        let mut s = Setup::new(&Permission::ALL).await;
        let denied = [7; 32];
        s.app
            .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: denied }))
            .await
            .unwrap();
        s.arm(order);
        let start = s.w.clock.now_ms();
        let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
        assert_eq!(reads.len(), 2, "{order:?}");
        assert!(is_fresh(&reads[0], &value(&["a"])), "{order:?}: {reads:?}");
        assert!(is_fresh(&reads[1], &value(&["b"])), "{order:?}: {reads:?}");
        assert_eq!(lists.unwrap().unwrap().0.deny.len(), 1, "{order:?}");
        assert!(
            ends_with(&s.asked(), &s.paths),
            "{order:?}: {:?}",
            s.asked()
        );
        assert_eq!(s.app.alarm(), None, "{order:?}");
        // The newest of the times is the one the app holds.
        let newest = start + 2 * STEP_MS;
        assert_eq!(s.app.highest_service_time(), Some(newest), "{order:?}");
        s.app.receive(None).await.unwrap();
    }
}

/// The time of the service is measured when its answer comes, not once the last request ended.
#[tokio::test]
async fn test_reads_at_once_measure_the_clocks_when_the_answer_comes() {
    let mut s = Setup::new(&Permission::ALL).await;
    s.arm([0, 2, 1]);
    // The last request gets no answer, a minute after the newest answer came.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: s.paths[1].clone(),
        after: 0,
    });
    let clock = Arc::clone(&s.w.clock);
    *s.arrivals.between.lock().unwrap() = Some((2, Box::new(move || clock.advance_ms(60_000))));
    let (reads, _) = s.app.read_at_once(&both(), true).await.unwrap();
    assert!(is_kept(&reads[1]), "{reads:?}");
    // The Dispatch's clock is the device's. An answer takes a step to come.
    assert!(s.app.clock_skew_ms().unwrap() <= STEP_MS);
}

/// A time before one the app verified earlier is an alarm, whichever answer carries it.
#[tokio::test]
async fn test_reads_at_once_time_before_the_group_stops_the_app() {
    for low in 0..3 {
        let mut s = Setup::new(&Permission::ALL).await;
        let held = s.app.highest_service_time().unwrap();
        s.arm([0, 1, 2]);
        s.set_clock_before(low, held - 1);
        let error = s.app.read_at_once(&both(), true).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::ServiceTimeBackwards { highest, signed })
                if highest >= held && signed == held - 1),
            "{low}: {error:?}"
        );
        assert!(s.app.alarm().is_some(), "{low}");
    }
}

/// An answer stamped before another is an alarm only where the other was there when its request
/// went out. Else it was overtaken, and measures no clock.
#[tokio::test]
async fn test_reads_at_once_hold_an_answer_against_those_before_its_request() {
    for together in [true, false] {
        let mut s = Setup::new(&Permission::ALL).await;
        let paths = [s.paths[0].as_str(), s.paths[1].as_str()];
        // `a` is answered at once where it isn't in the order, before `b` is asked for.
        s.arrivals.arm(if together { &paths } else { &paths[1..] });
        s.w.clock.advance_ms(200_000);
        let first = s.w.clock.now_ms();
        s.set_clock_before(usize::from(together), first - 100_000);
        let read = s.app.read_at_once(&both(), false).await;
        if together {
            let (reads, _) = read.unwrap();
            assert!(is_fresh(&reads[1], &value(&["b"])), "{reads:?}");
            assert_eq!(s.app.alarm(), None);
            let time = s.app.state.commit.service_time.unwrap();
            assert_eq!(time.highest_ms, first);
            assert_eq!(time.offset_ms, Some(-i64::try_from(STEP_MS).unwrap()));
            assert_eq!(s.app.time_fresh_at.as_ref().unwrap().service_ms, first);
        } else {
            let error = read.unwrap_err();
            assert!(
                matches!(error, AppError::Alarm(Alarm::ServiceTimeBackwards { highest, signed })
                    if highest == first && signed == first - 100_000),
                "{error:?}"
            );
        }
    }
}

/// Of answers stamped at the same time the last to come measures the clocks: the device's went
/// ahead since the first, and holds an automatic attempt.
#[tokio::test]
async fn test_reads_at_once_measure_the_clocks_at_the_last_of_equal_times() {
    let mut s = Setup::new(&Permission::ALL).await;
    s.arrivals.arm(&[&s.paths[2], &s.paths[0]]);
    s.arrivals.step_ms.store(0, Ordering::SeqCst);
    let arrivals = Arc::clone(&s.arrivals);
    let ahead = 6 * 60_000;
    let late = move || arrivals.step_ms.store(ahead, Ordering::SeqCst);
    *s.arrivals.between.lock().unwrap() = Some((1, Box::new(late)));
    s.app.may_attempt(true).unwrap();
    let (reads, _) = s.app.read_at_once(&[target("a")], true).await.unwrap();
    assert!(is_fresh(&reads[0], &value(&["a"])), "{reads:?}");
    assert_eq!(s.app.clock_skew_ms(), Some(ahead));
    let held = s.app.may_attempt(true).unwrap_err();
    assert!(matches!(held, Refusal::NotNow(_)), "{held:?}");
}

/// A refusal without a head shows how late it is at the service, and measures no clock. The answer
/// stamped before it, which comes after it, does.
#[tokio::test]
async fn test_reads_at_once_measure_the_clocks_after_a_refusal_without_a_head() {
    let mut s = Setup::new(&Permission::ALL).await;
    s.arrivals.arm(&[&s.paths[1], &s.paths[0]]);
    s.w.clock.advance_ms(1_000);
    let refused_at = s.w.clock.now_ms();
    s.w.dispatch.fail_next(Fault::ErrorSignedWith {
        path: s.paths[1].clone(),
        code: ErrorCode::BadSignature,
        secret: identity("alice").service_secret(),
    });
    s.set_clock_before(1, refused_at - 1);
    let ahead = 6 * 60_000;
    s.arrivals.step_ms.store(ahead, Ordering::SeqCst);
    s.app.may_attempt(true).unwrap();
    let (reads, _) = s.app.read_at_once(&both(), false).await.unwrap();
    assert!(is_fresh(&reads[0], &value(&["a"])), "{reads:?}");
    assert!(is_kept(&reads[1]), "{reads:?}");
    assert_eq!(s.app.highest_service_time(), Some(refused_at));
    assert_eq!(s.app.clock_skew_ms(), Some(ahead));
    let held = s.app.may_attempt(true).unwrap_err();
    assert!(matches!(held, Refusal::NotNow(_)), "{held:?}");
}

/// One that fails ends as it would alone, and the others are taken all the same.
#[tokio::test]
async fn test_reads_at_once_failure_leaves_the_others() {
    for failing in 0..3 {
        for order in [ORDERS[0], ORDERS[5]] {
            let mut s = Setup::new(&Permission::ALL).await;
            s.arm(order);
            s.w.dispatch.fail_next(Fault::Unreachable {
                path: s.paths[failing].clone(),
                after: 0,
            });
            let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
            let failed = [
                is_kept(&reads[0]),
                is_kept(&reads[1]),
                matches!(lists, Some(Err(AppError::Transport(_)))),
            ];
            let case = format!("{failing} failing, {order:?}: {reads:?}");
            for (place, failed) in failed.into_iter().enumerate() {
                assert_eq!(failed, place == failing, "{case}");
            }
            assert_eq!(is_fresh(&reads[0], &value(&["a"])), failing != 0, "{case}");
            assert_eq!(is_fresh(&reads[1], &value(&["b"])), failing != 1, "{case}");
            assert!(ends_with(&s.asked(), &s.paths), "{case}");
            assert_eq!(s.app.alarm(), None, "{case}");
        }
    }
}

/// An absent service counts as tried once, as after one read, however many were made at once. One
/// that answers between two failures ends the first, as for reads made one after the other.
#[tokio::test]
async fn test_reads_at_once_count_one_try_at_an_absent_service() {
    let fail = |s: &Setup, path: &str| {
        s.w.dispatch.fail_next(Fault::UnknownCode {
            path: path.to_owned(),
            status: 503,
            code: "unavailable_here".into(),
            retry_after: None,
        });
    };
    let mut alone = Setup::new(&Permission::ALL).await;
    fail(&alone, &alone.paths[0]);
    let read = alone.app.read_record_fresh(&target("a")).await.unwrap();
    assert!(matches!(read, RecordRead::Kept { .. }), "{read:?}");
    assert!(alone.app.state.health.unanswered());

    let mut s = Setup::new(&Permission::ALL).await;
    for path in &s.paths {
        fail(&s, path);
    }
    let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
    assert!(reads.iter().all(is_kept) && lists.unwrap().is_err());
    assert_eq!(s.app.state.health, alone.app.state.health);

    let mut apart = Setup::new(&Permission::ALL).await;
    let mut s = Setup::new(&Permission::ALL).await;
    for setup in [&apart, &s] {
        fail(setup, &setup.paths[0]);
        fail(setup, &setup.paths[2]);
    }
    for name in ["a", "b"] {
        apart.app.read_record_fresh(&target(name)).await.unwrap();
    }
    assert!(!apart.app.state.health.unanswered());
    assert!(apart.app.allow_list_with_head().await.is_err());
    let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
    assert!(is_kept(&reads[0]) && !is_kept(&reads[1]) && lists.unwrap().is_err());
    assert!(s.app.state.health.unanswered());
    assert_eq!(s.app.state.health, apart.app.state.health);
}

/// One that got no answer and one refused as for an identity the service doesn't host are one try
/// too, in either order. The next call is another.
#[tokio::test]
async fn test_reads_at_once_count_one_try_at_a_service_absent_in_two_ways() {
    for (unanswered, refused, names) in [(0, 1, 2), (1, 0, 2), (0, 2, 1), (2, 0, 1)] {
        let mut s = Setup::new(&Permission::ALL).await;
        let mut alone = Setup::new(&Permission::ALL).await;
        for call in 1..=2 {
            let unreachable = |place: usize| Fault::Unreachable {
                path: s.paths[place].clone(),
                after: 0,
            };
            s.w.dispatch.fail_next(unreachable(unanswered));
            s.w.dispatch.fail_next(Fault::Error {
                path: s.paths[refused].clone(),
                code: ErrorCode::NotFound,
                current: pubky_dispatch_core::http::not_hosted_current(),
            });
            alone.w.dispatch.fail_next(unreachable(0));
            s.app
                .read_at_once(&both()[..names], names == 1)
                .await
                .unwrap();
            alone.app.read_record_fresh(&target("a")).await.unwrap();
            let (health, expected) = (&s.app.state.health, &alone.app.state.health);
            assert!(health.unanswered(), "{unanswered}, {refused}, call {call}");
            assert_eq!(health, expected, "{unanswered}, {refused}, call {call}");
        }
    }
}

/// Refusals as for an identity the service doesn't host have the own `identity.json` read once a
/// call, also when what it brought couldn't be kept. That look confirms nothing.
#[tokio::test]
async fn test_reads_at_once_look_once_at_a_document_the_store_refuses() {
    let w = World::new();
    let store = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let store_of_app = Arc::clone(&store) as Arc<dyn StateStore>;
    let mut s = Setup::with_store(w, store_of_app, &Permission::ALL).await;
    let identity = s.app.identity();
    let mut newer = s.w.signer.body();
    newer.version += 1;
    let newer = IdentityDoc::sign(&s.w.alice, newer).unwrap();
    s.w.homeserver.publish(&newer).unwrap();
    for path in &s.paths {
        s.w.dispatch.fail_next(Fault::Error {
            path: path.clone(),
            code: ErrorCode::NotFound,
            current: pubky_dispatch_core::http::not_hosted_current(),
        });
    }
    let doc = crate::app::state::key::ident_doc(&identity);
    store.refuse_puts_as_too_large(Some(doc.as_bytes()));
    let before = s.w.homeserver.identity_reads(&identity);
    s.app.read_at_once(&both(), true).await.unwrap();
    assert_eq!(s.w.homeserver.identity_reads(&identity) - before, 1);
    assert!(!s.app.state.health.unanswered());
}

/// An alarm in one answer stops the app and is what the call returns, also when an answer taken
/// before it had failed.
#[tokio::test]
async fn test_reads_at_once_alarm_in_one_stops_the_app() {
    for alarming in 0..2 {
        for failing in (0..3).filter(|place| *place != alarming) {
            for order in ORDERS {
                let mut s = Setup::new(&Permission::ALL).await;
                s.arm(order);
                s.fork(alarming, s.w.dispatch.tip_seq());
                s.w.dispatch.fail_next(Fault::Unreachable {
                    path: s.paths[failing].clone(),
                    after: 0,
                });
                let case = format!("{alarming} forked, {failing} failing, {order:?}");
                let error = s.app.read_at_once(&both(), true).await.unwrap_err();
                assert!(
                    matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
                    "{case}: {error:?}"
                );
                assert!(s.app.alarm().is_some(), "{case}");
                // Stopped: the next call asks nothing.
                s.arm(order);
                let error = s.app.read_at_once(&both(), true).await.unwrap_err();
                assert!(
                    matches!(error, AppError::Refused(Refusal::Stopped)),
                    "{case}"
                );
                assert_eq!(s.arrivals.asked(), Vec::<String>::new(), "{case}");
            }
        }
    }
}

/// Nothing after an answer with an alarm is taken: the lists show a peer denied, and the app's
/// copy doesn't.
#[tokio::test]
async fn test_reads_at_once_take_nothing_after_an_alarm() {
    for order in ORDERS {
        let mut s = Setup::new(&Permission::ALL).await;
        let phone = s.w.other_app("phone", &Permission::ALL);
        let peer = [8; 32];
        s.app.keep_peer(&peer).await.unwrap();
        s.app.receive(None).await.unwrap();
        s.fork(0, s.w.dispatch.tip_seq());
        let kind = OpKind::DenyPut { pubky: peer };
        s.w.dispatch.app_op(&phone, kind).unwrap();
        s.arm(order);
        let error = s.app.read_at_once(&both(), true).await.unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)), "{order:?}: {error:?}");
        assert!(s.app.admits(&peer).await.unwrap(), "{order:?}");
    }
}

/// The head of each answer is of that answer's own time. One written between two of them is
/// later than the first, and the feed that shows it is no rollback.
#[tokio::test]
async fn test_reads_at_once_hold_each_head_at_its_own_time() {
    for order in ORDERS {
        let mut s = Setup::new(&Permission::ALL).await;
        let phone = s.w.other_app("phone", &Permission::ALL);
        s.app.receive(None).await.unwrap();
        s.arm(order);
        let dispatch = Arc::clone(&s.w.dispatch);
        let written = move || {
            let kind = OpKind::DenyPut { pubky: [8; 32] };
            dispatch.app_op(&phone, kind).unwrap();
        };
        *s.arrivals.between.lock().unwrap() = Some((1, Box::new(written)));
        let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
        let mut heads = reads.iter().map(|read| read.as_ref().unwrap().1.unwrap());
        let heads = [
            heads.next().unwrap(),
            heads.next().unwrap(),
            lists.unwrap().unwrap().1.unwrap(),
        ];
        let newer = std::cmp::Ordering::Less;
        assert_eq!(
            s.app.received_order(heads[order[0]], heads[order[1]]),
            Some(newer),
            "{order:?}"
        );
        s.app.receive(None).await.unwrap();
        assert_eq!(s.app.alarm(), None, "{order:?}");
    }
}

/// A call dropped with some of the answers there takes none of them. The store is as it was, and
/// the app holds only their time.
#[tokio::test]
async fn test_reads_at_once_dropped_take_no_answer() {
    for answered in 0..3_usize {
        let mut s = Setup::new(&Permission::ALL).await;
        let phone = s.w.other_app("phone", &Permission::ALL);
        s.app.keep_peer(&[8; 32]).await.unwrap();
        s.app.receive(None).await.unwrap();
        s.w.dispatch
            .app_op(&phone, OpKind::DenyPut { pubky: [8; 32] })
            .unwrap();
        let (stored, held) = (s.stored(), s.app.highest_service_time());
        let newest = answered.checked_sub(1).map(|last| {
            let last = u64::try_from(last).unwrap();
            s.w.clock.now_ms() + last * STEP_MS
        });
        s.arm([2, 1, 0]);
        s.read_and_drop(answered).await;
        assert_eq!(s.stored(), stored, "{answered}");
        assert_eq!(s.app.highest_service_time(), newest.or(held), "{answered}");
        assert!(s.app.admits(&[8; 32]).await.unwrap(), "{answered}");
        s.arm([0, 1, 2]);
        let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
        assert!(
            reads
                .iter()
                .all(|read| matches!(read, Ok((RecordRead::Fresh(_), _))))
        );
        assert_eq!(lists.unwrap().unwrap().0.deny.len(), 1, "{answered}");
    }
}

/// The time of a refusal for a stale timestamp counts as its answer comes, also when the call is
/// dropped before the other try is answered.
#[tokio::test]
async fn test_reads_at_once_dropped_keep_the_time_of_a_refusal_tried_again() {
    let mut s = Setup::new(&Permission::ALL).await;
    let later = s.app.highest_service_time().unwrap() + 2 * CLOCK_TOLERANCE_MS;
    s.arm([0, 1, 2]);
    s.set_clock_before(0, later);
    s.read_and_drop(1).await;
    assert_eq!(
        s.arrivals.asked().len(),
        4,
        "asked again: {:?}",
        s.arrivals.asked()
    );
    assert_eq!(s.app.highest_service_time(), Some(later));
}

/// A time that went back stops the app at once, with the other requests under way, also where its
/// own request would be tried again. No request that wasn't made yet goes out, and the next call
/// asks nothing.
#[tokio::test]
async fn test_reads_at_once_time_that_went_back_ends_the_others() {
    let at_the_first = Setup::new(&Permission::ALL).await;
    at_the_first.arrivals.arm(&[]);
    let held = at_the_first.app.highest_service_time().unwrap();
    let dispatch = &at_the_first.w.dispatch;
    at_the_first.w.clock.set_ms(held - 1);
    dispatch.lock().stamped_ms = held - 1;
    let beside = Setup::new(&Permission::ALL).await;
    beside.arm([0, 1, 2]);
    beside.set_clock_before(0, held - 1);
    let tried_again = Setup::new(&Permission::ALL).await;
    tried_again.arm([0, 1, 2]);
    tried_again.set_times_before(0, held + 2 * CLOCK_TOLERANCE_MS, held - 1);
    for (mut s, asked) in [(at_the_first, 1), (beside, 3), (tried_again, 4)] {
        assert_eq!(s.app.highest_service_time(), Some(held));
        *s.arrivals.until.lock().unwrap() = 1;
        let error = s.app.read_at_once(&both(), true).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::ServiceTimeBackwards { highest, signed })
                if highest == held && signed == held - 1),
            "{asked}: {error:?}"
        );
        assert_eq!(s.arrivals.asked().len(), asked, "{:?}", s.arrivals.asked());
        assert_next_asks_nothing(&mut s).await;
    }
}

async fn assert_next_asks_nothing(s: &mut Setup) {
    let alarm = s.app.alarm().cloned();
    s.arm([0, 1, 2]);
    let error = s.app.read_at_once(&both(), true).await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Stopped)),
        "{error:?}"
    );
    assert_eq!(s.arrivals.asked(), Vec::<String>::new());
    let loaded = s.w.load(s.app.app_id()).await;
    assert_eq!(loaded.alarm(), alarm.as_ref());
}

/// A call that comes wakes the reads and ends all of them, however many there are.
#[tokio::test]
async fn test_reads_at_once_all_give_way_to_a_waiting_call() {
    struct Woke(AtomicBool);
    impl Wake for Woke {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let mut s = Setup::new(&Permission::ALL).await;
    let many: Vec<_> = (0..40).map(|n| target(&format!("n{n}"))).collect();
    let calls = WaitingCalls::default();
    let _reads = s.app.reads_give_way_to(&calls);
    s.arrivals.arm(&[]);
    s.arrivals.silent.store(true, Ordering::SeqCst);
    let woke = Arc::new(Woke(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woke));
    let mut cx = Context::from_waker(&waker);
    let (reads, lists) = {
        let mut read = std::pin::pin!(s.app.read_at_once(&many, true));
        assert!(read.as_mut().poll(&mut cx).is_pending());
        woke.0.store(false, Ordering::SeqCst);
        let _waiting = calls.add();
        assert!(woke.0.load(Ordering::SeqCst));
        read.as_mut().now_or_never().unwrap().unwrap()
    };
    assert_eq!(s.arrivals.asked().len(), 41);
    assert!(reads.len() == 40 && !reads.iter().any(|read| is_fresh(read, b"n0")));
    let gave_way = AppError::from(TransportError::GaveWay);
    assert_eq!(lists.unwrap().unwrap_err(), gave_way);
}

/// What refuses the call refuses it before anything is asked.
#[tokio::test]
async fn test_reads_at_once_refused_ask_nothing() {
    let mut s = Setup::new(&[]).await;
    s.arm([0, 1, 2]);
    let error = s.app.read_at_once(&both(), true).await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
    assert_eq!(s.arrivals.asked(), Vec::<String>::new());
    // The records alone need no such permission.
    s.arrivals.arm(&[&s.paths[1], &s.paths[0]]);
    let (reads, lists) = s.app.read_at_once(&both(), false).await.unwrap();
    assert!(reads.iter().all(Result::is_ok) && lists.is_none());

    s.app.raise_rollback("sample", "rollback").await.unwrap();
    s.arrivals.arm(&[]);
    let error = s.app.read_at_once(&both(), false).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Stopped)));
    assert_eq!(s.arrivals.asked(), Vec::<String>::new());
}

/// A commit that fails as one answer is taken is that answer's error. The next is taken on the
/// state as stored.
#[tokio::test]
async fn test_reads_at_once_failed_commit_leaves_the_next_answer_the_stored_state() {
    let w = World::new();
    let store = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut s = Setup::with_store(
        w,
        Arc::clone(&store) as Arc<dyn StateStore>,
        &Permission::ALL,
    )
    .await;
    s.w.clock.advance_ms(STEP_MS);
    s.arm([0, 1, 2]);
    // The first answer brings a newer service time, and the commit that keeps it fails.
    store.fail_put_once(b"");
    let (reads, lists) = s.app.read_at_once(&both(), true).await.unwrap();
    let failed = reads
        .iter()
        .filter(|read| matches!(read, Err(AppError::Store(_))))
        .count();
    assert_eq!(failed, 1, "{reads:?}");
    assert!(is_fresh(&reads[1], &value(&["b"])), "{reads:?}");
    assert!(lists.unwrap().is_ok());
    assert!(!s.app.needs_reload());
    let loaded = s.w.load(s.app.app_id()).await;
    assert_eq!(
        loaded.state.commit.service_time,
        s.app.state.commit.service_time
    );
}

/// The wallet with `count` collections, one record of another app in each, which the wallet
/// hasn't read, and the ends of the paths of their first listing pages, in their order.
async fn with_collections(count: usize) -> (Setup, Vec<RecordTarget>, Vec<String>) {
    with_histories(count, 0).await
}

/// As [`with_collections`], with `histories` more collections of permanent records after them,
/// which a listing reads last.
async fn with_histories(count: usize, histories: usize) -> (Setup, Vec<RecordTarget>, Vec<String>) {
    let w = World::new();
    let named = |n: usize| {
        let policy = Policy::new("sample-a", &["sample-a"]);
        let policy = if n < count {
            policy
        } else {
            policy.permanent(None)
        };
        Collection::new(&format!("sample.more-{n}"), policy)
    };
    // `Setup` adds `items()` after these.
    let mut collections: Vec<_> = (1..count + histories).map(named).collect();
    w.protocol
        .collections
        .lock()
        .unwrap()
        .extend(collections.iter().cloned());
    let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
    let mut s = Setup::with_store(w, store, &Permission::ALL).await;
    collections.insert(count - 1, items());
    let spec = AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL);
    let request = s.w.signer.approve(&app_keys("phone"), &spec).unwrap();
    let env =
        s.w.signer
            .env_with(Arc::new(MemoryStore::new()), s.w.dispatch.transport());
    let mut phone = App::join(env, s.w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    s.app.receive(None).await.unwrap();
    let mut targets = Vec::new();
    let mut paths = Vec::new();
    for collection in collections {
        let id = collection.id(&s.app.identity(), &s.app.state.naming);
        paths.push(format!("/records?collection={}&limit=1000", b64(&id)));
        let target = RecordTarget::new(collection, b"phone's");
        phone
            .put_record(&target, &value(&["p"]), vec![])
            .await
            .unwrap();
        targets.push(target);
    }
    (s, targets, paths)
}

impl Setup {
    /// Of `targets`, how many the app holds, which are the first ones.
    async fn first_held(&self, targets: &[RecordTarget]) -> usize {
        let mut held = Vec::new();
        for target in targets {
            let key = self.app.record_key(target).unwrap();
            held.push(self.app.shared_record(&key).await.unwrap().is_some());
        }
        let first = held.iter().take_while(|held| **held).count();
        assert!(!held[first..].contains(&true), "{held:?}");
        first
    }

    /// The places among `paths` of the listing pages asked for, in their order.
    fn pages_asked(&self, paths: &[String]) -> Vec<usize> {
        let asked = self.arrivals.asked();
        let place = |path: &String| paths.iter().position(|end| path.ends_with(end));
        asked.iter().filter_map(place).collect()
    }
}

/// A listing asks for the first pages of four collections before it has the answer to any, and
/// takes them in the order of the collections, whichever is answered first. It asks for no more
/// than its pages allow, and the next one goes on with the rest.
#[tokio::test]
async fn test_reads_at_once_list_four_collections_together() {
    let (mut s, targets, paths) = with_collections(10).await;
    let last_first: Vec<_> = paths[..4].iter().rev().map(String::as_str).collect();
    s.arrivals.arm(&last_first);
    assert!(s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(s.first_held(&targets).await, 8);
    s.arrivals.arm(&[&paths[9], &paths[8]]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [8, 9]);
    assert_eq!(s.first_held(&targets).await, 10);
    assert_eq!(s.app.alarm(), None);
}

/// A page that gets no answer ends the listing at its collection: the pages before it are taken,
/// those asked for beside it after it aren't, and the next listing asks for them again.
#[tokio::test]
async fn test_reads_at_once_listing_goes_on_from_the_page_that_failed() {
    let (mut s, targets, paths) = with_collections(4).await;
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: paths[1].clone(),
        after: 0,
    });
    let all: Vec<_> = paths.iter().map(String::as_str).collect();
    s.arrivals.arm(&all);
    let error = s.app.list_collections().await.unwrap_err();
    assert!(matches!(error, AppError::Transport(_)), "{error:?}");
    assert_eq!(s.first_held(&targets).await, 1);
    s.arrivals.arm(&all[1..]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 4);
}

/// A page that takes too long beside others ends the listing, and from then on each page is asked
/// for alone, so that a slow connection carries one at a time. What was taken before stays.
#[tokio::test]
async fn test_reads_at_once_list_one_by_one_after_a_timeout() {
    let (mut s, targets, paths) = with_collections(4).await;
    s.w.dispatch.fail_next(Fault::Unanswered {
        path: paths[1].clone(),
        after: 0,
    });
    let timed_out =
        |error: &AppError| matches!(error, AppError::Transport(TransportError::Timeout));
    let error = s.app.list_collections().await.unwrap_err();
    assert!(timed_out(&error), "{error:?}");
    assert_eq!(s.first_held(&targets).await, 1);
    // The page of the third collection is never asked for before the second's answer, so this
    // order, which waits for both, answers neither.
    s.arrivals.arm(&[&paths[2], &paths[1]]);
    let error = s.app.list_collections().await.unwrap_err();
    assert!(timed_out(&error), "{error:?}");
    assert_eq!(s.pages_asked(&paths), [1]);
    s.arrivals.arm(&[]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 4);
}

/// Where the service doesn't take a page beside others, the same listing asks for it alone, and
/// for each one after it, so an app lists everything at a service that takes one at a time. One
/// asked for again counts as one page more.
#[tokio::test]
async fn test_reads_at_once_list_alone_what_the_service_refused_beside_others() {
    let (mut s, targets, paths) = with_collections(6).await;
    let refuse = |place: usize| {
        s.w.dispatch.fail_next(Fault::Error {
            path: paths[place].clone(),
            code: ErrorCode::Unavailable,
            current: json!(null),
        });
    };
    (1..4).for_each(&refuse);
    s.arrivals.arm(&[]);
    assert!(s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3, 1, 2, 3, 4]);
    s.arrivals.arm(&[]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [5]);
    assert_eq!(s.first_held(&targets).await, 6);
    // One refused when asked for alone fails the listing, as any page does.
    refuse(1);
    let error = s.app.list_collections().await.unwrap_err();
    let AppError::Dispatch(ClientError::Dispatch { code, .. }) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(*code, ErrorCode::Unavailable);
}

/// Once its time is spent, as while a call waits for the app, a listing asks for one page a call,
/// so that the call waits for one answer, and every call gets on by one.
#[tokio::test]
async fn test_reads_at_once_list_one_page_once_the_time_is_spent() {
    let (mut s, targets, paths) = with_collections(4).await;
    s.app.config.call_budget_ms = 0;
    for place in 0..4 {
        s.arrivals.arm(&[]);
        assert_eq!(s.app.list_collections().await.unwrap(), place < 3);
        assert_eq!(s.pages_asked(&paths), [place]);
        assert_eq!(s.first_held(&targets).await, place + 1);
    }
}

/// Pages that together take as long as a whole call may leave all but the first to the next calls,
/// each of which then asks for one at a time.
#[tokio::test]
async fn test_reads_at_once_list_one_by_one_after_a_slow_answer() {
    let (mut s, targets, paths) = with_collections(4).await;
    let all: Vec<_> = paths.iter().map(String::as_str).collect();
    s.arrivals.arm(&all);
    let (clock, budget) = (Arc::clone(&s.w.clock), s.app.config.call_budget_ms);
    s.before(3, move || {
        clock.advance_ms(budget);
    });
    assert!(s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 1);
    // This order, which waits for two at once, answers neither.
    s.arrivals.arm(&[&paths[2], &paths[1]]);
    s.app.list_collections().await.unwrap_err();
    assert_eq!(s.pages_asked(&paths), [1]);
    s.arrivals.arm(&[]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 4);
}

/// A page refused beside others isn't asked for again once the call's time is spent: the next call
/// does.
#[tokio::test]
async fn test_reads_at_once_leave_a_refused_page_once_the_time_is_spent() {
    let (mut s, targets, paths) = with_collections(4).await;
    s.w.dispatch.fail_next(Fault::Error {
        path: paths[0].clone(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    let all: Vec<_> = paths.iter().map(String::as_str).collect();
    s.arrivals.arm(&all);
    let (clock, budget) = (Arc::clone(&s.w.clock), s.app.config.call_budget_ms);
    s.before(3, move || {
        clock.advance_ms(budget);
    });
    assert!(s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 0);
    s.arrivals.arm(&[]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 4);
}

/// A call that comes while the pages are under way waits for the first of them only: the read takes
/// that one and ends. The next read asks for the others again, still together.
#[tokio::test]
async fn test_reads_at_once_leave_the_later_pages_to_a_call_that_waits() {
    let (mut s, _, paths) = with_collections(4).await;
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now, now);
    let calls = WaitingCalls::default();
    let waiting = Arc::new(Mutex::new(None));
    let all: Vec<_> = paths.iter().map(String::as_str).collect();
    s.arrivals.arm(&all);
    let (coming, call) = (calls.clone(), Arc::clone(&waiting));
    s.before(3, move || *call.lock().unwrap() = Some(coming.add()));
    let read = s.app.receive_until_called(&calls).await.unwrap();
    assert!(read.more, "{read:?}");
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3]);
    assert!(s.app.listing_owed().await.unwrap());
    assert!(waiting.lock().unwrap().take().is_some());
    s.arrivals.arm(&[&paths[3], &paths[2], &paths[1]]);
    s.app.receive_until_called(&calls).await.unwrap();
    assert_eq!(s.pages_asked(&paths), [1, 2, 3]);
    assert!(!s.app.listing_owed().await.unwrap());
}

/// The histories are read last, so none of them is asked for before the answers to the other
/// collections are there (Dispatch spec 10.4).
#[tokio::test]
async fn test_reads_at_once_list_the_histories_after_the_others() {
    let (mut s, targets, paths) = with_histories(2, 2).await;
    // Answered only once a history is asked for, so never.
    s.arrivals.arm(&[&paths[2], &paths[1], &paths[0]]);
    s.app.list_collections().await.unwrap_err();
    assert_eq!(s.pages_asked(&paths), [0, 1]);
    s.arrivals.arm(&[]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3]);
    assert_eq!(s.first_held(&targets).await, 4);
}

/// The next page of a collection with many is asked for alone: it may use up the pages of the
/// call, and those asked for beside it would be asked for in vain at each call.
#[tokio::test]
async fn test_reads_at_once_list_the_rest_of_a_long_collection_alone() {
    let (mut s, targets, paths) = with_collections(4).await;
    let long = Collection::new("sample.more-1", Policy::new("sample-a", &["sample-a"]));
    for n in 1..12 {
        let target = RecordTarget::new(long.clone(), format!("own-{n}").as_bytes());
        let written = s.app.put_record(&target, &value(&["p"]), vec![]).await;
        written.unwrap();
    }
    // One record a page, so the first collection has twelve.
    s.w.dispatch.lock().max_page_bytes = 1;
    s.arrivals.arm(&[]);
    assert!(s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [0, 1, 2, 3]);
    s.arrivals.arm(&[]);
    assert!(s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [1]);
    s.arrivals.arm(&[]);
    assert!(!s.app.list_collections().await.unwrap());
    assert_eq!(s.pages_asked(&paths), [2, 3]);
    assert_eq!(s.first_held(&targets).await, 4);
}

/// Another app's write between two of the answers gives pages of two heads. The listing takes those
/// of the head its own directory entry was checked at and asks for the others again, and a page of
/// the earlier head after one of the later isn't a rollback. What was written in between is known
/// to be no older than the last answer that showed the earlier head, by that answer's own time.
#[tokio::test]
async fn test_reads_at_once_list_pages_of_two_heads() {
    for order in [[0, 1, 2, 3], [3, 2, 1, 0]] {
        let (mut s, targets, paths) = with_collections(4).await;
        let desk = s.w.other_app("desk", &Permission::ALL);
        s.arrivals.arm(&order.map(|place| paths[place].as_str()));
        let dispatch = Arc::clone(&s.w.dispatch);
        let (clock, answered) = (Arc::clone(&s.w.clock), Arc::new(AtomicU64::new(0)));
        let second = Arc::clone(&answered);
        s.before(2, move || {
            second.store(clock.now_ms() - STEP_MS, Ordering::SeqCst);
            let kind = OpKind::DenyPut { pubky: [8; 32] };
            dispatch.app_op(&desk, kind).unwrap();
        });
        assert!(s.app.list_collections().await.unwrap(), "{order:?}");
        let (chain, _, _) = s.app.state.chain.as_ref().unwrap().export();
        let written = chain.held.values().next_back().unwrap();
        let answered = answered.load(Ordering::SeqCst);
        assert_eq!(written.since, Some(answered), "{order:?}");
        // Each page up to the first of another head than the directory entry.
        let taken = if order[0] == 0 { 1 } else { 3 };
        assert_eq!(s.first_held(&targets).await, taken, "{order:?}");
        s.arrivals.arm(&[]);
        assert!(!s.app.list_collections().await.unwrap(), "{order:?}");
        assert_eq!(s.first_held(&targets).await, 4, "{order:?}");
        s.app.receive(None).await.unwrap();
        assert!(!s.app.admits(&[8; 32]).await.unwrap(), "{order:?}");
        assert_eq!(s.app.alarm(), None, "{order:?}");
    }
}

/// Each page asked for beside others has its head held against the app's chain before any is
/// taken: one of another chain stops the app, also where the call's time is spent and the page
/// would be left to the next call.
#[tokio::test]
async fn test_reads_at_once_listed_page_of_another_chain_stops_the_app() {
    for slow in [true, false] {
        let (mut s, targets, paths) = with_collections(4).await;
        let seq = s.app.cursor().seq;
        s.w.dispatch.fail_next(Fault::Head {
            path: paths[2].clone(),
            at: Some(seq),
            forked: true,
        });
        let all: Vec<_> = paths.iter().map(String::as_str).collect();
        s.arrivals.arm(&all);
        if slow {
            let (clock, budget) = (Arc::clone(&s.w.clock), s.app.config.call_budget_ms);
            s.before(3, move || {
                clock.advance_ms(budget);
            });
        }
        let error = s.app.list_collections().await.unwrap_err();
        assert!(matches!(error, AppError::Alarm(_)), "{slow}: {error:?}");
        assert!(s.app.alarm().is_some(), "{slow}");
        assert_eq!(s.first_held(&targets).await, 0, "{slow}");
    }
}
