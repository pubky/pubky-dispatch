//! The own service gives no answer any more, and the account started again elsewhere: a read
//! looks for the own `identity.json` at the Homeserver and goes on where that names (Dispatch
//! spec 12.6 "A service that doesn't answer").

use std::time::Duration;

use futures_util::future::join;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{IDENTITY_PATH, RenewedCert};

use super::leave::{now, removed};
use super::providers::{NEXT, Router};
use super::*;
use crate::app::provider::{ERASURE_TRIES, ERASURE_TRY_SPACING_MS};
use crate::app::{
    AppError, AppEvent, DOC_CACHE_MS, HomeserverReader, ReceiveReport, Refusal, WaitingCalls,
};
use crate::error::{ClientError, TransportError};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault};
use crate::transport::{BoxFuture, Request, Response, Transport};

/// How the own service fails to answer a read of the feed.
#[derive(Clone, Copy, Debug)]
enum Silence {
    Unreachable,
    /// A signed `503 unavailable`.
    Unavailable,
    /// A signed error of a code the app doesn't know.
    UnknownError,
}

struct Setup {
    w: World,
    router: Router,
    app: App,
}

impl Setup {
    async fn new() -> Self {
        let w = World::new();
        let router = Router::of(&w);
        let app = providers::join(&w, &router).await;
        Self { w, router, app }
    }

    /// The signer starts the account again at `NEXT`, and nobody tells the app.
    fn start_again(&self) -> Arc<ScriptedDispatch> {
        let w = &self.w;
        let key = providers::next_key();
        let clock = Arc::clone(&w.clock);
        let next = ScriptedDispatch::recovering(&w.alice, key.to_bytes(), clock, 2, 1).unwrap();
        self.router.add(NEXT, &next);
        let inbox = Inbox::new(NEXT, key.verifying_key().to_bytes());
        providers::publish_at(w, &next, inbox, 2, Some(1));
        next
    }

    fn silence(&self, how: Silence) {
        let path = "/feed".to_owned();
        match how {
            Silence::Unreachable => self.router.remove(ORIGIN),
            Silence::Unavailable => self.w.dispatch.fail_next(Fault::Error {
                path,
                code: ErrorCode::Unavailable,
                current: Value::Null,
            }),
            Silence::UnknownError => self.w.dispatch.fail_next(Fault::UnknownCode {
                path,
                status: 500,
                code: "of_a_later_service".into(),
                retry_after: None,
            }),
        }
    }

    /// How often the app read its own `identity.json` from the Homeserver.
    fn looks(&self) -> u64 {
        self.w.homeserver.identity_reads(&self.w.alice.public())
    }

    /// A read that gets no answer, and how often it looked.
    async fn unanswered(&mut self) -> u64 {
        let before = self.looks();
        let error = self.app.receive(None).await.unwrap_err();
        assert!(
            matches!(
                error,
                AppError::Transport(TransportError::Connect(_))
                    | AppError::Dispatch(
                        ClientError::Dispatch { .. } | ClientError::UnknownCode { .. }
                    )
            ),
            "{error:?}"
        );
        self.looks() - before
    }
}

fn followed(events: &[AppEvent]) -> bool {
    has(events, |event| {
        matches!(event, AppEvent::ProviderRecovered { .. })
    })
}

#[tokio::test]
async fn test_silent_identity_update_precedes_the_stop_once() {
    for removal in [true, false] {
        let mut s = Setup::new().await;
        s.app.take_events();
        let (doc, stop) = if removal {
            removed(&s.w, s.app.app_id());
            (s.w.dispatch.identity_doc().unwrap(), AppEvent::Removed)
        } else {
            (
                s.start_again().identity_doc().unwrap(),
                AppEvent::ProviderChanged { generation: 2 },
            )
        };
        let version = doc.version();
        let sent = s.router.log().len();
        s.app.take_own_copy_in_silence(doc.clone()).await.unwrap();
        s.app.take_own_copy_in_silence(doc).await.unwrap();
        assert_eq!(s.router.log().len(), sent);
        assert_eq!(s.app.feed.is_read_short(), removal);
        assert_eq!(s.app.not_current_here(), Some(stop.clone()));
        assert_eq!(
            s.app.take_events(),
            [AppEvent::IdentityUpdated { version }, stop]
        );
    }
}

#[tokio::test]
async fn test_silent_service_left_for_the_one_the_account_started_again_at() {
    for how in [
        Silence::Unreachable,
        Silence::Unavailable,
        Silence::UnknownError,
    ] {
        let mut s = Setup::new().await;
        let me = s.app.app_id();
        s.app.receive_known(None).await.unwrap();
        let next = s.start_again();
        s.silence(how);
        assert_eq!(s.unanswered().await, 0, "{how:?}");
        s.silence(how);
        let looks = s.looks();
        let report = s.app.receive_known(None).await.unwrap();
        assert!(followed(&report.events), "{how:?} {:?}", report.events);
        assert_eq!(s.looks(), looks + 1, "{how:?}");
        assert_eq!(s.app.cursor().generation, 2, "{how:?}");
        let seq = providers::note_at(&s.w, &next, me, "at the next service");
        let report = s.app.receive_known(None).await.unwrap();
        assert!(
            has(&report.events, |event| matches!(
                event,
                AppEvent::MessageReceived { seq: s, .. } if *s == seq
            )),
            "{how:?} {:?}",
            report.events
        );
        assert_eq!(s.looks(), looks + 1, "{how:?}");
    }
}

/// The document found gives the next data epoch, whose keys the service left can't have.
#[tokio::test]
async fn test_silent_service_is_asked_for_no_keys_of_the_next_one() {
    let mut s = Setup::new().await;
    s.app.receive_known(None).await.unwrap();
    let next = s.start_again();
    let raised = s.w.signer.sign_next(|body| body.data_epoch += 1).unwrap();
    next.deliver_identity(&raised).unwrap();
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    let sent = s.router.log().len();
    let report = s.app.receive_known(None).await.unwrap();
    assert!(followed(&report.events), "{:?}", report.events);
    let log = s.router.log().split_off(sent);
    let keys = |origin| {
        let of = |line: &&String| line.contains(origin) && line.ends_with("/keys");
        log.iter().filter(of).count()
    };
    assert!(keys(ORIGIN) == 0 && keys(NEXT) > 0, "{log:?}");
}

/// A look takes a newer document of the generation followed too, so that no older one is taken
/// after it. The keys of its data epoch and the renewal it lists are asked of the service only
/// once that answers.
#[tokio::test]
async fn test_silent_service_newer_document_asks_it_for_nothing() {
    let mut s = Setup::new().await;
    let me = s.app.app_id();
    let old = s.app.cert().clone();
    let at_ms = s.w.clock.now_ms() + 1000;
    let renewed = cert_for(&s.w.alice, &app_keys("wallet"), at_ms, &["sample-a"]);
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.app.receive(None).await.unwrap();
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    s.w.clock.advance_ms(1);
    s.w.next_doc(|body| {
        body.data_epoch += 1;
        body.apps.retain(|app| app.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    let newer = s.w.dispatch.identity_doc().unwrap();
    let sent = s.router.log().len();
    assert_eq!(s.unanswered().await, 1);
    let log = s.router.log().split_off(sent);
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(s.app.own_identity(), &newer);
    assert_eq!(s.app.cert(), &old);

    // Seeing the same document again is not a new listing. Even an ordinary
    // copy must leave this renewal for the next read with an answer.
    let sent = s.router.log().len();
    assert!(!s.app.take_own_copy(newer).await.unwrap());
    assert_eq!(s.router.log().len(), sent);
    assert_eq!(s.app.cert(), &old);
    assert_eq!(s.app.kept_renewal(), Some(&renewed));

    s.router.add(ORIGIN, &s.w.dispatch);
    let sent = s.router.log().len();
    s.app.receive(None).await.unwrap();
    assert_eq!(s.app.cert().hash(), renewed.hash());
    let log = s.router.log().split_off(sent);
    assert!(log.iter().any(|line| line.ends_with("/keys")), "{log:?}");
}

/// A read that finds nothing newer, or no Homeserver, returns its own error, and the next look
/// is 10 minutes later all the same.
#[tokio::test]
async fn test_silent_service_has_the_homeserver_asked_every_ten_minutes() {
    let mut s = Setup::new().await;
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    for down in [true, false] {
        s.w.homeserver.set_down(down);
        assert_eq!(s.unanswered().await, 1, "{down}");
        for _ in 0..2 {
            s.w.clock.advance_ms(DOC_CACHE_MS / 3);
            assert_eq!(s.unanswered().await, 0, "{down}");
        }
        s.w.clock.advance_ms(DOC_CACHE_MS / 3 + 1);
    }
    // A read the host makes counts as well.
    s.app.refresh_identity().await.unwrap();
    s.start_again();
    assert_eq!(s.unanswered().await, 0);
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let report = s.app.receive(None).await.unwrap();
    assert!(followed(&report.events), "{:?}", report.events);
}

/// A service that takes its time to answer.
struct Slow(Arc<ScriptedDispatch>);

impl Transport for Slow {
    fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            self.0.handle(&request)
        })
    }
}

/// While the service answers, the Homeserver isn't asked. A look made as it answers again
/// comes to nothing, though it found the later document before the answer came.
#[tokio::test]
async fn test_silent_service_that_answers_again_is_not_left() {
    let mut s = Setup::new().await;
    let slow = Arc::new(Slow(Arc::clone(&s.w.dispatch)));
    s.router
        .add_transport(ORIGIN, Arc::clone(&slow) as Arc<dyn Transport>);
    let looks = s.looks();
    for _ in 0..3 {
        s.w.clock.advance_ms(DOC_CACHE_MS);
        s.app.receive(None).await.unwrap();
    }
    assert_eq!(s.looks(), looks);
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    s.start_again();
    s.router.add_transport(ORIGIN, slow);
    for _ in 0..3 {
        s.app.receive(None).await.unwrap();
        assert_eq!(s.looks(), looks + 1);
        assert_eq!(s.app.own_identity().generation(), 1);
        s.w.clock.advance_ms(DOC_CACHE_MS);
    }
}

/// An app that left, was removed or already knows of the later generation has nothing to look
/// for, however long the service is silent.
#[tokio::test]
async fn test_silent_service_adds_no_look_for_an_app_done_with_it() {
    for why in ["left", "removed", "follows"] {
        let mut s = Setup::new().await;
        s.app.receive(None).await.unwrap();
        match why {
            "left" => {
                s.w.dispatch.fail_next(Fault::LoseAnswer {
                    path: "leave".into(),
                });
                s.app.leave(now()).await.unwrap_err();
            }
            _ => {
                s.silence(Silence::Unreachable);
                assert_eq!(s.unanswered().await, 0);
                if why == "removed" {
                    removed(&s.w, s.app.app_id());
                } else {
                    s.start_again();
                }
                s.app.refresh_identity().await.unwrap();
            }
        }
        s.w.clock.advance_ms(DOC_CACHE_MS);
        assert!(s.app.state.health.unanswered(), "{why}");
        assert!(!s.app.own_look_due(), "{why}");
    }
}

/// A look can meet another body at the version held: the read's own error is returned, and the
/// app is stopped. A stopped app reads the document itself at each read, and only once.
#[tokio::test]
async fn test_silent_service_look_that_stops_the_app_is_its_last() {
    let mut s = Setup::new().await;
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    let mut body = s.app.own_identity().body().clone();
    body.data_epoch += 1;
    let other = IdentityDoc::sign(&s.w.alice, body).unwrap();
    s.w.homeserver.publish(&other).unwrap();
    assert_eq!(s.unanswered().await, 1);
    assert!(s.app.alarm().is_some());

    let (mut s, net) = without_network().await;
    s.app.recovery_rollback().await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let stopped = s.app.receive(None).await;
    assert_eq!(stopped, Err(AppError::Refused(Refusal::Stopped)));
    assert_eq!(*net.log.lock().unwrap(), ["homeserver asked"]);
}

/// A network whose requests each wait.
#[derive(Default)]
struct Net {
    /// What was asked and what ended, in order.
    log: Mutex<Vec<&'static str>>,
    /// The Homeserver never answers.
    hangs: Mutex<bool>,
    /// The service's address answers, but not with the service's signature.
    unsigned: Mutex<bool>,
}

impl Net {
    fn note(&self, what: &'static str) {
        self.log.lock().unwrap().push(what);
    }

    fn seen(&self, what: &str) -> bool {
        self.log.lock().unwrap().contains(&what)
    }
}

/// The own service: a request fails some time after it was sent.
struct Service(Arc<Net>);

impl Transport for Service {
    fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }

    fn send(&self, _: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            self.0.note("service failed");
            if *self.0.unsigned.lock().unwrap() {
                return Ok(Response {
                    status: 502,
                    headers: Vec::new(),
                    body: Vec::new(),
                });
            }
            Err(TransportError::Timeout)
        })
    }
}

/// The Homeserver: a request fails some time after it was sent, or never ends.
struct Home(Arc<Net>);

impl HomeserverReader for Home {
    fn get(
        &self,
        _: [u8; 32],
        _: String,
        _: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        Box::pin(async move {
            self.0.note("homeserver asked");
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            while *self.0.hangs.lock().unwrap() {
                tokio::task::yield_now().await;
            }
            Err(TransportError::Timeout)
        })
    }
}

/// [`Setup`], with the network gone and one read that found so.
async fn without_network() -> (Setup, Arc<Net>) {
    let Setup { w, router, app } = Setup::new().await;
    let me = app.app_id();
    drop(app);
    let net = Arc::new(Net::default());
    router.add_transport(ORIGIN, Arc::new(Service(Arc::clone(&net))));
    let mut env = router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>);
    env.homeserver = Arc::new(Home(Arc::clone(&net)));
    let mut app = App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    app.receive(None).await.unwrap_err();
    assert!(!net.seen("homeserver asked"));
    net.log.lock().unwrap().clear();
    (Setup { w, router, app }, net)
}

/// Without network both requests wait for their time-out at the same time.
#[tokio::test]
async fn test_silent_service_and_homeserver_are_waited_for_together() {
    let (mut s, net) = without_network().await;
    let error = s.app.receive(None).await.unwrap_err();
    assert_eq!(error, AppError::Transport(TransportError::Timeout));
    assert_eq!(
        *net.log.lock().unwrap(),
        ["homeserver asked", "service failed"]
    );
}

/// `read` ends though the Homeserver never answers.
async fn ends<T>(read: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("the read ends")
}

/// A call isn't held up by the Homeserver, whether it waits as the read begins or comes once
/// the service has failed. The look it ended was the one of these 10 minutes, and the read
/// asks nothing more, whatever came instead of the service's answer. A look ends as well once
/// the service answers.
#[tokio::test]
async fn test_silent_service_look_holds_nobody_up() {
    let (mut s, net) = without_network().await;
    *net.hangs.lock().unwrap() = true;
    let calls = WaitingCalls::default();
    for (waits, unsigned) in [(true, false), (false, false), (true, true), (false, true)] {
        *net.unsigned.lock().unwrap() = unsigned;
        let first = waits.then(|| calls.add());
        let comes = async {
            while !net.seen("service failed") {
                tokio::task::yield_now().await;
            }
            calls.add()
        };
        let read = s.app.receive_until_called(&calls);
        let (read, later) = ends(join(read, comes)).await;
        read.unwrap_err();
        let asked = |net: &Net| {
            let log = net.log.lock().unwrap();
            log.iter()
                .filter(|what| **what == "homeserver asked")
                .count()
        };
        assert_eq!(asked(&net), 1, "{waits} {unsigned}");
        drop((first, later));
        *net.unsigned.lock().unwrap() = false;
        net.log.lock().unwrap().clear();
        ends(s.app.receive(None)).await.unwrap_err();
        assert!(!net.seen("homeserver asked"), "{waits}");
        net.log.lock().unwrap().clear();
        s.w.clock.advance_ms(DOC_CACHE_MS);
    }
    s.router.add(ORIGIN, &s.w.dispatch);
    ends(s.app.receive(None)).await.unwrap();
}

/// Nor does the look hold up a call whose own reads the host no longer waits for.
#[tokio::test]
async fn test_silent_service_look_ends_with_a_read_that_gave_way() {
    let (mut s, net) = without_network().await;
    *net.hangs.lock().unwrap() = true;
    let calls = WaitingCalls::default();
    let reads = s.app.reads_give_way_to(&calls);
    let comes = async {
        while !net.seen("homeserver asked") {
            tokio::task::yield_now().await;
        }
        calls.add()
    };
    let (read, waiting) = ends(join(s.app.receive(None), comes)).await;
    assert_eq!(read, Err(AppError::Transport(TransportError::GaveWay)));
    assert!(!net.seen("service failed"));
    // That look brought nothing, and the next one is due when it would have been anyway.
    drop((reads, waiting));
    *net.hangs.lock().unwrap() = false;
    for due in [false, true] {
        net.log.lock().unwrap().clear();
        ends(s.app.receive(None)).await.unwrap_err();
        assert_eq!(net.seen("homeserver asked"), due);
        s.w.clock.advance_ms(DOC_CACHE_MS);
    }
}

/// A service that never answers.
struct Never;

impl Transport for Never {
    fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }

    fn send(&self, _: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(std::future::pending())
    }
}

/// What the look had already found counts though the read beside it gave way: the next read goes
/// on where the document names.
#[tokio::test]
async fn test_silent_service_look_counts_though_the_read_gave_way() {
    let mut s = Setup::new().await;
    s.app.receive_known(None).await.unwrap();
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    s.start_again();
    s.router.add_transport(ORIGIN, Arc::new(Never));
    let before = s.looks();
    let calls = WaitingCalls::default();
    let reads = s.app.reads_give_way_to(&calls);
    let (homeserver, me) = (Arc::clone(&s.w.homeserver), s.w.alice.public());
    let comes = async {
        while homeserver.identity_reads(&me) == before {
            tokio::task::yield_now().await;
        }
        calls.add()
    };
    let (read, waiting) = ends(join(s.app.receive(None), comes)).await;
    assert_eq!(read.unwrap_err(), TransportError::GaveWay.into());
    assert_eq!(s.app.own_identity().generation(), 2);
    drop((reads, waiting));
    let report = ends(s.app.receive_known(None)).await.unwrap();
    assert!(followed(&report.events), "{:?}", report.events);
    assert_eq!(s.looks(), before + 1);
}

/// A Homeserver that gave the look no answer isn't waited for a second time, though the own
/// document tells what an answer the pinned key didn't sign means (Dispatch spec 12.7).
#[tokio::test]
async fn test_silent_service_homeserver_without_an_answer_is_waited_for_once() {
    let mut s = Setup::new().await;
    s.silence(Silence::Unavailable);
    assert_eq!(s.unanswered().await, 0);
    s.w.dispatch.lock().not_hosted_unpinned = true;
    s.w.homeserver.set_down(true);
    let looks = s.looks();
    let read = s.app.receive(None).await;
    let unsigned = ClientError::BadServiceSignature { status: 404 };
    assert_eq!(read, Err(AppError::Dispatch(unsigned)));
    assert_eq!(s.looks() - looks, 1);
}

/// A Homeserver that gives a file only so often, once told how often.
struct Fades {
    home: Arc<TestHomeserver>,
    left: Mutex<Option<u32>>,
}

impl HomeserverReader for Fades {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let mut left = self.left.lock().unwrap();
        if *left == Some(0) {
            return Box::pin(async { Ok(None) });
        }
        *left = left.map(|left| left - 1);
        self.home.get(identity, path, limit_ms)
    }
}

/// The last try of an erasure wait (Dispatch spec 12.7) on a store with `fault`: a service that
/// has answered with an unsigned `404` for almost as long as an erased account's does. The
/// first read of the own document in that try finds one, the one the app holds or, for `later`,
/// one of the next generation, and the next read of it finds none. Gives what the read of the
/// feed answered, and the store's commits before it.
async fn last_erasure_try(
    later: bool,
    fault: StoreFault,
) -> (Setup, Result<ReceiveReport, AppError>, u64) {
    let Setup { w, router, app } = Setup::new().await;
    let me = app.app_id();
    drop(app);
    let home = Arc::new(Fades {
        home: Arc::clone(&w.homeserver),
        left: Mutex::new(None),
    });
    let store = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        fault,
    ));
    let mut env = router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>);
    env.homeserver = Arc::clone(&home) as Arc<dyn HomeserverReader>;
    let mut app = App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    w.dispatch.lock().not_hosted_unpinned = true;
    w.homeserver.remove(w.alice.public(), IDENTITY_PATH);
    moves::erasure_tries_but_the_last(&w, &mut app).await;
    let mut s = Setup { w, router, app };
    if later {
        s.start_again();
    } else {
        s.w.homeserver.publish(s.app.own_identity()).unwrap();
    }
    s.w.clock.advance_ms(ERASURE_TRY_SPACING_MS);
    *home.left.lock().unwrap() = Some(1);
    let commits = store.commits();
    let read = s.app.receive(None).await;
    assert_eq!(*home.left.lock().unwrap(), Some(0));
    (s, read, commits)
}

/// The document a look finds counts, though the next read of it finds none: the app follows a
/// later one, and the one it holds starts the wait over.
#[tokio::test]
async fn test_silent_service_document_found_goes_before_an_erased_account() {
    for later in [true, false] {
        let (s, read, _) = last_erasure_try(later, StoreFault::None).await;
        assert!(!s.app.state.provider.is_gone(), "{later}");
        if later {
            let report = read.unwrap();
            assert!(followed(&report.events), "{:?}", report.events);
        } else {
            let since_ms = s.w.clock.now_ms();
            assert_eq!(read, Err(AppError::NotAnsweringAsAccount { since_ms }));
            assert_eq!(
                s.app.state.provider.erasing().map(|wait| wait.tries),
                Some(1)
            );
        }
    }
}

/// Where the store fails while the app takes the document found, the try ends with that
/// failure: the wait can't be over in a try that found one.
#[tokio::test]
async fn test_silent_service_document_found_ends_the_try_when_the_store_fails() {
    for later in [true, false] {
        let (_, _, commits) = last_erasure_try(later, StoreFault::None).await;
        let (s, read, _) = last_erasure_try(later, StoreFault::FailBefore(commits + 1)).await;
        assert!(matches!(read, Err(AppError::Store(_))), "{later}: {read:?}");
        assert!(!s.app.state.provider.is_gone(), "{later}");
        // The try that failed counts for nothing.
        let tries = s.app.state.provider.erasing().map(|wait| wait.tries);
        assert_eq!(tries, Some(ERASURE_TRIES - 1), "{later}");
    }
}

/// A service that answers with the freeze of a planned move is followed by it, though a look
/// would find the document that names the next one: the app reads the old feed to its end and
/// brings its evidence along (Dispatch spec 12.5).
#[tokio::test]
async fn test_silent_service_that_answers_with_a_move_is_left_by_the_move() {
    let mut s = Setup::new().await;
    s.app.receive_known(None).await.unwrap();
    s.silence(Silence::Unreachable);
    assert_eq!(s.unanswered().await, 0);
    let key = providers::next_key();
    let freeze = providers::freeze_for(&s.w, &key, 2);
    s.w.dispatch.freeze(&freeze).unwrap();
    let next = s.w.dispatch.import_into(key.to_bytes());
    s.router.add(NEXT, &next);
    let inbox = Inbox::new(NEXT, key.verifying_key().to_bytes());
    providers::publish_at(&s.w, &next, inbox, 2, None);
    s.router.add(ORIGIN, &s.w.dispatch);
    s.w.dispatch.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::Moved,
        current: serde_json::json!({ "freeze": freeze.signed() }),
    });
    let report = s.app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |event| matches!(
        event,
        AppEvent::Moved
    )));
    assert_eq!(next.uploads().len(), 1);
    assert_eq!(s.app.cursor().generation, 2);
}
