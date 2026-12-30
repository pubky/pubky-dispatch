//! The own `identity.json` read from the Homeserver beside the claim of an attempt
//! ([`App::read_claim_and_identity`], Dispatch spec 4.3, 10.2, 12.6): the claim's answer is
//! taken first in either order of arrival, and each failure alone and with the other. An answer
//! that is there when the claim fails is taken too, and one still under way isn't waited for.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use pubky_dispatch_core::claims::{Basis, ClaimStatus};
use pubky_dispatch_core::records::{DAY_MS, IDENTITY_PATH};

use super::moves::{ATTEMPT, CLAIM, erasure_tries_but_the_last};
use super::*;
use crate::app::provider::ERASURE_TRY_SPACING_MS;
use crate::app::{
    Alarm, AppError, ClaimOp, DOC_CACHE_MS, HomeserverReader, IdentityRefresh, REVALIDATION_MS,
    Refusal,
};
use crate::error::TransportError;
use crate::store::{Fault as StoreFault, FaultStore, StoreHandle};
use crate::testing::Fault;
use crate::transport::{BoxFuture, Request, Response, Transport};

/// One of the requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Side {
    Record,
    Claim,
    Identity,
}

const BOTH: [Side; 2] = [Side::Claim, Side::Identity];

/// Sets the order in which the answers arrive. Before a test arms it, every request goes
/// through at once.
#[derive(Default)]
pub(super) struct Arrivals {
    /// The order the answers come in. None comes before all of these requests are under way.
    order: Mutex<Vec<Side>>,
    /// The one that is never answered.
    pub(super) silent: Mutex<Option<Side>>,
    asked: Mutex<BTreeMap<Side, u32>>,
    /// Requests to the own service for anything but the claim and a record.
    pub(super) others: Mutex<u32>,
    answered: Mutex<BTreeSet<Side>>,
    /// What happens right before an answer is given.
    before: Mutex<BTreeMap<Side, Box<dyn FnOnce() + Send>>>,
}

impl Arrivals {
    /// The answers to the claim and the identity come `first` and then the other.
    fn arm(&self, first: Side) {
        let other = BOTH.into_iter().filter(|side| *side != first);
        self.arm_all(&[first].into_iter().chain(other).collect::<Vec<_>>());
    }

    pub(super) fn arm_all(&self, order: &[Side]) {
        *self.order.lock().unwrap() = order.to_vec();
        self.asked.lock().unwrap().clear();
        *self.others.lock().unwrap() = 0;
        self.answered.lock().unwrap().clear();
    }

    pub(super) fn asked(&self, side: Side) -> u32 {
        self.asked.lock().unwrap().get(&side).copied().unwrap_or(0)
    }

    /// Do `change` right before the next answer to `side` is given.
    pub(super) fn before(&self, side: Side, change: impl FnOnce() + Send + 'static) {
        self.before.lock().unwrap().insert(side, Box::new(change));
    }

    /// Whether the answer to `side` has to wait.
    fn waits(&self, side: Side) -> bool {
        if *self.silent.lock().unwrap() == Some(side) {
            return true;
        }
        let order = self.order.lock().unwrap();
        let before = order.iter().take_while(|one| **one != side);
        order.contains(&side)
            && (order.iter().any(|one| self.asked(*one) == 0)
                || !self
                    .answered
                    .lock()
                    .unwrap()
                    .is_superset(&before.copied().collect()))
    }

    async fn pass<T>(&self, side: Side, answer: impl Future<Output = T>) -> T {
        *self.asked.lock().unwrap().entry(side).or_default() += 1;
        while self.waits(side) {
            tokio::task::yield_now().await;
        }
        let change = self.before.lock().unwrap().remove(&side);
        if let Some(change) = change {
            change();
        }
        let answer = answer.await;
        self.answered.lock().unwrap().insert(side);
        answer
    }
}

struct Own {
    inner: Arc<dyn Transport>,
    arrivals: Arc<Arrivals>,
}

impl Transport for Own {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let is_for = |part| request.path_and_query.contains(part);
        let side = match (is_for("/claims/"), is_for("/records/")) {
            (true, _) => Side::Claim,
            (_, true) => Side::Record,
            _ => {
                *self.arrivals.others.lock().unwrap() += 1;
                return self.inner.send(request);
            }
        };
        // The Dispatch answers when the answer is let go, not when it is asked.
        let answer = async move { self.inner.send(request).await };
        Box::pin(self.arrivals.pass(side, answer))
    }
}

struct Home {
    inner: Arc<TestHomeserver>,
    alice: [u8; 32],
    arrivals: Arc<Arrivals>,
}

impl HomeserverReader for Home {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        if identity != self.alice {
            return self.inner.get(identity, path, limit_ms);
        }
        // The file is read when the answer is let go, not when it is asked for.
        Box::pin(self.arrivals.pass(Side::Identity, async move {
            self.inner.get(identity, path, limit_ms).await
        }))
    }
}

/// The wallet, its requests under `Arrivals`, and the claim another own app settled or left
/// open, which the wallet has read once.
async fn setup(settled: bool) -> (World, App, Arc<Arrivals>) {
    setup_in(World::new(), settled).await
}

pub(super) async fn setup_in(w: World, settled: bool) -> (World, App, Arc<Arrivals>) {
    let arrivals = Arc::new(Arrivals::default());
    let transport = Own {
        inner: w.dispatch.transport(),
        arrivals: Arc::clone(&arrivals),
    };
    let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
    let mut env = w.signer.env_with(store, Arc::new(transport));
    env.homeserver = Arc::new(Home {
        inner: Arc::clone(&w.homeserver),
        alice: w.alice.public(),
        arrivals: Arc::clone(&arrivals),
    });
    let spec = AppSpec::new(&["sample-a"]).with_permissions(&Permission::ALL);
    let request = w.signer.approve(&app_keys("wallet"), &spec).unwrap();
    let mut app = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let phone = w.other_app("phone", &Permission::ALL);
    let opened = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(START + 30 * DAY_MS));
    w.dispatch.app_op(&phone, opened.kind()).unwrap();
    if settled {
        let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
        w.dispatch.app_op(&phone, done.kind()).unwrap();
    }
    app.receive(None).await.unwrap();
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    (w, app, arrivals)
}

/// The claim's evidence is with the app, and its service shows nothing for it: a rollback.
pub(super) fn forget_claim(w: &World) {
    w.dispatch.lock().shared.delete_claim(&CLAIM);
}

/// Another body at the version the app holds, on the Homeserver: equivocation.
pub(super) fn publish_another_body(w: &World, app: &App) {
    let mut body = app.own_identity().body().clone();
    body.data_epoch += 1;
    let other = IdentityDoc::sign(&w.alice, body).unwrap();
    w.homeserver.publish(&other).unwrap();
}

/// A newer document the app hasn't read: on the Homeserver alone.
pub(super) fn publish_newer(w: &World, app: &App) -> u64 {
    let mut body = app.own_identity().body().clone();
    body.version += 1;
    let newer = IdentityDoc::sign(&w.alice, body).unwrap();
    w.homeserver.publish(&newer).unwrap();
    newer.version()
}

#[tokio::test]
async fn test_identity_beside_claim_takes_both_in_either_order() {
    for first in BOTH {
        let (w, mut app, arrivals) = setup(false).await;
        let version = publish_newer(&w, &app);
        assert_eq!(app.identity_confirmed_at(), None, "{first:?}");
        arrivals.arm(first);
        let (claim, identity) = app.read_claim_and_identity(&CLAIM).await.unwrap();
        assert_eq!(claim.unwrap().view.status, ClaimStatus::Attempting);
        assert_eq!(
            identity.unwrap(),
            IdentityRefresh::Newer {
                version,
                confirmed_at: START,
            },
            "{first:?}"
        );
        // Both were under way together, each asked once.
        assert_eq!(arrivals.asked(Side::Claim), 1, "{first:?}");
        assert_eq!(arrivals.asked(Side::Identity), 1, "{first:?}");
        assert_eq!(app.own_identity().version(), version, "{first:?}");
        assert_eq!(app.identity_confirmed_at(), Some(START), "{first:?}");
    }
}

/// The confirmation is as old as the request, however long the claim took meanwhile.
#[tokio::test]
async fn test_identity_beside_claim_confirms_at_the_start_of_the_read() {
    let (w, mut app, arrivals) = setup(false).await;
    *arrivals.silent.lock().unwrap() = Some(Side::Identity);
    let clock = Arc::clone(&w.clock);
    let (read, ()) = futures_util::future::join(app.read_claim_and_identity(&CLAIM), async {
        while arrivals.asked(Side::Identity) == 0 {
            tokio::task::yield_now().await;
        }
        clock.advance_ms(REVALIDATION_MS);
        *arrivals.silent.lock().unwrap() = None;
    })
    .await;
    assert_eq!(read.unwrap().1.unwrap().confirmed_at(), Some(START));
    assert_eq!(app.identity_confirmation_age_ms(), Some(REVALIDATION_MS));
}

#[tokio::test]
async fn test_identity_beside_claim_clock_moved_back_confirms_nothing() {
    let (w, mut app, arrivals) = setup(false).await;
    *arrivals.silent.lock().unwrap() = Some(Side::Identity);
    let clock = Arc::clone(&w.clock);
    let (read, ()) = futures_util::future::join(app.read_claim_and_identity(&CLAIM), async {
        while arrivals.asked(Side::Identity) == 0 {
            tokio::task::yield_now().await;
        }
        clock.set_ms(START - 1);
        *arrivals.silent.lock().unwrap() = None;
    })
    .await;
    assert_eq!(
        read.unwrap().1.unwrap(),
        IdentityRefresh::ClockMovedBack { newer: false }
    );
    assert_eq!(app.identity_confirmed_at(), None);
}

/// A settled claim says so whatever the Homeserver answers, and nothing is confirmed.
#[tokio::test]
async fn test_identity_beside_claim_unread_identity_leaves_the_claim() {
    for first in BOTH {
        for case in ["down", "missing", "older"] {
            let (w, mut app, arrivals) = setup(true).await;
            let expected = match case {
                "down" => {
                    w.homeserver.set_down(true);
                    IdentityRefresh::Unavailable
                }
                "missing" => {
                    w.homeserver.remove(w.alice.public(), IDENTITY_PATH);
                    IdentityRefresh::Missing
                }
                _ => {
                    let held = app.own_identity().clone();
                    w.next_doc(|_| {});
                    app.receive(None).await.unwrap();
                    w.homeserver.publish(&held).unwrap();
                    IdentityRefresh::Older {
                        served: held.version(),
                    }
                }
            };
            arrivals.arm(first);
            let (claim, identity) = app.read_claim_and_identity(&CLAIM).await.unwrap();
            let case = format!("{first:?} first, {case}");
            assert_eq!(claim.unwrap().view.status, ClaimStatus::Settled, "{case}");
            assert_eq!(identity.unwrap(), expected, "{case}");
            assert_eq!(app.identity_confirmed_at(), None, "{case}");
            assert_eq!(arrivals.asked(Side::Identity), 1, "{case}");
        }
    }
}

/// An alarm in the own document stops the app, and the claim read beside it is still told.
#[tokio::test]
async fn test_identity_beside_claim_identity_alarm_stops_the_app() {
    for first in BOTH {
        let (w, mut app, arrivals) = setup(true).await;
        publish_another_body(&w, &app);
        arrivals.arm(first);
        let (claim, identity) = app.read_claim_and_identity(&CLAIM).await.unwrap();
        assert_eq!(claim.unwrap().view.status, ClaimStatus::Settled);
        assert!(
            matches!(identity, Err(AppError::Alarm(Alarm::Equivocation { .. }))),
            "{first:?}: {identity:?}"
        );
        assert!(matches!(app.alarm(), Some(Alarm::Equivocation { .. })));
        // Stopped: the next call asks neither server.
        arrivals.arm(first);
        let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
        assert!(matches!(error, AppError::Refused(Refusal::Stopped)));
        assert_eq!(arrivals.asked(Side::Claim), 0, "{first:?}");
        assert_eq!(arrivals.asked(Side::Identity), 0, "{first:?}");
    }
}

#[cfg(feature = "tokio")]
#[test]
fn test_identity_beside_claim_stopped_app_with_a_slow_store_asks_nothing() {
    use std::task::{Context, Waker};

    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let (w, mut app, arrivals) = setup(false).await;
            app.raise_rollback("sample", "rollback").await.unwrap();
            arrivals.arm(Side::Claim);
            // Make ready_local read the stored positions. Hold the only blocking
            // thread until the first poll so the store cannot answer at once.
            app.order.positions.invalidate();
            app.env.store = crate::store::StoreHandle::blocking(w.store.clone());
            let (release, wait) = tokio::sync::oneshot::channel();
            let held = tokio::task::spawn_blocking(move || wait.blocking_recv());
            let mut read = std::pin::pin!(app.read_claim_and_identity(&CLAIM));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            release.send(()).unwrap();
            held.await.unwrap().unwrap();
            assert!(matches!(
                read.await,
                Err(AppError::Refused(Refusal::Stopped))
            ));
            assert_eq!(arrivals.asked(Side::Claim), 0);
            assert_eq!(arrivals.asked(Side::Identity), 0);
        });
}

/// The claim's alarm is the one raised, also where the own document, first to arrive, holds
/// one too. A newer document is taken all the same: the app stays stopped.
#[tokio::test]
async fn test_identity_beside_claim_claim_alarm_wins() {
    for first in BOTH {
        for both in [false, true] {
            let case = format!("{first:?} first, both: {both}");
            let (w, mut app, arrivals) = setup(true).await;
            let version = app.own_identity().version();
            if both {
                publish_another_body(&w, &app);
            } else {
                publish_newer(&w, &app);
            }
            forget_claim(&w);
            arrivals.arm(first);
            let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
            assert!(
                matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
                "{case}: {error:?}"
            );
            assert!(
                matches!(app.alarm(), Some(Alarm::Rollback { .. })),
                "{case}"
            );
            let taken = if both { version } else { version + 1 };
            assert_eq!(app.own_identity().version(), taken, "{case}");
            let confirmed = (!both).then_some(START);
            assert_eq!(app.identity_confirmed_at(), confirmed, "{case}");
        }
    }
}

/// The next read of the claim gets no answer.
fn fail_claim(w: &World) {
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/claims/".into(),
        after: 0,
    });
}

/// The claim's read fails after the Homeserver showed an equivocation: the app stops on it, and
/// the call says so, not that the claim got no answer.
#[tokio::test]
async fn test_identity_beside_claim_failed_claim_tells_an_alarm_that_came() {
    let (w, mut app, arrivals) = setup(false).await;
    publish_another_body(&w, &app);
    fail_claim(&w);
    arrivals.arm(Side::Identity);
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Equivocation { .. })),
        "{error:?}"
    );
    assert!(matches!(app.alarm(), Some(Alarm::Equivocation { .. })));
    assert_eq!(arrivals.asked(Side::Identity), 1);
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Stopped)));
}

/// The store fails while the answer that came is taken: the call says so, and the next read of
/// the document takes it.
#[tokio::test]
async fn test_identity_beside_claim_failed_claim_tells_a_store_failure() {
    let (w, mut app, arrivals) = setup(false).await;
    let version = publish_newer(&w, &app);
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    store.fail_put_once(b"ident/");
    app.env.store = StoreHandle::inline(store);
    fail_claim(&w);
    arrivals.arm(Side::Identity);
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(matches!(error, AppError::Store(_)), "{error:?}");
    assert_eq!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer {
            version,
            confirmed_at: START,
        }
    );
}

/// The store fails the claim's own read: that is the error told, and the alarm in the answer
/// that came stops the app all the same.
#[tokio::test]
async fn test_identity_beside_claim_store_failure_of_the_claim_is_the_one_told() {
    let (w, mut app, arrivals) = setup(false).await;
    publish_another_body(&w, &app);
    // The time of the claim's answer is new, so the read has something to save.
    w.clock.advance_ms(1_000);
    let store = FaultStore::new(w.store.clone(), StoreFault::FailBefore(1));
    app.env.store = StoreHandle::inline(Arc::new(store));
    arrivals.arm(Side::Identity);
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(matches!(error, AppError::Store(_)), "{error:?}");
    assert!(matches!(app.alarm(), Some(Alarm::Equivocation { .. })));
}

/// A document published during the wait before an account counts as erased starts that wait
/// over, also when it came beside a claim that couldn't be read (Dispatch spec 12.7).
#[tokio::test]
async fn test_identity_beside_claim_failed_claim_ends_the_erasure_wait() {
    let (w, mut app, arrivals) = setup(false).await;
    w.dispatch.lock().not_hosted_unpinned = true;
    w.homeserver.remove(w.alice.public(), IDENTITY_PATH);
    erasure_tries_but_the_last(&w, &mut app).await;
    w.homeserver.publish(app.own_identity()).unwrap();
    arrivals.arm(Side::Identity);
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(matches!(error, AppError::Dispatch(_)), "{error:?}");
    // This would have been the last try.
    w.homeserver.remove(w.alice.public(), IDENTITY_PATH);
    w.clock.advance_ms(ERASURE_TRY_SPACING_MS);
    let since_ms = w.clock.now_ms();
    let read = app.receive(None).await;
    assert_eq!(read, Err(AppError::NotAnsweringAsAccount { since_ms }));
}

/// An answer still under way when the claim fails isn't waited for, and shows nothing.
#[tokio::test]
async fn test_identity_beside_claim_failed_claim_leaves_an_answer_under_way() {
    let (w, mut app, arrivals) = setup(false).await;
    publish_another_body(&w, &app);
    *arrivals.silent.lock().unwrap() = Some(Side::Identity);
    fail_claim(&w);
    arrivals.arm(Side::Claim);
    let read = app.read_claim_and_identity(&CLAIM);
    let read = tokio::time::timeout(Duration::from_secs(60), read).await;
    let error = read.expect("no wait for the Homeserver").unwrap_err();
    assert!(matches!(error, AppError::Transport(_)), "{error:?}");
    assert_eq!(arrivals.asked(Side::Identity), 1);
    assert_eq!(app.alarm(), None);
}

/// The answer taken beside a failed claim counts as the look a silent service gives reason
/// for: the next one is due ten minutes later (Dispatch spec 12.6). The service that failed the
/// claim isn't asked for the keys of the new data epoch either.
#[tokio::test]
async fn test_identity_beside_claim_failed_claim_asks_nothing_again() {
    let (w, mut app, arrivals) = setup(false).await;
    let mut body = app.own_identity().body().clone();
    body.version += 1;
    body.data_epoch += 1;
    let newer = IdentityDoc::sign(&w.alice, body).unwrap();
    w.homeserver.publish(&newer).unwrap();
    fail_claim(&w);
    arrivals.arm(Side::Identity);
    assert!(app.read_claim_and_identity(&CLAIM).await.is_err());
    assert_eq!(app.own_identity().version(), newer.version());
    assert_eq!(app.identity_confirmed_at(), Some(START));
    assert_eq!(*arrivals.others.lock().unwrap(), 0);
    for (later_ms, looks) in [(DOC_CACHE_MS - 1, 1), (1, 2)] {
        w.clock.advance_ms(later_ms);
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/feed".into(),
            after: 0,
        });
        assert!(app.receive(None).await.is_err());
        assert_eq!(arrivals.asked(Side::Identity), looks, "{later_ms}");
    }
}

/// A claim that can't be read ends the call at once, without the Homeserver's answer.
#[tokio::test]
async fn test_identity_beside_claim_failed_claim_waits_for_no_homeserver() {
    let (w, mut app, arrivals) = setup(false).await;
    *arrivals.silent.lock().unwrap() = Some(Side::Identity);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/claims/".into(),
        after: 0,
    });
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(matches!(error, AppError::Transport(_)), "{error:?}");
    // Both down, the identity's failure first: still the claim's error.
    *arrivals.silent.lock().unwrap() = None;
    w.homeserver.set_down(true);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/claims/".into(),
        after: 0,
    });
    arrivals.arm(Side::Identity);
    let error = app.read_claim_and_identity(&CLAIM).await.unwrap_err();
    assert!(matches!(error, AppError::Transport(_)), "{error:?}");
    assert_eq!(app.identity_confirmed_at(), None);
    // The app goes on: the next call reads both.
    w.homeserver.set_down(false);
    arrivals.arm(Side::Claim);
    let (claim, identity) = app.read_claim_and_identity(&CLAIM).await.unwrap();
    assert!(claim.is_some());
    assert_eq!(identity.unwrap().confirmed_at(), Some(START));
}
