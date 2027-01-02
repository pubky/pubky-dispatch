//! A record read beside the claim of an attempt and the own `identity.json`
//! ([`App::read_record_claim_and_identity`], Dispatch spec 4.3, 10.1, 10.2, 12.6): one round, each
//! asked once and taken in the order record, claim, identity, whichever comes first, and each
//! failure, removal and alarm alone.

use std::time::Duration;

use futures_util::FutureExt;
use pubky_dispatch_core::claims::{ClaimStatus, MAX_CLAIM_AGE_MS, RECONCILIATION_MS};
use pubky_dispatch_core::http::{ErrorCode, not_hosted_current};
use pubky_dispatch_core::records::DAY_MS;

use super::identity_beside_claim::{
    Arrivals, Side, forget_claim, publish_another_body, publish_newer, setup_in,
};
use super::moves::{ATTEMPT, CLAIM};
use super::reads_at_once::{ORDERS, target};
use super::shared_flows::{items, value};
use super::*;
use crate::app::{
    Alarm, AppError, ClaimOp, ClaimRead, HomeserverReader, IdentityRefresh, KeptReason,
    RecordContent, RecordRead, Refusal, WaitingCalls,
};
use crate::error::TransportError;
use crate::store::{Fault as StoreFault, FaultStore, KeyValue, StoreHandle};
use crate::testing::Fault;
use crate::transport::BoxFuture;

const EACH: [Side; 3] = [Side::Record, Side::Claim, Side::Identity];

type Claimed = Result<(Option<ClaimRead>, Option<Result<IdentityRefresh, AppError>>), AppError>;

/// The wallet, which holds the record `a`, its requests under `Arrivals`, and the claim another
/// own app settled or left open.
async fn setup(settled: bool) -> (World, App, Arc<Arrivals>) {
    let w = World::new();
    w.protocol.collections.lock().unwrap().push(items());
    let (w, mut app, arrivals) = setup_in(w, settled).await;
    app.put_record(&target("a"), &value(&["a"]), vec![])
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    (w, app, arrivals)
}

fn orders() -> impl Iterator<Item = [Side; 3]> {
    ORDERS.into_iter().map(|order| order.map(|side| EACH[side]))
}

/// The reads for an attempt that goes on whatever the record shows.
async fn read(app: &mut App) -> (Result<RecordRead, AppError>, Claimed) {
    app.read_record_claim_and_identity(&target("a"), &CLAIM, |_| true)
        .await
        .unwrap()
}

fn is_fresh(read: &Result<RecordRead, AppError>) -> bool {
    matches!(read, Ok(RecordRead::Fresh(record))
        if matches!(&record.content, RecordContent::Value(held) if *held == value(&["a"])))
}

fn status(claim: &Claimed) -> Option<ClaimStatus> {
    let (claim, _) = claim.as_ref().ok()?;
    Some(claim.as_ref()?.view.status)
}

fn identity(claim: &Claimed) -> Option<&Result<IdentityRefresh, AppError>> {
    claim.as_ref().ok()?.1.as_ref()
}

/// Whether the claim's read ended on the answer of a Dispatch that doesn't host the account.
fn is_not_hosted(claim: &Claimed) -> bool {
    matches!(claim, Err(AppError::Dispatch(answer)) if answer.is_not_hosted())
}

/// Each was asked once, and the service for nothing else.
fn assert_asked_once(arrivals: &Arrivals, case: &str) {
    assert_eq!(EACH.map(|side| arrivals.asked(side)), [1; 3], "{case}");
    assert_eq!(*arrivals.others.lock().unwrap(), 0, "{case}");
}

/// The app is stopped: the next call asks no server.
async fn assert_stopped(app: &mut App, arrivals: &Arrivals, case: &str) {
    assert!(app.alarm().is_some(), "{case}");
    arrivals.arm_all(&EACH);
    let next = app
        .read_record_claim_and_identity(&target("a"), &CLAIM, |_| true)
        .await;
    assert_eq!(next.unwrap_err(), Refusal::Stopped.into(), "{case}");
    assert_eq!(EACH.map(|side| arrivals.asked(side)), [0; 3], "{case}");
}

fn stored(w: &World, app: &App) -> Vec<KeyValue> {
    w.store.scan(app.session.ns(), b"", None, u32::MAX).unwrap()
}

/// The request for `side` gets no answer. The connection fails or, if `late`, it times out.
fn fail(w: &World, side: Side, late: bool) {
    let path = match side {
        Side::Record => "/records/",
        Side::Claim => "/claims/",
        Side::Identity => return w.homeserver.set_down(true),
    };
    let (path, after) = (path.to_owned(), 0);
    w.dispatch.fail_next(match late {
        true => Fault::Unanswered { path, after },
        false => Fault::Unreachable { path, after },
    });
}

#[tokio::test]
async fn test_record_beside_claim_takes_each_answer_in_any_order() {
    for order in orders() {
        let case = format!("{order:?}");
        let (w, mut app, arrivals) = setup(false).await;
        let version = publish_newer(&w, &app);
        arrivals.arm_all(&order);
        let (record, claim) = read(&mut app).await;
        assert!(is_fresh(&record), "{case}: {record:?}");
        assert_eq!(status(&claim), Some(ClaimStatus::Attempting), "{case}");
        let confirmed = Ok(IdentityRefresh::Newer {
            version,
            confirmed_at: START,
        });
        assert_eq!(identity(&claim), Some(&confirmed), "{case}");
        assert_asked_once(&arrivals, &case);
        assert_eq!(app.identity_confirmed_at(), Some(START), "{case}");
        assert_eq!(app.alarm(), None, "{case}");
        app.receive(None).await.unwrap();
    }
}

/// One that fails, or whose answer never comes, leaves the others: only beside a claim that can't
/// be read does the identity's result count for nothing.
#[tokio::test]
async fn test_record_beside_claim_failure_leaves_the_others() {
    for order in orders() {
        for (failing, late) in EACH
            .into_iter()
            .flat_map(|side| [(side, false), (side, true)])
        {
            let case = format!("{failing:?} failing, {order:?}, late: {late}");
            let (w, mut app, arrivals) = setup(true).await;
            fail(&w, failing, late);
            arrivals.arm_all(&order);
            let (record, claim) = read(&mut app).await;
            assert_asked_once(&arrivals, &case);
            assert_eq!(app.alarm(), None, "{case}");
            if failing == Side::Record {
                assert!(
                    matches!(
                        &record,
                        Ok(RecordRead::Kept {
                            record: Some(_),
                            reason: KeptReason::Unreachable(_),
                        })
                    ),
                    "{case}: {record:?}"
                );
            } else {
                assert!(is_fresh(&record), "{case}: {record:?}");
            }
            if failing == Side::Claim {
                assert!(
                    matches!(claim, Err(AppError::Transport(_))),
                    "{case}: {claim:?}"
                );
                continue;
            }
            assert_eq!(status(&claim), Some(ClaimStatus::Settled), "{case}");
            let found = match failing {
                Side::Identity => IdentityRefresh::Unavailable,
                _ => IdentityRefresh::Current {
                    confirmed_at: START,
                },
            };
            assert_eq!(identity(&claim), Some(&Ok(found)), "{case}");
        }
    }
}

/// Where the Homeserver never answers, a claim that can't be read ends the call, with the record's
/// result beside it. One that was read waits for the Homeserver.
#[tokio::test]
async fn test_record_beside_claim_only_a_claim_that_is_read_waits_for_the_homeserver() {
    for claim_fails in [true, false] {
        let (w, mut app, arrivals) = setup(true).await;
        publish_another_body(&w, &app);
        *arrivals.silent.lock().unwrap() = Some(Side::Identity);
        if claim_fails {
            fail(&w, Side::Claim, false);
        }
        arrivals.arm_all(&EACH);
        let reads = tokio::time::timeout(Duration::from_millis(500), read(&mut app)).await;
        assert_eq!(arrivals.asked(Side::Identity), 1);
        assert_eq!(app.alarm(), None);
        if claim_fails {
            let (record, claim) = reads.expect("no wait for the Homeserver");
            assert!(is_fresh(&record), "{record:?}");
            assert!(matches!(claim, Err(AppError::Transport(_))), "{claim:?}");
        } else {
            assert!(reads.is_err(), "{reads:?}");
        }
    }
}

/// A record that ends the attempt has the call wait for the Dispatch alone, whether it could be
/// read or not. The next call asks for all three again.
#[tokio::test]
async fn test_record_beside_claim_record_that_ends_the_attempt_waits_for_no_homeserver() {
    for record_fails in [false, true] {
        let case = format!("record fails {record_fails}");
        let (w, mut app, arrivals) = setup(true).await;
        publish_another_body(&w, &app);
        *arrivals.silent.lock().unwrap() = Some(Side::Identity);
        if record_fails {
            fail(&w, Side::Record, false);
        }
        arrivals.arm_all(&EACH);
        let (target, mut judged) = (target("a"), None);
        let reads = app.read_record_claim_and_identity(&target, &CLAIM, |record| {
            judged = Some(is_fresh(record));
            false
        });
        let reads = tokio::time::timeout(Duration::from_secs(5), reads).await;
        let (record, claim) = reads.expect("no wait for the Homeserver").unwrap();
        assert_eq!(judged, Some(!record_fails), "{case}");
        assert_eq!(is_fresh(&record), !record_fails, "{case}: {record:?}");
        assert_eq!(status(&claim), Some(ClaimStatus::Settled), "{case}");
        assert_eq!(identity(&claim), None, "{case}");
        assert_asked_once(&arrivals, &case);
        assert_eq!(app.alarm(), None, "{case}");
        assert_eq!(app.identity_confirmed_at(), None, "{case}");
        *arrivals.silent.lock().unwrap() = None;
        arrivals.arm_all(&EACH);
        let (_, claim) = read(&mut app).await;
        assert_asked_once(&arrivals, &case);
        let alarm = identity(&claim);
        assert!(
            matches!(alarm, Some(Err(AppError::Alarm(_)))),
            "{case}: {alarm:?}"
        );
    }
}

/// An answer of the Homeserver that is there by then is taken whatever the record shows: a newer
/// copy is held and confirmed, and an alarm it raises stops the app.
#[tokio::test]
async fn test_record_beside_claim_identity_that_is_there_counts_after_any_record() {
    for alarms in [false, true] {
        let (w, mut app, arrivals) = setup(true).await;
        let newer = if alarms {
            publish_another_body(&w, &app);
            app.own_identity().version()
        } else {
            publish_newer(&w, &app)
        };
        arrivals.arm_all(&[Side::Identity, Side::Record, Side::Claim]);
        let target = target("a");
        let reads = app.read_record_claim_and_identity(&target, &CLAIM, |_| {
            panic!("asked although there is nothing to wait for")
        });
        let (record, claim) = reads.await.unwrap();
        assert!(is_fresh(&record), "{record:?}");
        assert_eq!(status(&claim), Some(ClaimStatus::Settled));
        assert_asked_once(&arrivals, "there already");
        assert_eq!(app.own_identity().version(), newer);
        if alarms {
            let told = Err(AppError::Alarm(app.alarm().cloned().unwrap()));
            assert_eq!(identity(&claim), Some(&told));
            assert_stopped(&mut app, &arrivals, "alarm").await;
        } else {
            assert!(matches!(
                identity(&claim),
                Some(Ok(IdentityRefresh::Newer { .. }))
            ));
            assert_eq!(app.identity_confirmed_at(), Some(START));
        }
    }
}

/// A host that reads one file at a time for an identity.
struct OneAtATime {
    inner: Arc<dyn HomeserverReader>,
    slot: tokio::sync::Mutex<()>,
}

impl HomeserverReader for OneAtATime {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        Box::pin(async move {
            let _slot = self.slot.lock().await;
            self.inner.get(identity, path, limit_ms).await
        })
    }
}

/// A Dispatch that answers that it doesn't host the account has the app read its `identity.json`
/// once more, while the read made beside may still be out. That one goes on, so the second gets
/// its turn also where the host reads one file at a time.
#[tokio::test]
async fn test_record_beside_claim_second_identity_read_waits_for_no_stopped_one() {
    for path in ["/records/", "/claims/"] {
        let (w, mut app, arrivals) = setup(true).await;
        w.dispatch.fail_next(Fault::Error {
            path: path.to_owned(),
            code: ErrorCode::NotFound,
            current: not_hosted_current(),
        });
        app.env.homeserver = Arc::new(OneAtATime {
            inner: Arc::clone(&app.env.homeserver),
            slot: tokio::sync::Mutex::default(),
        });
        arrivals.arm_all(&EACH);
        let reads = tokio::time::timeout(Duration::from_secs(5), read(&mut app)).await;
        let (record, claim) = reads.expect("both reads of the file end");
        if path == "/claims/" {
            assert!(is_fresh(&record), "{record:?}");
            assert!(is_not_hosted(&claim), "{claim:?}");
        } else {
            assert!(!is_fresh(&record), "{record:?}");
            assert!(identity(&claim).unwrap().is_ok(), "{claim:?}");
        }
        assert_eq!(arrivals.asked(Side::Identity), 2, "{path}");
    }
}

/// A call dropped while the Dispatch left one request unanswered takes no answer, not the one of
/// the Homeserver either. The next call takes all of them.
#[tokio::test]
async fn test_record_beside_claim_dropped_takes_no_answer() {
    for silent in [Side::Record, Side::Claim] {
        let (w, mut app, arrivals) = setup(false).await;
        let version = app.own_identity().version();
        let newer = publish_newer(&w, &app);
        let before = stored(&w, &app);
        *arrivals.silent.lock().unwrap() = Some(silent);
        let mut others = EACH.to_vec();
        others.retain(|side| *side != silent);
        others.push(silent);
        arrivals.arm_all(&others);
        {
            let target = target("a");
            let mut read =
                std::pin::pin!(app.read_record_claim_and_identity(&target, &CLAIM, |_| true));
            for _ in 0..50 {
                assert!(read.as_mut().now_or_never().is_none(), "{silent:?}");
            }
        }
        assert_asked_once(&arrivals, &format!("{silent:?}"));
        assert_eq!(stored(&w, &app), before, "{silent:?}");
        assert_eq!(app.own_identity().version(), version, "{silent:?}");
        assert_eq!(app.identity_confirmed_at(), None, "{silent:?}");
        *arrivals.silent.lock().unwrap() = None;
        arrivals.arm_all(&EACH);
        let (record, claim) = read(&mut app).await;
        assert!(is_fresh(&record), "{silent:?}: {record:?}");
        assert_eq!(status(&claim), Some(ClaimStatus::Attempting), "{silent:?}");
        assert_eq!(app.own_identity().version(), newer, "{silent:?}");
    }
}

/// What is there no more is what that read tells, and the others tell what they found: a record
/// another device deleted, a claim deleted after its window, and this app, removed.
#[tokio::test]
async fn test_record_beside_claim_removal_is_told_by_its_own_read() {
    for order in orders() {
        for removed in EACH {
            let case = format!("{removed:?} removed, {order:?}");
            let (w, mut app, arrivals) = setup(true).await;
            match removed {
                Side::Record => {
                    let (_, delete) = app.record_op(&target("a"), None, vec![]).await.unwrap();
                    w.dispatch.app_op(&app_keys("wallet"), delete).unwrap();
                }
                Side::Claim => {
                    w.clock.advance_ms(30 * DAY_MS + RECONCILIATION_MS);
                    forget_claim(&w);
                }
                Side::Identity => {
                    let mut body = app.own_identity().body().clone();
                    body.version += 1;
                    body.apps.retain(|listed| listed.app_id != app.app_id());
                    let without = IdentityDoc::sign(&w.alice, body).unwrap();
                    w.homeserver.publish(&without).unwrap();
                }
            }
            arrivals.arm_all(&order);
            let (record, claim) = read(&mut app).await;
            assert_asked_once(&arrivals, &case);
            assert_eq!(app.alarm(), None, "{case}");
            if removed == Side::Record {
                assert!(
                    matches!(&record, Ok(RecordRead::Fresh(held))
                        if held.content == RecordContent::Deleted),
                    "{case}: {record:?}"
                );
            } else {
                assert!(is_fresh(&record), "{case}: {record:?}");
            }
            let settled = (removed != Side::Claim).then_some(ClaimStatus::Settled);
            assert_eq!(status(&claim), settled, "{case}");
            let found = identity(&claim).unwrap().as_ref().unwrap();
            let gone = removed == Side::Identity;
            assert_eq!(
                matches!(found, IdentityRefresh::Newer { .. }),
                gone,
                "{case}"
            );
            assert_eq!(app.not_current_here().is_some(), gone, "{case}");
        }
    }
}

/// An alarm is the result of the read that showed it, and stops the app: a record read before it
/// is told all the same, and nothing of the Dispatch after it is taken.
#[tokio::test]
async fn test_record_beside_claim_alarm_in_one_stops_the_app() {
    for order in orders() {
        for alarming in EACH {
            let case = format!("{alarming:?}, {order:?}");
            let (w, mut app, arrivals) = setup(true).await;
            match alarming {
                Side::Record => w.dispatch.fail_next(Fault::Head {
                    path: "/records/".into(),
                    at: Some(w.dispatch.tip_seq()),
                    forked: true,
                }),
                Side::Claim => forget_claim(&w),
                Side::Identity => publish_another_body(&w, &app),
            }
            arrivals.arm_all(&order);
            let (record, claim) = read(&mut app).await;
            assert_asked_once(&arrivals, &case);
            let rollback =
                |error: &AppError| matches!(error, AppError::Alarm(Alarm::Rollback { .. }));
            match alarming {
                Side::Record => {
                    assert!(record.as_ref().is_err_and(rollback), "{case}: {record:?}");
                    assert_eq!(claim, Err(Refusal::Stopped.into()), "{case}");
                }
                Side::Claim => {
                    assert!(is_fresh(&record), "{case}: {record:?}");
                    assert!(claim.as_ref().is_err_and(rollback), "{case}: {claim:?}");
                }
                Side::Identity => {
                    assert!(is_fresh(&record), "{case}: {record:?}");
                    assert_eq!(status(&claim), Some(ClaimStatus::Settled), "{case}");
                    assert!(
                        matches!(
                            identity(&claim),
                            Some(Err(AppError::Alarm(Alarm::Equivocation { .. })))
                        ),
                        "{case}: {claim:?}"
                    );
                }
            }
            assert_stopped(&mut app, &arrivals, &case).await;
        }
    }
}

/// A service time that went back is told before anything is taken from the Dispatch. A newer
/// document that came by then is taken, as beside a claim that can't be read.
#[tokio::test]
async fn test_record_beside_claim_time_that_went_back_is_told_first() {
    let (w, mut app, arrivals) = setup(true).await;
    let newer = publish_newer(&w, &app);
    let held = app.highest_service_time().unwrap();
    w.clock.set_ms(held - 1);
    w.dispatch.lock().stamped_ms = held - 1;
    arrivals.arm_all(&[Side::Identity, Side::Claim, Side::Record]);
    let (record, claim) = read(&mut app).await;
    assert!(
        matches!(record, Err(AppError::Alarm(Alarm::ServiceTimeBackwards { highest, signed }))
            if highest == held && signed == held - 1),
        "{record:?}"
    );
    assert_eq!(claim, Err(Refusal::Stopped.into()));
    assert_eq!(app.own_identity().version(), newer);
    assert_stopped(&mut app, &arrivals, "time").await;
    assert!(w.load(app.app_id()).await.alarm().is_some());
}

/// The answer to `side` is stamped `at_ms`, also where the one given before it is stamped later.
/// The requests go out within 5 minutes of it, so none is sent again.
fn stamp(w: &World, arrivals: &Arrivals, side: Side, at_ms: u64) {
    let (clock, dispatch) = (Arc::clone(&w.clock), Arc::clone(&w.dispatch));
    arrivals.before(side, move || {
        clock.set_ms(at_ms);
        dispatch.lock().stamped_ms = at_ms;
    });
}

/// How the Dispatch says that the claim is gone.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Gone {
    /// `404 not_found` with the head.
    Refused,
    /// The same without a head, against Dispatch wire 7.1: its time counts all the same.
    Headless,
    /// As for an identity it doesn't host, with a head all the same, against Dispatch wire 7.3
    /// step 2: its time counts in no comparison.
    NotHosted,
}

impl Gone {
    fn script(self, w: &World) {
        let path = "/claims/".to_owned();
        match self {
            Self::Refused => {}
            Self::Headless => w.dispatch.fail_next(Fault::Head {
                path,
                at: None,
                forked: false,
            }),
            Self::NotHosted => w.dispatch.fail_next(Fault::Error {
                path,
                code: ErrorCode::NotFound,
                current: not_hosted_current(),
            }),
        }
    }
}

/// A claim that is gone is judged by the time of its own answer: 1 ms before the Dispatch may have
/// deleted it is a rollback, though the record's answer is stamped after that time. The answer of a
/// Dispatch that doesn't host the account is none about the claim, whatever the time.
#[tokio::test]
async fn test_record_beside_claim_missing_claim_is_judged_by_its_own_time() {
    let deletable = START + 30 * DAY_MS + RECONCILIATION_MS;
    for gone in [Gone::Refused, Gone::Headless, Gone::NotHosted] {
        for order in orders() {
            for at in [deletable - 1, deletable] {
                let case = format!("{gone:?}, {order:?}, {at}");
                let (w, mut app, arrivals) = setup(true).await;
                forget_claim(&w);
                gone.script(&w);
                w.clock.set_ms(deletable - 1_000);
                stamp(&w, &arrivals, Side::Claim, at);
                stamp(&w, &arrivals, Side::Record, deletable + 1);
                arrivals.arm_all(&order);
                let (record, claim) = read(&mut app).await;
                assert!(is_fresh(&record), "{case}: {record:?}");
                assert_eq!(app.highest_service_time(), Some(deletable + 1), "{case}");
                if gone == Gone::NotHosted {
                    assert!(is_not_hosted(&claim), "{case}: {claim:?}");
                    assert_eq!(app.alarm(), None, "{case}");
                } else if at < deletable {
                    assert!(
                        matches!(claim, Err(AppError::Alarm(Alarm::Rollback { .. }))),
                        "{case}: {claim:?}"
                    );
                } else {
                    assert!(matches!(claim, Ok((None, _))), "{case}: {claim:?}");
                    assert_eq!(app.alarm(), None, "{case}");
                }
            }
        }
    }
}

/// A claim read open is held to the time of its own answer: it may have been finished right after,
/// before the record's answer was stamped, and is deleted in its time from then.
#[tokio::test]
async fn test_record_beside_claim_open_claim_is_noted_at_its_own_time() {
    const UNPINNED: [u8; 32] = [77; 32];
    let read_at = START + DAY_MS;
    let deletable = read_at + MAX_CLAIM_AGE_MS;
    for order in orders() {
        for (at, rollback) in [(deletable - 1, true), (deletable, false)] {
            let case = format!("{order:?}, {at}");
            let (w, mut app, arrivals) = setup(true).await;
            let opened = ClaimOp::attempt(UNPINNED, 0, ATTEMPT, 3600, None);
            w.dispatch
                .app_op(&app_keys("phone"), opened.kind())
                .unwrap();
            w.clock.set_ms(read_at - 1_000);
            stamp(&w, &arrivals, Side::Claim, read_at);
            stamp(&w, &arrivals, Side::Record, read_at + 1);
            arrivals.arm_all(&order);
            let (record, claim) = app
                .read_record_claim_and_identity(&target("a"), &UNPINNED, |_| true)
                .await
                .unwrap();
            assert!(is_fresh(&record), "{case}: {record:?}");
            assert_eq!(status(&claim), Some(ClaimStatus::Attempting), "{case}");
            assert_eq!(app.highest_service_time(), Some(read_at + 1), "{case}");
            w.dispatch.lock().shared.delete_claim(&UNPINNED);
            w.clock.set_ms(at);
            let gone = app.read_claim(&UNPINNED).await;
            if rollback {
                assert!(
                    matches!(gone, Err(AppError::Alarm(Alarm::Rollback { .. }))),
                    "{case}: {gone:?}"
                );
            } else {
                assert_eq!(gone, Ok(None), "{case}");
                assert_eq!(app.alarm(), None, "{case}");
            }
        }
    }
}

/// The Dispatch that answers neither the record nor the claim counts as absent once, as after one
/// read.
#[tokio::test]
async fn test_record_beside_claim_counts_one_try_at_an_absent_service() {
    let refuse = |w: &World, path: &str| {
        w.dispatch.fail_next(Fault::UnknownCode {
            path: path.to_owned(),
            status: 503,
            code: "unavailable_here".into(),
            retry_after: None,
        });
    };
    let (w, mut alone, _) = setup(true).await;
    refuse(&w, "/records/");
    alone.read_record_fresh(&target("a")).await.unwrap();
    assert!(alone.state.health.unanswered());

    for order in orders() {
        let (w, mut app, arrivals) = setup(true).await;
        refuse(&w, "/records/");
        refuse(&w, "/claims/");
        arrivals.arm_all(&order);
        let (record, claim) = read(&mut app).await;
        assert!(matches!(record, Ok(RecordRead::Kept { .. })), "{record:?}");
        assert!(claim.is_err(), "{order:?}: {claim:?}");
        assert_eq!(app.state.health, alone.state.health, "{order:?}");
    }
}

/// A commit that fails as the record is taken is the record's error, and the claim is taken on the
/// state as stored.
#[tokio::test]
async fn test_record_beside_claim_failed_commit_of_the_record_leaves_the_claim() {
    let (w, mut app, arrivals) = setup(true).await;
    // The time of the record's answer is new, so there is something to save.
    w.clock.advance_ms(1_000);
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    store.fail_put_once(b"");
    app.set_store(StoreHandle::inline(store));
    arrivals.arm_all(&EACH);
    let (record, claim) = read(&mut app).await;
    assert!(matches!(record, Err(AppError::Store(_))), "{record:?}");
    assert_eq!(status(&claim), Some(ClaimStatus::Settled));
    assert!(identity(&claim).unwrap().is_ok(), "{claim:?}");
    let loaded = w.load(app.app_id()).await;
    assert_eq!(
        loaded.state.commit.service_time,
        app.state.commit.service_time
    );
}

/// Another call that comes ends both reads of the Dispatch, and the call waits for no Homeserver.
#[tokio::test]
async fn test_record_beside_claim_gives_way_to_a_waiting_call() {
    let (_w, mut app, arrivals) = setup(true).await;
    *arrivals.silent.lock().unwrap() = Some(Side::Record);
    arrivals.arm_all(&EACH);
    let calls = WaitingCalls::default();
    let _reads = app.reads_give_way_to(&calls);
    let target = target("a");
    let (record, claim) = {
        let mut read =
            std::pin::pin!(app.read_record_claim_and_identity(&target, &CLAIM, |_| true));
        assert!(read.as_mut().now_or_never().is_none());
        let _waiting = calls.add();
        read.as_mut().now_or_never().unwrap().unwrap()
    };
    let gave_way = AppError::from(TransportError::GaveWay);
    assert_eq!(record.unwrap_err(), gave_way);
    assert_eq!(claim.unwrap_err(), gave_way);
    assert_eq!(app.alarm(), None);
}
