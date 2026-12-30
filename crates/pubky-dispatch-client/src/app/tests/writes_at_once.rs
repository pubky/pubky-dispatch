//! Changes of the admission lists sent at the same time ([`App::submit_at_once`]): one round, each
//! batch saved before any is sent, each answer settled as if it had been sent alone, and whatever
//! has no answer kept and sent again once.

use ed25519_dalek::SigningKey;
use futures_util::FutureExt;
use pubky_dispatch_core::chain::SignedHead;
use pubky_dispatch_core::http::ErrorCode;

use super::moves::{Router, import_at_next, publish_generation_two};
use super::reads_at_once::{ORDERS, STEP_MS, Setup, target};
use super::shared_flows::value;
use super::*;
use crate::app::batch::{PENDING_PREFIX, PendingBatch};
use crate::app::{Alarm, AppError, KeptBatchesLeft, OpBatch, Refusal, WaitingCalls};
use crate::client::{Batch, Submitted};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;
use crate::transport::Transport;

type Answers = Vec<Result<Submitted, AppError>>;

/// What becomes of the requests at the path given.
type FaultAt = fn(String) -> Fault;

/// The entries each batch of a test holds.
const ENTRIES: u8 = 3;

/// The contact `n` of the batch `of`.
fn peer(of: u8, n: u8) -> [u8; 32] {
    let mut peer = [9; 32];
    (peer[0], peer[1]) = (of, n);
    peer
}

fn put(pubky: [u8; 32]) -> OpKind {
    OpKind::AllowPut {
        pubky,
        reason: PeerReason::Kept,
    }
}

fn keep(of: u8) -> OpBatch {
    (0..ENTRIES).fold(OpBatch::new(), |batch, n| batch.op(put(peer(of, n))))
}

fn three() -> Vec<OpBatch> {
    vec![keep(1), keep(2), keep(3)]
}

/// Answer the requests of [`three`] in this order, none before each was asked.
fn arm(s: &Setup, order: [usize; 3]) {
    let names = order.map(|place| format!("/ops/{}", place + 1));
    s.arrivals.arm(&names.each_ref().map(String::as_str));
}

/// The order that has the batch `of` answered first.
fn first(of: u8) -> [usize; 3] {
    let place = usize::from(of);
    [place - 1, place % 3, (place + 1) % 3]
}

/// The batches of [`three`] beside `of`.
fn others(of: u8) -> Vec<u8> {
    (1..=3).filter(|other| *other != of).collect()
}

/// [`three`] sent with `fault` for the batch `of`, whose result alone is an error.
async fn one_fails(of: u8, fault: Fault) -> (Setup, Answers) {
    let mut s = Setup::new(&Permission::ALL).await;
    arm(&s, first(of));
    s.w.dispatch.fail_next(fault);
    let answers = s.app.submit_at_once(three()).await.unwrap();
    for (batch, answer) in (1..).zip(&answers) {
        assert_eq!(answer.is_err(), batch == of, "{of}: {answers:?}");
    }
    assert_eq!(s.arrivals.asked().len(), 3, "{of}");
    (s, answers)
}

/// The app opened again on what the store holds.
async fn reopen(s: &Setup) -> App {
    let transport = Arc::clone(&s.arrivals) as Arc<dyn Transport>;
    let store = Arc::clone(&s.w.store) as Arc<dyn StateStore>;
    let env = s.w.signer.env_with(store, transport);
    App::load(env, s.w.protocol.clone(), World::config(), s.app.app_id())
        .await
        .unwrap()
}

/// How many of the requests `asked` were writes.
fn written_to(asked: &[String]) -> usize {
    asked.iter().filter(|name| name.contains("/ops")).count()
}

fn ops_path() -> String {
    "/ops".to_owned()
}

/// The contacts the Dispatch put on the list, in its order.
fn applied(s: &Setup) -> Vec<[u8; 32]> {
    let applied = s.w.dispatch.applied();
    let put = applied.iter().filter_map(|op| match &op.body().kind {
        OpKind::AllowPut { pubky, .. } => Some(*pubky),
        _ => None,
    });
    put.collect()
}

fn contacts(batches: &[u8]) -> Vec<[u8; 32]> {
    let of = |of: &u8| {
        let of = *of;
        (0..ENTRIES).map(move |n| peer(of, n))
    };
    batches.iter().flat_map(of).collect()
}

/// Of the three batches, those whose contacts the app admits: all of one or none.
async fn admitted(app: &App) -> Vec<u8> {
    let mut admitted = Vec::new();
    for of in 1..=3 {
        let mut known = Vec::new();
        for n in 0..ENTRIES {
            known.push(app.admits(&peer(of, n)).await.unwrap());
        }
        assert!(known.iter().all(|one| *one == known[0]), "{of}: {known:?}");
        if known[0] {
            admitted.push(of);
        }
    }
    admitted
}

/// The kept batches in the order they go: the first contact's batch of each, and whether it may
/// have been sent.
async fn kept(app: &App) -> Vec<(u8, bool)> {
    let first_of = |pending: &PendingBatch| {
        let batch = Batch::from_body(pending.body.clone()).unwrap();
        match &batch.ops()[0].body().kind {
            OpKind::AllowPut { pubky, .. } => pubky[0],
            other => panic!("{other:?}"),
        }
    };
    let kept = app.kept_in_order().await.unwrap();
    kept.iter()
        .map(|(_, pending)| (first_of(pending), pending.kept_ms.is_some()))
        .collect()
}

/// Every kept batch goes, one after the other, and each contact of `batches` is on the list,
/// written once.
async fn ends_with(s: &Setup, app: &mut App, batches: &[u8], case: &str) {
    s.arrivals.arm(&[]);
    *s.arrivals.until.lock().unwrap() = usize::MAX;
    let left = app.kept_batches().await.unwrap().len();
    let done = app.send_kept_batches().await.unwrap();
    assert_eq!(done, KeptBatchesLeft::Nothing, "{case}");
    assert_eq!(written_to(&s.arrivals.asked()), left, "{case}");
    let mut written = applied(s);
    written.sort_unstable();
    assert_eq!(written, contacts(batches), "{case}");
    assert_eq!(admitted(app).await, batches, "{case}");
    app.receive(None).await.unwrap();
    assert_eq!(app.alarm(), None, "{case}");
    assert_eq!(admitted(app).await, batches, "{case}");
}

/// A setup on a store that `fault` breaks.
async fn on(fault: StoreFault) -> (Setup, Arc<FaultStore>) {
    let w = World::new();
    let store = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        fault,
    ));
    let held = Arc::clone(&store) as Arc<dyn StateStore>;
    (Setup::with_store(w, held, &Permission::ALL).await, store)
}

/// All are under way before any is answered, each is asked once, and each result is that of its
/// own batch: the Dispatch may answer in any order, and its feed then fits what the app holds.
#[tokio::test]
async fn test_writes_at_once_settle_each_answer_in_any_order() {
    for order in ORDERS {
        let mut s = Setup::new(&Permission::ALL).await;
        arm(&s, order);
        let start = s.w.clock.now_ms();
        let answers = s.app.submit_at_once(three()).await.unwrap();
        for (of, answer) in (1..).zip(&answers) {
            let submitted = answer.as_ref().unwrap();
            assert_eq!(submitted.proofs.len(), usize::from(ENTRIES), "{order:?}");
            let seq = submitted.proofs[0].envelope().seq;
            let written = s.w.dispatch.applied();
            let written = written.iter().map(|op| &op.body().kind);
            assert!(
                written.clone().any(|kind| *kind == put(peer(of, 0))),
                "{order:?}"
            );
            let place = order.iter().position(|one| one + 1 == usize::from(of));
            let earlier = answers
                .iter()
                .flatten()
                .filter(|other| other.head.seq < seq);
            assert_eq!(Some(earlier.count()), place, "{order:?}");
            let at = start + u64::try_from(place.unwrap()).unwrap() * STEP_MS;
            assert_eq!(submitted.server_time_ms, at, "{order:?}");
        }
        assert_eq!(answers.len(), 3, "{order:?}");
        assert_eq!(s.arrivals.asked().len(), 3, "{order:?}");
        assert!(kept(&s.app).await.is_empty(), "{order:?}");
        let newest = start + 2 * STEP_MS;
        assert_eq!(s.app.highest_service_time(), Some(newest), "{order:?}");
        assert_eq!(admitted(&s.app).await, [1, 2, 3], "{order:?}");
        s.app.receive(None).await.unwrap();
        assert_eq!(s.app.alarm(), None, "{order:?}");
        assert_eq!(admitted(&s.app).await, [1, 2, 3], "{order:?}");
    }
}

/// One saves all of them, one says that all may have been sent, and one settles each answer.
#[tokio::test]
async fn test_writes_at_once_take_two_commits_and_one_for_each_answer() {
    let (mut s, store) = on(StoreFault::None).await;
    let before = store.commits();
    let answers = s.app.submit_at_once(three()).await.unwrap();
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(store.commits() - before, 2 + 3);
}

/// What becomes of one batch without an answer, and of the two beside it: they are settled, and it
/// stays kept, as one that may have been sent unless its request never left.
#[tokio::test]
async fn test_writes_at_once_lost_one_leaves_the_others() {
    let faults: [(FaultAt, bool); 3] = [
        (|path| Fault::LoseAnswer { path }, true),
        (|path| Fault::Unanswered { path, after: 0 }, true),
        (|path| Fault::Unreachable { path, after: 0 }, false),
    ];
    for of in 1..=3 {
        for (n, (fault, sent)) in faults.iter().enumerate() {
            let case = format!("{of} failing, fault {n}");
            let (s, answers) = one_fails(of, fault(ops_path())).await;
            let error = answers[usize::from(of) - 1].as_ref().unwrap_err();
            assert!(error.kept_batch().is_some(), "{case}: {error:?}");
            assert!(matches!(error.unkept(), AppError::Transport(_)), "{case}");
            assert_eq!(kept(&s.app).await, [(of, *sent)], "{case}");
            assert_eq!(admitted(&s.app).await, others(of), "{case}");
            ends_with(&s, &mut reopen(&s).await, &[1, 2, 3], &case).await;
        }
    }
}

/// The Dispatch refuses one of the batches with `code`.
fn refuse(code: ErrorCode) -> Fault {
    Fault::Error {
        path: ops_path(),
        code,
        current: Value::Null,
    }
}

/// A batch the Dispatch refuses for good is dropped, and one it refuses for now is kept until its
/// `retry_after` is over. The two beside it are settled.
#[tokio::test]
async fn test_writes_at_once_refused_one_leaves_the_others() {
    for of in 1..=3 {
        let place = usize::from(of) - 1;
        let (s, answers) = one_fails(of, refuse(ErrorCode::PermissionMissing)).await;
        let refused = answers[place].as_ref().unwrap_err();
        assert_eq!(refused.code(), Some(ErrorCode::PermissionMissing));
        assert_eq!(refused.kept_batch(), None, "{refused:?}");
        ends_with(&s, &mut reopen(&s).await, &others(of), "refused").await;

        let (mut s, answers) = one_fails(of, refuse(ErrorCode::RateLimited)).await;
        let limited = answers[place].as_ref().unwrap_err();
        assert!(limited.kept_batch().is_some(), "{limited:?}");
        assert_eq!(limited.code(), Some(ErrorCode::RateLimited));
        assert_eq!(kept(&s.app).await, [(of, true)]);
        let asked = s.arrivals.asked().len();
        let left = s.app.send_kept_batches().await.unwrap();
        assert_eq!(left, KeptBatchesLeft::Unsent);
        assert_eq!(s.arrivals.asked().len(), asked, "none before its time");
        s.w.clock.advance_ms(61_000);
        ends_with(&s, &mut reopen(&s).await, &[1, 2, 3], "limited").await;
    }
}

/// A service time that went back stops the app while the other requests are under way, before any
/// answer is taken: all three stay kept.
#[tokio::test]
async fn test_writes_at_once_time_that_went_back_ends_the_others() {
    let mut s = Setup::new(&Permission::ALL).await;
    let held = s.app.highest_service_time().unwrap();
    arm(&s, [1, 0, 2]);
    s.set_clock_before(0, held - 1);
    *s.arrivals.until.lock().unwrap() = 1;
    let answers = s.app.submit_at_once(three()).await.unwrap();
    for answer in &answers {
        let error = answer.as_ref().unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
        assert!(
            matches!(
                error.unkept(),
                AppError::Alarm(Alarm::ServiceTimeBackwards { .. })
            ),
            "{error:?}"
        );
    }
    assert_eq!(kept(&s.app).await, [(1, true), (2, true), (3, true)]);
    assert_eq!(applied(&s), contacts(&[2]));
    assert!(admitted(&s.app).await.is_empty());
    assert_stopped(&mut s).await;
}

/// The Dispatch's head once `later` more operations are applied, with another chain hash.
fn head_of_another_chain(s: &Setup, later: u64) -> Value {
    let service = SigningKey::from_bytes(&identity("alice").service_secret());
    let mut tip = *s.w.dispatch.lock().tips.last().unwrap();
    tip.seq += later;
    tip.chain_hash = [0x55; 32];
    SignedHead::sign(&service, &s.w.alice.public(), &tip).to_value()
}

/// The next call asks nothing, and the app opened again is stopped too.
async fn assert_stopped(s: &mut Setup) {
    s.arrivals.arm(&[]);
    let error = s.app.submit_at_once(vec![keep(4)]).await.unwrap_err();
    assert_eq!(error, Refusal::Stopped.into());
    assert!(s.arrivals.asked().is_empty());
    assert!(reopen(s).await.alarm().is_some());
}

/// The process ends right after each of the call's commits. What it had saved goes from the store,
/// each batch once, whether or not the Dispatch had applied it.
#[tokio::test]
async fn test_writes_at_once_go_on_after_a_crash_at_each_commit() {
    let before = {
        let (_, store) = on(StoreFault::None).await;
        store.commits()
    };
    // Where it ends, how many batches it leaves, whether they may have been sent, and whether they
    // were.
    for (crash, left, stamped, sent) in [
        (StoreFault::StopBefore(before + 1), 0, false, false),
        (StoreFault::StopAfter(before + 1), 3, false, false),
        (StoreFault::StopAfter(before + 2), 3, true, false),
        (StoreFault::StopBefore(before + 3), 3, true, true),
        (StoreFault::StopAfter(before + 3), 2, true, true),
        (StoreFault::StopAfter(before + 4), 1, true, true),
        (StoreFault::StopAfter(before + 5), 0, true, true),
    ] {
        let case = format!("{crash:?}");
        let (mut s, store) = on(crash).await;
        assert_eq!(store.commits(), before);
        arm(&s, [0, 1, 2]);
        s.app.submit_at_once(three()).await.unwrap();
        assert!(store.stopped(), "{case}");
        let mut app = reopen(&s).await;
        let expected: Vec<_> = (4 - left..=3).map(|of| (of, stamped)).collect();
        assert_eq!(kept(&app).await, expected, "{case}");
        let all: &[u8] = if left > 0 || sent { &[1, 2, 3] } else { &[] };
        let written = if sent { contacts(all) } else { Vec::new() };
        assert_eq!(applied(&s), written, "{case}");
        ends_with(&s, &mut app, all, &case).await;
    }
}

/// [`three`] sent, with the first `answered` of `order` answered: [`dropped_call`].
async fn dropped(s: &mut Setup, order: [usize; 3], answered: usize) -> Option<Answers> {
    arm(s, order);
    dropped_call(s, three(), answered).await
}

/// `batches` sent, with the first `answered` of the armed order answered and the rest never: what
/// the call returns, or `None` where it still waits, and is dropped.
async fn dropped_call(s: &mut Setup, batches: Vec<OpBatch>, answered: usize) -> Option<Answers> {
    *s.arrivals.until.lock().unwrap() = answered;
    let mut call = std::pin::pin!(s.app.submit_at_once(batches));
    for _ in 0..50 {
        if let Some(answers) = call.as_mut().now_or_never() {
            return Some(answers.unwrap());
        }
        tokio::task::yield_now().await;
    }
    None
}

/// The kept batches go: the app asks for `asked` of them, and `batches` are on the list.
async fn goes_on(s: &mut Setup, asked: usize, batches: &[u8], case: &str) {
    s.arrivals.arm(&[]);
    let done = s.app.send_kept_batches().await.unwrap();
    assert_eq!(done, KeptBatchesLeft::Nothing, "{case}");
    assert_eq!(written_to(&s.arrivals.asked()), asked, "{case}");
    ends_with(s, &mut reopen(s).await, batches, case).await;
}

/// A call dropped with some of the answers there settled those, and only the others stay kept. They
/// go again, by the same app or by one opened again, and each counts once.
#[tokio::test]
async fn test_writes_at_once_dropped_stay_kept_without_an_answer() {
    let order = [2, 0, 1];
    for answered in 0..3 {
        for reopened in [false, true] {
            let case = format!("{answered} answered, {reopened}");
            let mut s = Setup::new(&Permission::ALL).await;
            assert!(dropped(&mut s, order, answered).await.is_none());
            assert_eq!(*s.arrivals.answered.lock().unwrap(), answered);
            assert_eq!(applied(&s).len(), answered * usize::from(ENTRIES));
            let of_places = |places: &[usize]| {
                let mut batches: Vec<_> = places.iter().map(|place| [1, 2, 3][*place]).collect();
                batches.sort_unstable();
                batches
            };
            let waiting = of_places(&order[answered..]).into_iter();
            let waiting: Vec<_> = waiting.map(|of| (of, true)).collect();
            assert_eq!(kept(&s.app).await, waiting, "{case}");
            let settled = of_places(&order[..answered]);
            assert_eq!(admitted(&s.app).await, settled, "{case}");
            if reopened {
                ends_with(&s, &mut reopen(&s).await, &[1, 2, 3], &case).await;
            } else {
                goes_on(&mut s, 3 - answered, &[1, 2, 3], &case).await;
            }
        }
    }
}

/// What may come between a call that was dropped and the next one.
#[derive(Clone, Copy, Debug, PartialEq)]
enum After {
    Nothing,
    Crash,
    Move,
}

/// A contact is refused for good on a full list, and the call is dropped before the removal beside
/// it is answered. The removal then makes room, and the contact still isn't put on the list: it was
/// refused, also for an app that was opened again or followed the account to another service.
#[tokio::test]
async fn test_writes_at_once_refusal_that_came_stands_once_there_is_room() {
    for after in [After::Nothing, After::Crash, After::Move] {
        let w = World::new();
        let router = Router::of(&w);
        let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
        let mut s = Setup::through(w, store, router.transport(), &Permission::ALL).await;
        s.app.submit_batch(keep(1)).await.unwrap();
        s.w.dispatch
            .set_ops_limits(pubky_dispatch_core::ops::Limits {
                max_kept_peers: u64::from(ENTRIES),
                ..Default::default()
            });
        let (leaving, coming) = (peer(1, 0), peer(4, 0));
        let removal = OpBatch::new().op(OpKind::AllowDelete {
            pubky: leaving,
            reason: PeerReason::Kept,
        });
        let addition = OpBatch::new().op(put(coming));
        s.arrivals.arm(&["/ops/4", "/ops/1"]);
        let answers = dropped_call(&mut s, vec![removal, addition], 1).await;
        assert!(answers.is_none(), "{after:?}: {answers:?}");
        assert_eq!(s.app.kept_batches().await.unwrap().len(), 1, "{after:?}");

        s.arrivals.arm(&[]);
        let mut dispatch = Arc::clone(&s.w.dispatch);
        match after {
            After::Nothing => {}
            After::Crash => s.app = reopen(&s).await,
            After::Move => {
                let (key, next) = import_at_next(&s.w, &router);
                publish_generation_two(&s.w, &next, &key);
                dispatch = next;
                s.app.receive(None).await.unwrap();
                s.app.receive(None).await.unwrap();
                assert_eq!(s.app.cursor().generation, 2);
            }
        }
        let left = s.app.send_kept_batches().await.unwrap();
        assert_eq!(left, KeptBatchesLeft::Nothing, "{after:?}");
        let written = dispatch.applied();
        let written = |kind: &OpKind| written.iter().any(|op| op.body().kind == *kind);
        assert!(!written(&put(coming)), "{after:?}");
        assert!(!s.app.admits(&coming).await.unwrap(), "{after:?}");
        assert!(!s.app.admits(&leaving).await.unwrap(), "{after:?}");
        assert!(s.app.admits(&peer(1, 1)).await.unwrap(), "{after:?}");
    }
}

/// Two batches are refused for now, each with a wait of its own: none goes before the longer one is
/// over, whichever answer is settled last, and also where the call was dropped before all were
/// answered. A wait begun before the device clock was set back is no longer one.
#[tokio::test]
async fn test_writes_at_once_wait_as_long_as_the_longest_asked() {
    let wait = |seconds| Fault::UnknownCode {
        path: ops_path(),
        status: 503,
        code: "busy_now".into(),
        retry_after: Some(seconds),
    };
    for waits in [[60, 1], [1, 60]] {
        let mut s = Setup::new(&Permission::ALL).await;
        arm(&s, [0, 1, 2]);
        for seconds in waits {
            s.w.dispatch.fail_next(wait(seconds));
        }
        let answers = s.app.submit_at_once(three()).await.unwrap();
        assert!(answers[0].is_err() && answers[1].is_err() && answers[2].is_ok());
        s.w.clock.advance_ms(30_000);
        s.arrivals.arm(&[]);
        let left = s.app.send_kept_batches().await.unwrap();
        assert_eq!(left, KeptBatchesLeft::Unsent, "{waits:?}");
        assert_eq!(written_to(&s.arrivals.asked()), 0, "{waits:?}");
        s.w.clock.advance_ms(31_000);
        goes_on(&mut s, 2, &[1, 2, 3], &format!("{waits:?}")).await;
    }

    let mut s = Setup::new(&Permission::ALL).await;
    s.w.dispatch.fail_next(wait(60));
    assert!(dropped(&mut s, first(1), 1).await.is_none());
    s.arrivals.arm(&[]);
    let left = s.app.send_kept_batches().await.unwrap();
    assert_eq!(left, KeptBatchesLeft::Unsent);
    assert_eq!(written_to(&s.arrivals.asked()), 0);
    s.w.clock.advance_ms(61_000);
    goes_on(&mut s, 3, &[1, 2, 3], "dropped").await;

    let mut s = Setup::new(&Permission::ALL).await;
    s.w.dispatch.fail_next(wait(60));
    s.app.submit_at_once(vec![keep(1)]).await.unwrap();
    let (from, until, _) = s.app.kept_wait.as_mut().unwrap();
    (*from, *until) = (*from + 3_600_000, *until + 3_600_000);
    s.w.dispatch.fail_next(wait(10));
    for asked in [1, 0] {
        s.arrivals.arm(&[]);
        let left = s.app.send_kept_batches().await.unwrap();
        assert_eq!(left, KeptBatchesLeft::Unsent);
        assert_eq!(written_to(&s.arrivals.asked()), asked);
    }
}

/// Each answer is the alarm, and says that its batch is kept.
fn assert_alarmed(answers: &[Result<Submitted, AppError>], case: &str) {
    for answer in answers {
        let error = answer.as_ref().unwrap_err();
        assert!(error.kept_batch().is_some(), "{case}: {error:?}");
        assert!(
            matches!(error.unkept(), AppError::Alarm(Alarm::Rollback { .. })),
            "{case}: {error:?}"
        );
    }
}

/// An answer that contradicts itself or the chain the app holds stops it as it comes, while the
/// other requests are under way: a call dropped then loses no evidence.
#[tokio::test]
async fn test_writes_at_once_contradiction_ends_the_others() {
    for member in ["head", "proofs"] {
        let mut s = Setup::new(&Permission::ALL).await;
        let value = match member {
            "head" => head_of_another_chain(&s, 0),
            _ => Value::Array(Vec::new()),
        };
        s.w.dispatch.fail_next(Fault::Replace {
            path: ops_path(),
            member: member.into(),
            value,
        });
        let answers = dropped(&mut s, first(2), 1).await.expect(member);
        assert_eq!(answers.len(), 3, "{member}");
        assert_alarmed(&answers, member);
        assert_eq!(kept(&s.app).await, [(1, true), (2, true), (3, true)]);
        assert_stopped(&mut s).await;
    }
}

/// What [`three`] come to where the store fails from the commit on that settles the answer to the
/// second batch, the first to come, with `first` for that answer and `next` for the one after it,
/// the first batch's.
async fn on_a_failing_store(
    first: impl FnOnce(&Setup) -> Option<Fault>,
    next: impl FnOnce(&Setup) -> Option<Fault>,
) -> (Setup, Arc<FaultStore>, Answers) {
    let before = {
        let (_, store) = on(StoreFault::None).await;
        store.commits()
    };
    let (mut s, store) = on(StoreFault::FailBefore(before + 3)).await;
    arm(&s, [1, 0, 2]);
    if let Some(fault) = first(&s) {
        s.w.dispatch.fail_next(fault);
    }
    let fault = next(&s);
    let (dispatch, failing) = (Arc::clone(&s.w.dispatch), Arc::clone(&store));
    s.before(1, move || {
        failing.refuse_puts_as_too_large(Some(b""));
        if let Some(fault) = fault {
            dispatch.fail_next(fault);
        }
    });
    let answers = s.app.submit_at_once(three()).await.unwrap();
    assert_store_failed(&answers[1..2]);
    let all = [(1, true), (2, true), (3, true)];
    assert_eq!(kept(&reopen(&s).await).await, all);
    assert!(reopen(&s).await.alarm().is_none(), "nothing could be saved");
    (s, store, answers)
}

fn assert_store_failed(answers: &[Result<Submitted, AppError>]) {
    for answer in answers {
        let error = answer.as_ref().unwrap_err();
        assert!(matches!(error.unkept(), AppError::Store(_)), "{error:?}");
    }
}

fn ops_member(member: &str, value: Value) -> Fault {
    Fault::Replace {
        path: ops_path(),
        member: member.into(),
        value,
    }
}

/// It stops the app also where the store has failed since the answer before it, whether the answer
/// contradicts itself or what the app holds: the alarm is held, and saved once the store can.
#[tokio::test]
async fn test_writes_at_once_contradiction_on_a_failing_store_stops_the_app() {
    let none = |_: &Setup| Some(ops_member("proofs", Value::Array(Vec::new())));
    // The head of the first answer tells of what the next one gets another hash for.
    let ahead = |s: &Setup| {
        let head = head_of_another_chain(s, 2 * u64::from(ENTRIES));
        Some(ops_member("head", head))
    };
    for (case, ended) in [
        ("itself", on_a_failing_store(|_| None, none).await),
        ("the chain", on_a_failing_store(ahead, |_| None).await),
    ] {
        let (mut s, store, answers) = ended;
        assert_alarmed(&answers[..1], case);
        assert_alarmed(&answers[2..], case);
        store.refuse_puts_as_too_large(None);
        assert_stopped(&mut s).await;
    }
}

/// An answer of a later generation is none before the app follows it (Dispatch wire 7.1): on a
/// failing store too, its head raises no alarm.
#[tokio::test]
async fn test_writes_at_once_later_generation_on_a_failing_store_raises_no_alarm() {
    let later = |s: &Setup| {
        let service = SigningKey::from_bytes(&identity("alice").service_secret());
        let mut tip = *s.w.dispatch.lock().tips.last().unwrap();
        tip.generation += 1;
        tip.seq += u64::from(ENTRIES);
        tip.chain_hash = [0x55; 32];
        let head = SignedHead::sign(&service, &s.w.alice.public(), &tip);
        Some(ops_member("head", head.to_value()))
    };
    let (s, _, answers) = on_a_failing_store(|_| None, later).await;
    assert_store_failed(&answers);
    assert_eq!(s.app.alarm(), None);
}

/// Two answers name another chain hash for the same place in the feed, both of one call, or the
/// second to a read made after the call was dropped with the first one there: the app stops.
#[tokio::test]
async fn test_writes_at_once_fork_between_two_answers_stops_the_app() {
    // The second batch is applied first, and its head tells of what the first, applied last, gets
    // another hash for.
    let mut s = Setup::new(&Permission::ALL).await;
    arm(&s, first(2));
    s.w.dispatch.fail_next(Fault::Replace {
        path: ops_path(),
        member: "head".into(),
        value: head_of_another_chain(&s, 3 * u64::from(ENTRIES)),
    });
    let answers = s.app.submit_at_once(three()).await.unwrap();
    assert!(answers[1].is_ok() && answers[2].is_ok(), "{answers:?}");
    assert_alarmed(&answers[..1], "one call");
    assert_eq!(kept(&s.app).await, [(1, true)]);
    assert_stopped(&mut s).await;

    let mut s = Setup::new(&Permission::ALL).await;
    assert!(dropped(&mut s, first(2), 1).await.is_none());
    let shown = s.w.dispatch.lock().tips.last().unwrap().seq;
    s.fork(0, shown);
    let error = s.app.read_record_fresh(&target("a")).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
        "{error:?}"
    );
    assert_stopped(&mut s).await;
}

/// A batch kept from an earlier call goes alone and first: the call may write what that one wrote.
/// While it gets no answer, nothing new is saved.
#[tokio::test]
async fn test_writes_at_once_go_after_the_batches_kept_before() {
    let lose = |s: &Setup| {
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: ops_path() })
    };
    let removal = || {
        let (pubky, reason) = (peer(1, 0), PeerReason::Kept);
        let delete = OpKind::AllowDelete { pubky, reason };
        vec![OpBatch::new().op(delete), keep(2)]
    };
    let mut s = Setup::new(&Permission::ALL).await;
    lose(&s);
    s.app.submit_batch(keep(1)).await.unwrap_err();
    s.arrivals.arm(&[]);
    let answers = s.app.submit_at_once(removal()).await.unwrap();
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    let asked = s.arrivals.asked();
    let mut writes = asked.iter().filter(|name| name.contains("/ops"));
    assert!(writes.all(|name| name.ends_with("/ops/1") || name.ends_with("/ops/2")));
    assert_eq!(written_to(&asked), 3);
    assert!(!s.app.admits(&peer(1, 0)).await.unwrap());
    assert!(s.app.admits(&peer(1, 1)).await.unwrap());

    let mut s = Setup::new(&Permission::ALL).await;
    lose(&s);
    s.app.submit_batch(keep(1)).await.unwrap_err();
    lose(&s);
    let error = s.app.submit_at_once(vec![keep(2), keep(3)]).await;
    assert!(matches!(error, Err(AppError::Ahead { .. })), "{error:?}");
    assert_eq!(kept(&s.app).await, [(1, true)]);
}

/// The operation of a record, which no other batch goes at the same time as.
async fn record(s: &mut Setup, name: &str) -> OpBatch {
    let (target, value) = (target(name), value(&[name]));
    let op = s.app.record_op(&target, Some(&value), vec![]).await;
    OpBatch::new().entry(op.unwrap())
}

/// Save each of `batches`, none of them sent.
async fn save(s: &mut Setup, batches: Vec<OpBatch>) {
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: ops_path(),
        after: 0,
    });
    for batch in batches {
        let error = s.app.submit_batch(batch.may_wait()).await.unwrap_err();
        assert!(error.kept_batch().is_some(), "{error:?}");
    }
}

/// Write a record with the batches kept already: whether it was written, or saved behind those
/// left, and how many batches the Dispatch was asked for.
async fn writes(s: &mut Setup, name: &str) -> (bool, usize) {
    let batch = record(s, name).await;
    s.arrivals.arm(&[]);
    let done = s.app.submit_batch(batch).await;
    let asked = written_to(&s.arrivals.asked());
    let Err(error) = done else {
        return (true, asked);
    };
    assert!(error.kept_batch().is_some(), "{error:?}");
    let ahead = matches!(
        error.unkept(),
        AppError::Refused(Refusal::KeptBatchesAhead(_))
    );
    assert!(ahead, "{error:?}");
    (false, asked)
}

/// Up to four batches that only change the admission lists go before the next write, each on its
/// own and in the order kept, whether they were lost or never sent. A fifth, or one of another kind
/// between them, holds the write up, and the reads send the rest.
#[tokio::test]
async fn test_writes_at_once_interrupted_go_before_the_next_write() {
    for lost in [true, false] {
        let mut s = Setup::new(&Permission::ALL).await;
        for _ in 0..4 {
            s.w.dispatch.fail_next(match lost {
                true => Fault::LoseAnswer { path: ops_path() },
                false => Fault::Unreachable {
                    path: ops_path(),
                    after: 0,
                },
            });
        }
        let batches = [1, 2, 3, 4].map(keep).to_vec();
        let answers = s.app.submit_at_once(batches).await.unwrap();
        assert!(answers.iter().all(Result::is_err), "{answers:?}");
        let left = [1, 2, 3, 4].map(|of| (of, lost));
        assert_eq!(kept(&s.app).await, left);
        assert_eq!(writes(&mut s, "c").await, (true, 5), "{lost}");
        assert!(kept(&s.app).await.is_empty());
        assert_eq!(applied(&s), contacts(&[1, 2, 3, 4]), "{lost}");
    }

    for other in ["none", "a record", "a condition", "a deadline"] {
        let mut s = Setup::new(&Permission::ALL).await;
        let mut batches: Vec<_> = (1..=5).map(keep).collect();
        let asked = match other {
            "a record" => {
                batches[1] = record(&mut s, "d").await;
                1
            }
            "a condition" => {
                batches[2] = keep(3).when(Condition::ServerTimeIn {
                    start: Some(0),
                    end: Some(u64::MAX),
                });
                2
            }
            "a deadline" => {
                batches[3] = keep(4).first_send_before(s.w.clock.now_ms() + 600_000);
                3
            }
            _ => 4,
        };
        save(&mut s, batches).await;
        assert_eq!(writes(&mut s, "c").await, (false, asked), "{other}");
        let left = s.app.kept_batches().await.unwrap().len();
        assert_eq!(left, 6 - asked, "{other}");
        if other == "a deadline" {
            // The requests of this setup can't keep one.
            continue;
        }
        s.app.send_kept_batches().await.unwrap();
        let of: &[u8] = match other {
            "a record" => &[1, 3, 4, 5],
            _ => &[1, 2, 3, 4, 5],
        };
        assert_eq!(applied(&s), contacts(of), "{other}");
    }
}

/// The first of them without an answer ends the row: the write waits once for an answer, and none
/// behind that batch is asked for.
#[tokio::test]
async fn test_writes_at_once_interrupted_end_at_one_without_an_answer() {
    let mut s = Setup::new(&Permission::ALL).await;
    save(&mut s, (1..=4).map(keep).collect()).await;
    let batch = record(&mut s, "c").await;
    s.w.dispatch.fail_next(Fault::LoseAnswerAfter {
        path: ops_path(),
        after: 1,
    });
    s.arrivals.arm(&[]);
    let error = s.app.submit_batch(batch).await.unwrap_err();
    assert!(matches!(error, AppError::Ahead { .. }), "{error:?}");
    assert_eq!(written_to(&s.arrivals.asked()), 2);
    assert_eq!(kept(&s.app).await, [(2, true), (3, false), (4, false)]);
    s.app.send_kept_batches().await.unwrap();
    assert_eq!(applied(&s), contacts(&[1, 2, 3, 4]));
}

/// Batches that may wait are saved behind a kept one at once and ask nothing. One that may not
/// makes the call try the kept one.
#[tokio::test]
async fn test_writes_at_once_that_may_wait_ask_nothing_behind_a_kept_one() {
    for all in [true, false] {
        let mut s = Setup::new(&Permission::ALL).await;
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: ops_path() });
        s.app.submit_batch(keep(1)).await.unwrap_err();
        s.arrivals.arm(&[]);
        let third = if all { keep(3).may_wait() } else { keep(3) };
        let batches = vec![keep(2).may_wait(), third];
        let answers = s.app.submit_at_once(batches).await.unwrap();
        assert_eq!(answers.iter().all(Result::is_err), all, "{answers:?}");
        let asked = s.arrivals.asked();
        assert_eq!(written_to(&asked), if all { 0 } else { 3 });
        assert_eq!(asked.is_empty(), all, "{asked:?}");
        if all {
            assert_eq!(kept(&s.app).await, [(1, true), (2, false), (3, false)]);
            let commits = applied(&s);
            assert_eq!(commits, contacts(&[1]));
        }
        ends_with(&s, &mut reopen(&s).await, &[1, 2, 3], "may wait").await;
        // The kept ones went in the order they were saved.
        if all {
            assert_eq!(applied(&s), contacts(&[1, 2, 3]));
        }
    }
}

/// What the call doesn't take is refused before anything is signed, saved or asked. The same
/// contact for two reasons is two entries.
#[tokio::test]
async fn test_writes_at_once_refuse_what_isnt_an_entry_written_once() {
    let mut s = Setup::new(&Permission::ALL).await;
    let deny = OpKind::DenyPut { pubky: peer(4, 0) };
    let condition = Condition::ServerTimeIn {
        start: Some(0),
        end: Some(u64::MAX),
    };
    let twice = OpKind::AllowDelete {
        pubky: peer(1, 0),
        reason: PeerReason::Kept,
    };
    let nine = (0..9).fold(OpBatch::new(), |batch, n| batch.op(put(peer(5, n))));
    let calls = WaitingCalls::default();
    let refused = [
        ("nothing in a batch", OpBatch::new()),
        ("nine entries", nine),
        ("another list", OpBatch::new().op(deny)),
        ("a condition", keep(2).when(condition)),
        ("the same entry in another batch", OpBatch::new().op(twice)),
        ("the same entry in one batch", keep(2).op(put(peer(2, 0)))),
        ("a protocol", {
            let named = OpBatch::for_protocol("sample");
            named.op(put(peer(2, 0)))
        }),
        ("a deadline", keep(2).first_send_before(u64::MAX)),
        ("a call to give way to", keep(2).gives_way_to(&calls)),
    ];
    s.arrivals.arm(&[]);
    let stored = s.stored();
    for (case, batch) in refused {
        let error = s.app.submit_at_once(vec![keep(1), batch]).await;
        assert!(
            matches!(error, Err(AppError::Refused(Refusal::Usage(_)))),
            "{case}: {error:?}"
        );
        assert_eq!(s.stored(), stored, "{case}");
    }
    assert!(s.app.submit_at_once(Vec::new()).await.unwrap().is_empty());
    assert!(s.arrivals.asked().is_empty());

    let reply = OpKind::AllowPut {
        pubky: peer(1, 0),
        reason: PeerReason::Reply,
    };
    let answers = s
        .app
        .submit_at_once(vec![keep(1), OpBatch::new().op(reply)]);
    assert!(answers.await.unwrap().iter().all(Result::is_ok));
}

/// The commit that saves the batches fails: none is sent, and each result says whether its batch is
/// kept. One the store applied without saying so leaves them all kept.
#[tokio::test]
async fn test_writes_at_once_failed_save_sends_nothing() {
    for applied in [false, true] {
        let (mut s, store) = on(StoreFault::None).await;
        s.arrivals.arm(&[]);
        if applied {
            store.apply_put_once_as_unknown(PENDING_PREFIX.as_bytes());
        } else {
            store.fail_put_once(PENDING_PREFIX.as_bytes());
        }
        let answers = s.app.submit_at_once(three()).await.unwrap();
        for answer in &answers {
            let error = answer.as_ref().unwrap_err();
            assert!(matches!(error.unkept(), AppError::Store(_)), "{error:?}");
            assert_eq!(error.kept_batch().is_some(), applied, "{error:?}");
        }
        assert!(s.arrivals.asked().is_empty());
        let batches: &[u8] = if applied { &[1, 2, 3] } else { &[] };
        ends_with(&s, &mut reopen(&s).await, batches, "failed save").await;
    }
}

/// The commit that settles one answer fails: its batch stays kept, and the next answer is settled
/// on the state as stored.
#[tokio::test]
async fn test_writes_at_once_failed_settlement_leaves_the_next_the_stored_state() {
    let before = {
        let (_, store) = on(StoreFault::None).await;
        store.commits()
    };
    for of in 1..=3 {
        let (mut s, _) = on(StoreFault::FailBefore(before + 2 + u64::from(of))).await;
        let answers = s.app.submit_at_once(three()).await.unwrap();
        for (batch, answer) in (1..).zip(&answers) {
            assert_eq!(answer.is_err(), batch == of, "{of}: {answers:?}");
        }
        assert_eq!(kept(&s.app).await, [(of, true)]);
        assert_eq!(admitted(&s.app).await, others(of));
        ends_with(&s, &mut reopen(&s).await, &[1, 2, 3], "failed settlement").await;
    }
}

/// New writes run to their end, also while another call waits for the app.
#[tokio::test]
async fn test_writes_at_once_give_way_to_no_call() {
    let mut s = Setup::new(&Permission::ALL).await;
    let calls = WaitingCalls::default();
    let _reads = s.app.reads_give_way_to(&calls);
    let _waiting = calls.add();
    // The stamp needs a service time, which the call reads first.
    s.w.clock.advance_ms(3 * 24 * 60 * 60 * 1000);
    let answers = s.app.submit_at_once(three()).await.unwrap();
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
}

/// None of them moves the feed cursor, which a write made alone does where it has room: answered in
/// another order, one could move it past what the others say.
#[tokio::test]
async fn test_writes_at_once_move_no_cursor() {
    for at_once in [false, true] {
        let mut s = Setup::new(&Permission::ALL).await;
        s.w.note(s.app.app_id(), "a note");
        s.app.receive(None).await.unwrap();
        s.app.state.cursor.deferred_since_ms = Some(s.w.clock.now_ms());
        s.app.state.cursor.at_service = 0;
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: ops_path() });
        if at_once {
            s.app.submit_at_once(vec![keep(1)]).await.unwrap();
        } else {
            s.app.submit_batch(keep(1)).await.unwrap_err();
        }
        let kept = s.app.kept_batches().await.unwrap();
        let batch = Batch::from_body(kept[0].1.body.clone()).unwrap();
        assert_eq!(batch.cursor().is_none(), at_once);
    }
}

/// A service that answers for none of the batches is tried once, as by a batch sent alone, and the
/// own `identity.json` is looked at once.
#[tokio::test]
async fn test_writes_at_once_count_one_try_at_an_absent_service() {
    let unreachable = |path| Fault::Unreachable { path, after: 0 };
    let not_hosted = |path| Fault::Error {
        path,
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    };
    let faults: [(FaultAt, u64); 2] = [(unreachable, 0), (not_hosted, 1)];
    for (fault, looks) in faults {
        let mut alone = Setup::new(&Permission::ALL).await;
        alone.w.dispatch.fail_next(fault(ops_path()));
        alone.app.submit_batch(keep(1)).await.unwrap_err();
        let mut s = Setup::new(&Permission::ALL).await;
        for _ in 0..3 {
            s.w.dispatch.fail_next(fault(ops_path()));
        }
        let identity = s.app.identity();
        let before = s.w.homeserver.identity_reads(&identity);
        let answers = s.app.submit_at_once(three()).await.unwrap();
        assert!(answers.iter().all(Result::is_err), "{answers:?}");
        let looked = s.w.homeserver.identity_reads(&identity) - before;
        assert_eq!(looked, looks);
        assert_eq!(s.app.state.health, alone.app.state.health);
    }
}
