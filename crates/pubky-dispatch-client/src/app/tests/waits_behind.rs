//! Writes that may wait behind the batches kept from earlier calls ([`OpBatch::may_wait`]):
//! what a call saves while the app's own Dispatch takes every request and never answers, what
//! it doesn't save there, and in which order everything goes afterwards, also with a contact
//! among the recipients that doesn't answer itself.

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures_util::future::{Either, select};
use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::claims::Basis;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{Condition, OpKind};

use super::feed_wait::{Setup, note_to};
use super::lanes::{Contact, FIRST_MESSAGE, latent_app};
use super::shared_flows::{ids, items, value};
use super::*;
use crate::app::{
    AppError, ClaimOp, Delivery, KeptBatchStatus, KeptBatchesLeft, LocalWrite, ObligationDeadline,
    OpBatch, RecordTarget, Refusal, drive_peers,
};
use crate::error::TransportError;
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::DISPATCH_ORIGIN as ORIGIN;
use crate::transport::{BoxFuture, Request, Response, Transport};

const CLAIM: [u8; 32] = [7; 32];
const ATTEMPT: [u8; 16] = [8; 16];

/// The app's own Dispatch, which while `on` takes every request, applies nothing and never
/// answers.
struct Stall {
    inner: Arc<dyn Transport>,
    on: AtomicBool,
}

impl Transport for Stall {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            if self.on.load(Ordering::SeqCst) {
                return Err(TransportError::Timeout);
            }
            self.inner.send(request).await
        })
    }
}

impl Stall {
    fn of(s: &Setup) -> Arc<Self> {
        let stall = Arc::new(Self {
            inner: s.own_dispatch(),
            on: AtomicBool::new(false),
        });
        s.router
            .add(ORIGIN, Arc::clone(&stall) as Arc<dyn Transport>);
        stall
    }

    fn set(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
    }
}

fn target(name: &str) -> RecordTarget {
    RecordTarget::new(items(), name.as_bytes())
}

/// The user's next write, a moment later: `held` to the record `name`, with a note to bob about
/// it. Returns the note's `msg_id` and the batch.
async fn user_write(s: &Setup, app: &mut App, name: &str, held: &[&str]) -> (String, OpBatch) {
    s.w.clock.advance_ms(1);
    user_write_to(s.w.bob.public(), app, name, held).await
}

/// [`user_write`] with the note to `to`.
async fn user_write_to(
    to: [u8; 32],
    app: &mut App,
    name: &str,
    held: &[&str],
) -> (String, OpBatch) {
    let entry = app
        .record_op(&target(name), Some(&value(held)), vec![])
        .await
        .unwrap();
    let note = app.sign_message(note_to(to, held.last().unwrap()));
    let note = note.unwrap();
    let msg_id = note.msg_id().to_owned();
    (msg_id, OpBatch::new().entry(entry).queue(note).may_wait())
}

/// The keys of the records the Dispatch wrote, in order.
fn written(w: &World) -> Vec<[u8; 32]> {
    let applied = w.dispatch.applied();
    applied
        .iter()
        .filter_map(|op| match &op.body().kind {
            OpKind::RecordPut(put) => Some(put.key),
            _ => None,
        })
        .collect()
}

fn behind(error: &AppError) -> bool {
    error.kept_batch().is_some()
        && matches!(
            error.unkept(),
            AppError::Refused(Refusal::KeptBatchesAhead(_))
        )
}

async fn load(s: &Setup, store: Arc<dyn StateStore>, id: [u8; 16]) -> App {
    let env =
        s.w.signer
            .env_with(store, Arc::clone(&s.router) as Arc<dyn Transport>);
    App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap()
}

/// Four writes of the user's while the Dispatch doesn't answer, the last over a record written
/// before: the first call tries its batch, each later one saves its own and sends nothing.
/// Once the Dispatch answers, all go in that order, and so do their messages, each once, also
/// in an app opened again meanwhile.
#[tokio::test]
async fn test_writes_that_may_wait_are_saved_in_a_stall_and_go_once_in_order() {
    for reopened in [false, true] {
        let s = Setup::new(false);
        let store = Arc::new(MemoryStore::new());
        let mut app = s
            .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        app.put_record(&target("n1"), &value(&["n1"]), vec![])
            .await
            .unwrap();
        let before = written(&s.w).len();
        let stall = Stall::of(&s);
        stall.set(true);
        let (mut notes, mut keys) = (Vec::new(), Vec::new());
        for held in [&["n2"][..], &["n3"], &["n4"], &["n1", "ended"]] {
            let (note, batch) = user_write(&s, &mut app, held[0], held).await;
            let requests = s.router.log().len();
            let error = app.submit_batch(batch).await.unwrap_err();
            if notes.is_empty() {
                assert!(error.kept_batch().is_some(), "{error:?}");
                assert_eq!(error.unkept(), &AppError::from(TransportError::Timeout));
            } else {
                assert!(behind(&error), "{error:?}");
                assert_eq!(s.router.log().len(), requests, "saved, and nothing sent");
            }
            assert!(
                matches!(
                    app.delivery(&note).await.unwrap(),
                    Some(Delivery::Kept { batch_id, .. }) if Some(batch_id) == error.kept_batch()
                ),
                "its message is in the batch"
            );
            notes.push(note);
            keys.push(app.record_key(&target(held[0])).unwrap());
        }
        let kept = app.kept_in_order().await.unwrap();
        assert_eq!(kept.len(), 4);
        assert!(
            kept[1..].iter().all(|(_, one)| one.kept_ms.is_none()),
            "no answer window before the first send"
        );
        if reopened {
            let id = app.app_id();
            drop(app);
            app = load(&s, Arc::clone(&store) as Arc<dyn StateStore>, id).await;
        }
        assert_eq!(
            app.send_kept_batches().await.unwrap(),
            KeptBatchesLeft::Unsent
        );
        assert_eq!(app.kept_batches().await.unwrap().len(), 4);
        stall.set(false);
        assert_eq!(
            app.send_kept_batches().await.unwrap(),
            KeptBatchesLeft::Nothing
        );
        assert!(app.kept_batches().await.unwrap().is_empty());
        app.flush_outbox().await.unwrap();
        app.receive(None).await.unwrap();
        app.flush_outbox().await.unwrap();
        assert_eq!(written(&s.w)[before..], keys[..], "reopened: {reopened}");
        assert_eq!(s.peer.received(), notes, "reopened: {reopened}");
        let ended = app.shared_record(&keys[3]).await.unwrap().unwrap();
        assert_eq!(ids(ended.content.value()), ["n1", "ended"]);
    }
}

/// The process ends right after the commit that saves the second write, before anything of it
/// was sent. The app opened again sends both, in order, each once, whether or not the Dispatch
/// had applied the first one.
#[tokio::test]
async fn test_write_that_may_wait_goes_after_a_crash_right_after_it_was_saved() {
    for applied in [false, true] {
        let mut stop = None;
        loop {
            let s = Setup::new(false);
            let store = Arc::new(MemoryStore::new());
            let mut app = s
                .join_on("wallet", Arc::clone(&store) as Arc<dyn StateStore>)
                .await;
            let stall = Stall::of(&s);
            let before = written(&s.w).len();
            let (first, batch) = user_write(&s, &mut app, "n1", &["n1"]).await;
            if applied {
                s.w.dispatch
                    .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
            } else {
                stall.set(true);
            }
            let error = app.submit_batch(batch).await.unwrap_err();
            assert!(error.kept_batch().is_some(), "{error:?}");
            stall.set(true);
            assert_eq!(written(&s.w).len() - before, usize::from(applied));
            let id = app.app_id();
            let keys = ["n1", "n2"].map(|name| app.record_key(&target(name)).unwrap());
            drop(app);
            let fault = Arc::new(FaultStore::new(
                Arc::clone(&store) as Arc<dyn StateStore>,
                stop.map_or(StoreFault::None, StoreFault::StopAfter),
            ));
            let mut app = load(&s, Arc::clone(&fault) as Arc<dyn StateStore>, id).await;
            let (second, batch) = user_write(&s, &mut app, "n2", &["n2"]).await;
            let commits = fault.commits();
            let requests = s.router.log().len();
            let error = app.submit_batch(batch).await.unwrap_err();
            assert_eq!(s.router.log().len(), requests);
            assert_eq!(fault.commits(), commits + 1, "one commit saves it");
            if stop.is_none() {
                assert!(behind(&error), "{error:?}");
                stop = Some(commits + 1);
                continue;
            }
            assert!(fault.stopped());
            drop(app);
            stall.set(false);
            let mut app = load(&s, store, id).await;
            assert_eq!(app.kept_batches().await.unwrap().len(), 2);
            for _ in 0..2 {
                app.receive(None).await.unwrap();
                app.flush_outbox().await.unwrap();
            }
            assert!(app.kept_batches().await.unwrap().is_empty());
            assert_eq!(written(&s.w)[before..], keys, "applied: {applied}");
            assert_eq!(s.peer.received(), [first, second], "applied: {applied}");
            break;
        }
    }
}

/// A write that builds on what a kept one writes can't wait behind it, since it would be
/// refused after it: nothing of it is kept, whether the kept batch can't be sent or is left
/// behind another one that was. Written again once the kept ones are over, it is applied.
#[tokio::test]
async fn test_write_that_may_wait_is_not_kept_behind_one_it_builds_on() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let stall = Stall::of(&s);
    stall.set(true);
    let mut saved = Vec::new();
    for name in ["n1", "n2"] {
        let (_, batch) = user_write(&s, &mut app, name, &[name]).await;
        let error = app.submit_batch(batch).await.unwrap_err();
        saved.push(error.kept_batch().expect("kept"));
    }
    let (_, over) = user_write(&s, &mut app, "n2", &["n2", "ended"]).await;
    let on_condition = OpBatch::new()
        .op(OpKind::AllowPut {
            pubky: [10; 32],
            reason: PeerReason::Reply,
        })
        .when(
            app.record_condition(&app.record_key(&target("n2")).unwrap())
                .await
                .unwrap(),
        )
        .may_wait();
    for batch in [&over, &on_condition] {
        let error = app.submit_batch(batch.clone()).await.unwrap_err();
        assert!(
            matches!(&error, AppError::Ahead { ahead, .. } if ahead.batch_id == saved[0]),
            "{error:?}"
        );
        assert_eq!(error.unkept(), &AppError::from(TransportError::Timeout));
        assert_eq!(app.kept_batches().await.unwrap().len(), 2);
    }
    // The call sends the first of the two, and the other is still ahead.
    stall.set(false);
    let error = app.submit_batch(over).await.unwrap_err();
    assert!(
        matches!(&error, AppError::Ahead { ahead, .. } if ahead.batch_id == saved[1]),
        "{error:?}"
    );
    assert!(
        matches!(
            error.unkept(),
            AppError::Refused(Refusal::KeptBatchesAhead(_))
        ),
        "{error:?}"
    );
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    assert_eq!(
        app.send_kept_batches().await.unwrap(),
        KeptBatchesLeft::Nothing
    );
    let (note, again) = user_write(&s, &mut app, "n2", &["n2", "ended"]).await;
    app.submit_batch(again).await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received().last(), Some(&note));
    let key = app.record_key(&target("n2")).unwrap();
    let held = app.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["n2", "ended"]);
}

/// The same for a claim: a write with a condition on the step a kept entry takes.
#[tokio::test]
async fn test_write_that_may_wait_is_not_kept_behind_a_claim_entry_it_builds_on() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let deadline = ObligationDeadline::NoDeadline;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3_600, None),
        vec![],
        deadline,
    )
    .await
    .unwrap();
    let stall = Stall::of(&s);
    stall.set(true);
    let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
    let error = app.write_claim(done, vec![], deadline).await.unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    for (claim_key, kept) in [(CLAIM, false), ([9; 32], true)] {
        let (_, batch) = user_write(&s, &mut app, "n1", &["n1"]).await;
        let batch = batch.when(Condition::ClaimStep { claim_key, step: 0 });
        let error = app.submit_batch(batch).await.unwrap_err();
        assert_eq!(behind(&error), kept, "{error:?}");
        assert_eq!(matches!(error, AppError::Ahead { .. }), !kept, "{error:?}");
        assert_eq!(
            app.kept_batches().await.unwrap().len(),
            1 + usize::from(kept)
        );
    }
}

/// The user's next write: over the record n1, or to another one with a condition on n1 or on
/// the claim, as the app holds them now.
async fn write_building_on(s: &Setup, app: &mut App, what: &str) -> OpBatch {
    let condition = match what {
        "the record" => return user_write(s, app, "n1", &["n1", "ended"]).await.1,
        "its version" => {
            let key = app.record_key(&target("n1")).unwrap();
            app.record_condition(&key).await.unwrap()
        }
        _ => app.claim_condition(&CLAIM).await.unwrap(),
    };
    user_write(s, app, "n3", &["n3"]).await.1.when(condition)
}

/// Two batches are kept, and a write builds on the older one, which its call sends and the
/// Dispatch applies. The write names the version or step before that, so nothing of it is kept
/// behind the other batch. Built again it waits there, and is applied.
#[tokio::test]
async fn test_write_that_may_wait_is_not_kept_once_what_it_builds_on_was_applied() {
    for what in ["the record", "its version", "the claim's step"] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let deadline = ObligationDeadline::NoDeadline;
        let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3_600, None);
        app.write_claim(attempt, vec![], deadline).await.unwrap();
        let stall = Stall::of(&s);
        stall.set(true);
        let first = if what == "the claim's step" {
            let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
            app.write_claim(done, vec![], deadline).await.map(drop)
        } else {
            let (_, batch) = user_write(&s, &mut app, "n1", &["n1"]).await;
            app.submit_batch(batch).await.map(drop)
        };
        assert!(first.unwrap_err().kept_batch().is_some(), "{what}");
        let (_, batch) = user_write(&s, &mut app, "n2", &["n2"]).await;
        let other = app.submit_batch(batch).await.unwrap_err().kept_batch();
        let over = write_building_on(&s, &mut app, what).await;
        stall.set(false);
        let error = app.submit_batch(over).await.unwrap_err();
        assert!(
            matches!(&error, AppError::Ahead { ahead, .. } if Some(ahead.batch_id) == other),
            "{what}: {error:?}"
        );
        assert_eq!(app.kept_batches().await.unwrap().len(), 1, "{what}");

        let again = write_building_on(&s, &mut app, what).await;
        let error = app.submit_batch(again).await.unwrap_err();
        assert!(behind(&error), "{what}: {error:?}");
        assert_eq!(
            app.send_kept_batches().await.unwrap(),
            KeptBatchesLeft::Nothing
        );
        let status = app.kept_batch(error.kept_batch().unwrap()).await.unwrap();
        assert!(
            matches!(status, Some(KeptBatchStatus::Applied { .. })),
            "{what}: {status:?}"
        );
    }
}

/// An own attempt isn't left to be sent later, whatever its batch says: nothing of it is kept
/// behind another batch.
#[tokio::test]
async fn test_attempt_is_not_kept_behind_a_stalled_batch() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let stall = Stall::of(&s);
    stall.set(true);
    let (_, batch) = user_write(&s, &mut app, "n1", &["n1"]).await;
    let first = app.submit_batch(batch).await.unwrap_err().kept_batch();
    let attempt = OpBatch::new()
        .op(ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3_600, None).kind())
        .may_wait();
    let error = app.submit_batch(attempt.clone()).await.unwrap_err();
    assert!(
        matches!(&error, AppError::Ahead { ahead, .. } if Some(ahead.batch_id) == first),
        "{error:?}"
    );
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    stall.set(false);
    app.submit_batch(attempt).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
}

/// A write that doesn't say so keeps nothing behind a stalled batch, however often the app
/// tries it.
#[tokio::test]
async fn test_write_that_may_not_wait_adds_no_kept_batch_in_a_stall() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let stall = Stall::of(&s);
    stall.set(true);
    let (_, batch) = user_write(&s, &mut app, "n1", &["n1"]).await;
    app.submit_batch(batch).await.unwrap_err();
    for _ in 0..3 {
        let error = app
            .put_record(&target("n2"), &value(&["n2"]), vec![])
            .await
            .unwrap_err();
        assert!(matches!(error, AppError::Ahead { .. }), "{error:?}");
        assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    }
}

/// The writes of one stall go to different people, and the first of them doesn't answer either,
/// whichever request it leaves open. Once the app's own Dispatch answers, all batches go, and
/// the others get their messages while that one's is still out. It gets its own, once, when it
/// answers again.
#[tokio::test]
async fn test_writes_of_one_stall_reach_the_others_past_a_silent_contact() {
    for part in FIRST_MESSAGE {
        let s = Setup::new(false);
        let (mut app, latent) = latent_app(&s).await;
        let contacts = ["carol", "dave", "erin"].map(|name| Contact::new(&s, name));
        let stall = Stall::of(&s);
        stall.set(true);
        let mut notes = Vec::new();
        for (contact, name) in contacts.iter().zip(["n1", "n2", "n3"]) {
            let (note, batch) = user_write_to(contact.pubky, &mut app, name, &[name]).await;
            let error = app.submit_batch(batch).await.unwrap_err();
            assert!(error.kept_batch().is_some(), "{error:?}");
            notes.push(note);
        }
        let [silent, others @ ..] = &contacts;
        silent.silence(&latent, part);
        stall.set(false);
        assert_eq!(
            app.send_kept_batches().await.unwrap(),
            KeptBatchesLeft::Nothing
        );
        assert!(app.kept_batches().await.unwrap().is_empty());
        app.flush_outbox_apart().await.unwrap();

        let shared = &tokio::sync::Mutex::new(app);
        let driving = drive_peers(|turn| async move { turn.run(&mut *shared.lock().await).await });
        let reached = tokio::time::timeout(Duration::from_secs(10), async {
            while others.iter().any(|one| one.dispatch.received().is_empty()) {
                tokio::task::yield_now().await;
            }
        });
        let (driving, reached) = (pin!(driving), pin!(reached));
        let Either::Right((reached, driving)) = select(driving, reached).await else {
            panic!("{part}: the silent contact gave no answer")
        };
        assert!(reached.is_ok(), "{part}: the others wait for nobody");
        assert!(silent.dispatch.received().is_empty(), "{part}");
        silent.answer(&latent);
        driving.await.unwrap();
        for (contact, note) in contacts.iter().zip(&notes) {
            assert_eq!(&contact.dispatch.received(), std::slice::from_ref(note));
        }
    }
}

/// While the account is frozen for a move the call that builds on a kept write reports that,
/// with nothing of its own kept; another write waits behind the kept one.
#[tokio::test]
async fn test_write_that_may_wait_is_not_kept_behind_one_it_builds_on_in_a_freeze() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    s.freeze();
    let (_, batch) = user_write(&s, &mut app, "n1", &["n1"]).await;
    let first = app.submit_batch(batch).await.unwrap_err().kept_batch();
    assert!(first.is_some());
    let (_, over) = user_write(&s, &mut app, "n1", &["n1", "ended"]).await;
    let error = app.submit_batch(over).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Moved), "{error:?}");
    assert!(
        matches!(&error, AppError::Ahead { ahead, .. } if Some(ahead.batch_id) == first),
        "{error:?}"
    );
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    let (_, other) = user_write(&s, &mut app, "n2", &["n2"]).await;
    let error = app.submit_batch(other).await.unwrap_err();
    assert!(behind(&error), "{error:?}");
    assert_eq!(app.kept_batches().await.unwrap().len(), 2);
}

/// The room for kept batches bounds the ones that wait too: past it a write is refused, with
/// nothing of it kept or sent.
#[tokio::test]
async fn test_write_that_may_wait_is_refused_past_the_room_for_kept_batches() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let stall = Stall::of(&s);
    stall.set(true);
    // About the most local state one batch may write.
    let large = |n: u8| {
        OpBatch::for_protocol("sample")
            .op(OpKind::AllowPut {
                pubky: [n; 32],
                reason: PeerReason::Reply,
            })
            .local(LocalWrite::Put {
                key: b"large".to_vec(),
                value: vec![n; (4 << 20) - 1024],
            })
            .may_wait()
    };
    let mut kept = 0;
    let error = loop {
        let requests = s.router.log().len();
        let error = app.submit_batch(large(10 + kept)).await.unwrap_err();
        if error.kept_batch().is_none() {
            assert_eq!(s.router.log().len(), requests);
            break error;
        }
        kept += 1;
    };
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert!((1..4).contains(&kept), "{kept}");
    assert_eq!(app.kept_batches().await.unwrap().len(), usize::from(kept));
}
