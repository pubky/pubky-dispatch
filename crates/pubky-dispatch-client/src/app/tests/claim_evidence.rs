//! The evidence an app keeps of a claim, when a service shows nothing for it or starts it
//! anew (Dispatch spec 6.3, 10.2, 12.6; Dispatch wire 6.8): a rollback only within what the
//! service must still hold, and never forgotten where an attempt may have been carried out.

use std::collections::BTreeMap;
use std::sync::Arc;

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::claims::{Basis, ClaimStatus, MAX_CLAIM_AGE_MS, RECONCILIATION_MS};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::SignedOp;
use pubky_dispatch_core::records::{DAY_MS, Inbox};
use pubky_dispatch_core::scopes::Permission;

use super::moves::{
    ATTEMPT, CLAIM, NEXT, Router, THIRD, approve_with, freeze_for, join_on, next_key, publish_at,
    third_recovering,
};
use super::*;
use crate::app::{
    Alarm, AppBackup, AppError, AppEvent, ClaimDoubt, ClaimLookup, ClaimOp, ObligationDeadline,
};
use crate::store::{WriteBatch, client_namespace};
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault};

/// Another attempt than [`ATTEMPT`].
const ANOTHER: [u8; 16] = [8; 16];

/// What another own app wrote at the claim.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wrote {
    Done,
    Open,
    Failed,
    Unknown,
}

/// The deadline an attempt pins, unless a test names another.
const DEADLINE: u64 = START + 30 * DAY_MS;

const EACH: [Wrote; 4] = [Wrote::Done, Wrote::Open, Wrote::Failed, Wrote::Unknown];

/// The phone's attempt `attempt` at `dispatch`, left as `wrote`.
fn write(w: &World, dispatch: &ScriptedDispatch, phone: &AppKeys, attempt: [u8; 16], wrote: Wrote) {
    write_pinned(w, dispatch, phone, attempt, wrote, Some(DEADLINE));
}

/// [`write`], pinning `deadline`.
fn write_pinned(
    w: &World,
    dispatch: &ScriptedDispatch,
    phone: &AppKeys,
    attempt: [u8; 16],
    wrote: Wrote,
    deadline: Option<u64>,
) {
    let orphan_after = if wrote == Wrote::Unknown { 60 } else { 3600 };
    let opened = ClaimOp::attempt(CLAIM, 0, attempt, orphan_after, deadline);
    dispatch.app_op(phone, opened.kind()).unwrap();
    let outcome = match wrote {
        Wrote::Open => return,
        Wrote::Done => ClaimOp::done(CLAIM, 1, attempt, Basis::Owner, None).unwrap(),
        Wrote::Failed => ClaimOp::failed(CLAIM, 1, attempt),
        Wrote::Unknown => {
            w.clock.advance_ms(61_000);
            ClaimOp::unknown(CLAIM, 1, attempt)
        }
    };
    dispatch.app_op(phone, outcome.kind()).unwrap();
}

/// The wallet, which read the claim the phone left as `wrote` at alice's service. Without
/// the phone's certificate, which a read of its feed fetches, it can't upload the entries.
async fn seen(wrote: Wrote) -> (World, Router, App, AppKeys) {
    seen_pinned(wrote, Some(DEADLINE)).await
}

/// [`seen`], the attempt pinning `deadline`.
async fn seen_pinned(wrote: Wrote, deadline: Option<u64>) -> (World, Router, App, AppKeys) {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join_on(
        &w,
        &router,
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        w.protocol.clone(),
        &Permission::ALL,
    )
    .await;
    let phone = w.other_app("phone", &Permission::ALL);
    write_pinned(&w, &w.dispatch, &phone, ATTEMPT, wrote, deadline);
    app.refresh_identity().await.unwrap();
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    (w, router, app, phone)
}

/// The signer declares generation 1 lost, at a service that holds nothing; the old one is
/// gone, and the phone has registered at the new one.
fn lose(w: &World, router: &Router, phone: &AppKeys) -> Arc<ScriptedDispatch> {
    let next =
        ScriptedDispatch::recovering(&w.alice, next_key().to_bytes(), Arc::clone(&w.clock), 2, 1)
            .unwrap();
    router.remove(ORIGIN);
    router.add(NEXT, &next);
    let inbox = Inbox::new(NEXT, next.service_key());
    publish_at(w, &next, inbox, 2, Some(1));
    register(w, &next, phone);
    next
}

/// The signer declares generation 2 lost too, at a third service that holds nothing.
fn lose_again(w: &World, router: &Router, phone: &AppKeys) -> Arc<ScriptedDispatch> {
    router.remove(NEXT);
    let third = third_recovering(w, router, 3, 2);
    register(w, &third, phone);
    third
}

fn register(w: &World, dispatch: &ScriptedDispatch, phone: &AppKeys) {
    let record = w.dispatch.app(&phone.app_id_bytes()).record.unwrap();
    dispatch.app_op(phone, OpKind::AppPut { record }).unwrap();
}

async fn follow(app: &mut App) {
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    if app.reconcile_mode() {
        app.end_reconcile_all().await.unwrap();
    }
}

fn forget(dispatch: &ScriptedDispatch) {
    dispatch.lock().shared.claims.remove(&CLAIM);
}

async fn load(w: &World, router: &Router, store: &Arc<MemoryStore>) -> App {
    App::load(
        router.env(w, Arc::clone(store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap()
}

async fn assert_rollback(app: &mut App, case: &str) {
    let error = app.read_claim(&CLAIM).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
        "{case}: {error:?}"
    );
}

/// What holds an attempt back on a claim left as `wrote` at a service lost since.
fn doubt_after(wrote: Wrote) -> ClaimDoubt {
    let mut doubt = ClaimDoubt::default();
    match wrote {
        Wrote::Open => doubt.orphaned = vec![ATTEMPT],
        Wrote::Unknown => doubt.unknown = vec![ATTEMPT],
        Wrote::Done | Wrote::Failed => {}
    }
    doubt
}

/// After a provider loss the next service may show nothing for a claim the app saw at the
/// lost one: no alarm, and the evidence still speaks against another attempt, after a
/// restart too.
#[tokio::test]
async fn test_claim_evidence_missing_after_a_loss_is_no_rollback() {
    for wrote in EACH {
        let (w, router, mut app, phone) = seen(wrote).await;
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        // The owner is current, and its attempt isn't past `orphan_after`: at its own service
        // it held the claim.
        if wrote == Wrote::Open {
            let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
            assert_eq!(doubt, ClaimDoubt::default());
        }
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        // The app had nothing to upload of it: a tombstone comes without a proof, and the
        // other entries without their writer's certificate.
        assert!(!next.lock().shared.claims.contains_key(&CLAIM), "{wrote:?}");
        for restarted in [false, true] {
            if restarted {
                drop(app);
                app = load(&w, &router, &w.store).await;
            }
            let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
            assert_eq!(
                lookup,
                ClaimLookup::DeletedAfterFinish(Box::new(held.clone())),
                "{wrote:?}"
            );
            assert_eq!(app.alarm(), None, "{wrote:?}");
            // The lost service's view says itself that a next attempt may be a duplicate.
            let expected = ClaimDoubt {
                next_possibly_duplicate: wrote == Wrote::Unknown,
                ..doubt_after(wrote)
            };
            let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
            assert_eq!(doubt, expected, "{wrote:?}");
        }
    }
}

/// A copy restored before the loss, in place or on a new device, which read the claim again at
/// the service lost since: no alarm either.
#[tokio::test]
async fn test_claim_evidence_read_by_a_restored_copy_before_a_loss_is_no_rollback() {
    for in_place in [false, true] {
        let (w, router, mut app, phone) = seen(Wrote::Done).await;
        let backup = app.backup().await.unwrap();
        drop(app);
        let store = if in_place {
            Arc::clone(&w.store)
        } else {
            Arc::new(MemoryStore::new())
        };
        let mut app = App::restore(
            router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
            w.protocol.clone(),
            World::config(),
            &backup,
        )
        .await
        .unwrap();
        follow(&mut app).await;
        assert_eq!(app.claim_evidence(&CLAIM).await.unwrap(), None);
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(held.view.status, ClaimStatus::Settled);
        assert_eq!(held.settled_proof, None);

        lose(&w, &router, &phone);
        follow(&mut app).await;
        assert_eq!(app.cursor().generation, 2);
        let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
        assert_eq!(lookup, ClaimLookup::DeletedAfterFinish(Box::new(held)));
        assert_eq!(app.alarm(), None, "in place: {in_place}");
    }
}

/// A loss stops the alarm only: a pin that differs from the app's own deadline is still
/// alerted from the time the service may delete the claim, and not before it.
#[tokio::test]
async fn test_claim_evidence_missing_after_a_loss_keeps_the_pin_alert() {
    for wrote in [Wrote::Done, Wrote::Open] {
        let (w, router, mut app, phone) = seen(wrote).await;
        let own = ObligationDeadline::At(DEADLINE + DAY_MS);
        app.set_obligation_deadline(&CLAIM, own).await.unwrap();
        lose(&w, &router, &phone);
        follow(&mut app).await;
        let alert = AppEvent::ClaimPinDiffers { claim_key: CLAIM };
        let deletable = DEADLINE + RECONCILIATION_MS;
        for (at, alerted) in [(deletable - DAY_MS, false), (deletable, true)] {
            w.clock.set_ms(at);
            let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
            assert!(matches!(lookup, ClaimLookup::DeletedAfterFinish(_)));
            assert_eq!(app.events.contains(&alert), alerted, "{wrote:?}, {at}");
        }
    }
}

/// How the signer goes on without a loss.
#[derive(Clone, Copy, Debug)]
enum Next {
    Same,
    /// A loss the app has read of, but doesn't follow yet.
    Declared,
    Move,
    NewKey,
}

/// Where no provider was lost since, a claim the service shows nothing for is a rollback: at
/// the service the app saw it at, for as long as the app follows it, and at one a move or a
/// new key brought it along to.
#[tokio::test]
async fn test_claim_evidence_missing_without_a_loss_is_a_rollback() {
    for next in [Next::Same, Next::Declared, Next::Move, Next::NewKey] {
        for wrote in EACH {
            let case = format!("{next:?}, {wrote:?}");
            let (w, router, mut app, phone) = seen(wrote).await;
            let service = match next {
                Next::Same => Arc::clone(&w.dispatch),
                Next::Declared => {
                    lose(&w, &router, &phone);
                    router.add(ORIGIN, &w.dispatch);
                    app.refresh_identity().await.unwrap();
                    assert_eq!(app.own_identity().generation(), 2);
                    Arc::clone(&w.dispatch)
                }
                Next::Move => {
                    w.dispatch.freeze(&freeze_for(&w, &next_key(), 2)).unwrap();
                    let service = w.dispatch.import_into(next_key().to_bytes());
                    router.add(NEXT, &service);
                    let inbox = Inbox::new(NEXT, service.service_key());
                    publish_at(&w, &service, inbox, 2, None);
                    service
                }
                Next::NewKey => {
                    let service = w.dispatch.change_key_into(next_key().to_bytes());
                    router.add(ORIGIN, &service);
                    let inbox = Inbox::new(ORIGIN, service.service_key());
                    publish_at(&w, &service, inbox, 2, None);
                    service
                }
            };
            if matches!(next, Next::Move | Next::NewKey) {
                follow(&mut app).await;
                assert_eq!(app.cursor().generation, 2, "{case}");
            }
            forget(&service);
            assert_rollback(&mut app, &case).await;
        }
    }
}

/// A claim the app saw or wrote at the service after the loss is one that service must hold,
/// whatever the app saw before, a claim settled at the lost one included.
#[tokio::test]
async fn test_claim_evidence_seen_after_a_loss_is_held_to_it() {
    for wrote in EACH {
        for own in [false, true] {
            // The evidence of a settled claim speaks against an own attempt.
            if own && wrote == Wrote::Done {
                continue;
            }
            let case = format!("{wrote:?}, own: {own}");
            let (w, router, mut app, phone) = seen(wrote).await;
            let next = lose(&w, &router, &phone);
            follow(&mut app).await;
            if own {
                let attempt = ClaimOp::attempt(CLAIM, 0, ANOTHER, 3600, Some(DEADLINE));
                app.write_claim(attempt, vec![], ObligationDeadline::NotKnown)
                    .await
                    .unwrap();
            } else {
                write(&w, &next, &phone, ANOTHER, Wrote::Open);
                app.read_claim(&CLAIM).await.unwrap().unwrap();
            }
            forget(&next);
            assert_rollback(&mut app, &case).await;
        }
    }
}

/// A claim settled at the lost service stays settled, and a missing one is judged by what the
/// next service showed of it: that one must hold an attempt it showed open, however early the
/// lost service could have deleted its own claim.
#[tokio::test]
async fn test_claim_evidence_settled_before_a_loss_holds_the_next_service_to_its_own() {
    let passed = START + DAY_MS;
    let ahead = START + 90 * DAY_MS;
    for lost in [None, Some(passed)] {
        for pinned in [None, Some(ahead)] {
            for by_feed in [false, true] {
                let case = format!("{lost:?}, {pinned:?}, by feed: {by_feed}");
                let (w, router, mut app, phone) = seen_pinned(Wrote::Done, lost).await;
                w.clock.set_ms(passed + RECONCILIATION_MS + DAY_MS);
                let next = lose(&w, &router, &phone);
                follow(&mut app).await;
                write_pinned(&w, &next, &phone, ANOTHER, Wrote::Open, pinned);
                if by_feed {
                    app.receive(None).await.unwrap();
                } else {
                    app.read_claim(&CLAIM).await.unwrap().unwrap();
                }
                // Nor does the app forget what it is to hold.
                assert_eq!(app.prune_claim_evidence().await.unwrap(), 0, "{case}");
                let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                assert_eq!(held.view.status, ClaimStatus::Settled, "{case}");
                assert!(held.view.attempt(&ANOTHER).is_none(), "{case}");
                forget(&next);
                assert_rollback(&mut app, &case).await;
            }
        }
    }
}

/// The next service may delete a claim by the pin it showed, long before the lost one could:
/// no alarm, and the claim is still the settled one of the evidence.
#[tokio::test]
async fn test_claim_evidence_settled_before_a_loss_outlives_the_next_services_claim() {
    let far = START + 100 * DAY_MS;
    let early = START + 10 * DAY_MS;
    let deletable = early + RECONCILIATION_MS;
    for (at, rollback) in [(deletable - 1, true), (deletable, false)] {
        let (w, router, mut app, phone) = seen_pinned(Wrote::Done, Some(far)).await;
        let own = ObligationDeadline::At(far);
        app.set_obligation_deadline(&CLAIM, own).await.unwrap();
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        write_pinned(&w, &next, &phone, ANOTHER, Wrote::Failed, Some(early));
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        w.clock.set_ms(at);
        forget(&next);
        if rollback {
            assert_rollback(&mut app, "before its time").await;
            continue;
        }
        let evidence = ClaimLookup::DeletedAfterFinish(Box::new(held));
        for _ in 0..2 {
            let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
            assert_eq!(lookup, evidence);
        }
        assert_eq!(app.alarm(), None);
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt, ClaimDoubt::default());
        // The next service's pin was an early one: told once.
        let alert = AppEvent::ClaimPinDiffers { claim_key: CLAIM };
        let told = app.events.iter().filter(|event| **event == alert).count();
        assert_eq!(told, 1);
    }
}

/// Once the next service shows the claim settled too, its view and its times are the
/// evidence, those it showed before included.
#[tokio::test]
async fn test_claim_evidence_settled_at_both_services_is_the_next_ones() {
    let (w, router, mut app, phone) = seen_pinned(Wrote::Done, None).await;
    let open_at = START + 300 * DAY_MS;
    w.clock.set_ms(open_at);
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    write_pinned(&w, &next, &phone, ANOTHER, Wrote::Open, None);
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    w.clock.advance_ms(DAY_MS);
    let done = ClaimOp::done(CLAIM, 1, ANOTHER, Basis::Owner, None).unwrap();
    next.app_op(&phone, done.kind()).unwrap();
    let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.tombstone && read.entries.is_empty());
    let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view, read.view);
    // Its last entry came no earlier than the read that showed the attempt open.
    assert_eq!(held.keep_until_ms, Some(open_at + MAX_CLAIM_AGE_MS));
    w.clock.set_ms(open_at + MAX_CLAIM_AGE_MS - 1);
    forget(&next);
    assert_rollback(&mut app, "settled at both").await;
}

/// What a service lost since showed beside a settled claim says nothing of the next one: that
/// one needn't hold it, and is judged by what it shows itself.
#[tokio::test]
async fn test_claim_evidence_beside_a_settled_claim_ends_with_its_service() {
    let (w, router, mut app, phone) = seen(Wrote::Done).await;
    let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    let early = START + DAY_MS;
    write_pinned(&w, &next, &phone, ANOTHER, Wrote::Failed, Some(early));
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    let third = lose_again(&w, &router, &phone);
    app.refresh_identity().await.unwrap();
    app.follow_provider().await.unwrap();
    assert_eq!(app.cursor().generation, 3);
    // The app's upload brought the attempt, which it hasn't seen here.
    third.lock().shared.claims.remove(&CLAIM).unwrap();
    let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
    assert_eq!(lookup, ClaimLookup::DeletedAfterFinish(Box::new(held)));
    assert_eq!(app.alarm(), None);

    write(&w, &third, &phone, [9; 16], Wrote::Open);
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    w.clock.set_ms(early + RECONCILIATION_MS);
    forget(&third);
    assert_rollback(&mut app, "by the third's own pin").await;
}

/// Where SETTLED evidence gives way to that of another claim settled since, it is kept until the
/// later of the two bounds, for good where either says so, whenever the app says what deadline
/// it computes.
#[tokio::test]
async fn test_claim_evidence_settled_twice_is_kept_to_the_later_bound() {
    let early = Some(START + 10 * DAY_MS);
    let far = START + 100 * DAY_MS;
    let unknown = ObligationDeadline::NotKnown;
    let none = ObligationDeadline::NoDeadline;
    for (first, second, own, until) in [
        (None, early, unknown, Some(START + MAX_CLAIM_AGE_MS)),
        (Some(far), early, unknown, Some(far + RECONCILIATION_MS)),
        (early, None, none, None),
    ] {
        for said_before in [true, false] {
            let case = format!("{first:?}, {second:?}, said before: {said_before}");
            let (w, router, mut app, phone) = seen_pinned(Wrote::Done, first).await;
            if said_before {
                app.set_obligation_deadline(&CLAIM, own).await.unwrap();
            }
            let next = lose(&w, &router, &phone);
            follow(&mut app).await;
            write_pinned(&w, &next, &phone, ANOTHER, Wrote::Done, second);
            app.read_claim(&CLAIM).await.unwrap().unwrap();
            app.set_obligation_deadline(&CLAIM, own).await.unwrap();
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            assert!(held.view.attempt(&ANOTHER).is_some(), "{case}");
            assert_eq!(held.keep_until_ms, until, "{case}");
            let after = START + 2 * MAX_CLAIM_AGE_MS;
            for (at, dropped) in [
                (START + 41 * DAY_MS, 0),
                (until.unwrap_or(after), 0),
                (until.unwrap_or(after) + 1, u64::from(until.is_some())),
            ] {
                w.clock.set_ms(at);
                app.read_claim(&[99; 32]).await.unwrap();
                let pruned = app.prune_claim_evidence().await.unwrap();
                assert_eq!(pruned, dropped, "{case}, {at}");
            }
        }
    }
}

/// [`seen_pinned`] with `deadline` at the service the wallet follows: at alice's, or after a
/// loss of it, with the claim left there as `lost`, at the next one. Returns that service and
/// the attempt.
async fn seen_since(
    lost: Option<Wrote>,
    wrote: Wrote,
    deadline: Option<u64>,
) -> (World, App, AppKeys, Arc<ScriptedDispatch>, [u8; 16]) {
    let Some(lost) = lost else {
        let (w, _, app, phone) = seen_pinned(wrote, deadline).await;
        let service = Arc::clone(&w.dispatch);
        return (w, app, phone, service, ATTEMPT);
    };
    let (w, router, mut app, phone) = seen(lost).await;
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    write_pinned(&w, &next, &phone, ANOTHER, wrote, deadline);
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    (w, app, phone, next, ANOTHER)
}

/// The service deletes the claim at `at`, in its time.
async fn delete(w: &World, app: &mut App, service: &ScriptedDispatch, at: u64) -> ClaimLookup {
    w.clock.set_ms(at);
    forget(service);
    let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
    assert!(matches!(lookup, ClaimLookup::DeletedAfterFinish(_)));
    lookup
}

/// A third attempt, on a claim started again.
const AGAIN: [u8; 16] = [9; 16];

/// A claim read again after its deletion is a new one, at whatever step: its service must hold
/// it by the pin it has now.
#[tokio::test]
async fn test_claim_evidence_started_again_after_its_deletion_is_held_to_its_own_pin() {
    let early = START + 10 * DAY_MS;
    let later = START + 80 * DAY_MS;
    let deleted = early + RECONCILIATION_MS;
    let deletable = later + RECONCILIATION_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        for (at, rollback) in [
            (deleted + 2 * DAY_MS, true),
            (deletable - 1, true),
            (deletable, false),
        ] {
            let case = format!("{lost:?}, {at}");
            let (w, mut app, phone, service, _) =
                seen_since(lost, Wrote::Failed, Some(early)).await;
            delete(&w, &mut app, &service, deleted).await;
            w.clock.advance_ms(DAY_MS);
            write_pinned(&w, &service, &phone, AGAIN, Wrote::Open, Some(later));
            let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
            assert_eq!(read.view.step, 1, "{case}");
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            assert_eq!(held.view == read.view, lost != Some(Wrote::Done), "{case}");
            if rollback {
                w.clock.set_ms(at);
                forget(&service);
                assert_rollback(&mut app, &case).await;
            } else {
                delete(&w, &mut app, &service, at).await;
            }
        }
    }
}

/// Nor do the times of the deleted claim count for the new one: settled, its evidence stays the
/// full time from there.
#[tokio::test]
async fn test_claim_evidence_started_again_after_its_deletion_counts_from_its_own_time() {
    let early = START + 10 * DAY_MS;
    let deleted = early + RECONCILIATION_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let (w, mut app, phone, service, _) = seen_since(lost, Wrote::Failed, Some(early)).await;
        delete(&w, &mut app, &service, deleted).await;
        w.clock.advance_ms(DAY_MS);
        write_pinned(&w, &service, &phone, AGAIN, Wrote::Done, None);
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert!(read.view.tombstone && read.entries.is_empty(), "{lost:?}");
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        let until = deleted + DAY_MS + MAX_CLAIM_AGE_MS;
        assert_eq!(held.view, read.view, "{lost:?}");
        assert_eq!(held.keep_until_ms, Some(until), "{lost:?}");
    }
}

/// An entry from before the deletion, met only after it, doesn't start the claim again.
#[tokio::test]
async fn test_claim_evidence_entry_from_before_a_deletion_changes_nothing() {
    let early = START + 10 * DAY_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let (w, mut app, _, service, _) = seen_since(lost, Wrote::Failed, Some(early)).await;
        let own = ObligationDeadline::At(DEADLINE);
        app.set_obligation_deadline(&CLAIM, own).await.unwrap();
        let entries = app.client.claim(&CLAIM).await.unwrap().entries;
        let gone = delete(&w, &mut app, &service, early + RECONCILIATION_MS).await;
        let opened = SignedOp::peek(&entries[0].op).unwrap();
        let proof = TransitionProof::peek(&entries[0].proof).unwrap();
        let mut tx = app.tx().unwrap();
        app.keep_claim_proof(&opened, &proof, None, &mut tx)
            .await
            .unwrap();
        app.commit(tx).await.unwrap();
        let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
        assert_eq!(lookup, gone, "{lost:?}");
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt.orphaned, [[0; 16]; 0], "{lost:?}");
        // The early pin is told once, at the deletion.
        let alert = AppEvent::ClaimPinDiffers { claim_key: CLAIM };
        let told = app.events.iter().filter(|event| **event == alert).count();
        assert_eq!(told, 1, "{lost:?}");
    }
}

/// Settled evidence of a claim its service deleted keeps its bound too, beside that of the claim
/// started again and settled, in a read or by the app's own entries: for good at an early pin.
#[tokio::test]
async fn test_claim_evidence_settled_again_after_its_deletion_is_kept_for_good() {
    let early = START + 10 * DAY_MS;
    for own in [false, true] {
        let (w, mut app, phone, service, _) = seen_since(None, Wrote::Done, Some(early)).await;
        let none = ObligationDeadline::NoDeadline;
        app.set_obligation_deadline(&CLAIM, none).await.unwrap();
        delete(&w, &mut app, &service, early + RECONCILIATION_MS).await;
        if own {
            let attempt = ClaimOp::attempt(CLAIM, 0, AGAIN, 3600, None);
            app.write_claim(attempt, vec![], none).await.unwrap();
            let done = ClaimOp::done(CLAIM, 1, AGAIN, Basis::Owner, None).unwrap();
            app.write_claim(done, vec![], none).await.unwrap();
        } else {
            write_pinned(&w, &service, &phone, AGAIN, Wrote::Done, None);
            app.read_claim(&CLAIM).await.unwrap().unwrap();
        }
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert!(held.view.attempt(&AGAIN).is_some(), "own: {own}");
        assert_eq!(held.keep_until_ms, None, "own: {own}");
    }
}

/// What the deleted claim left in doubt still counts beside the new one, until that one is
/// settled: an attempt it last showed unresolved, or `failed` by an app other than its owner,
/// may have been carried out.
#[tokio::test]
async fn test_claim_evidence_started_again_after_its_deletion_keeps_the_doubt() {
    let early = START + 10 * DAY_MS;
    let later = Some(START + 80 * DAY_MS);
    for lost in [None, Some(Wrote::Failed)] {
        for (wrote, by_another) in [
            (Wrote::Open, false),
            (Wrote::Unknown, false),
            (Wrote::Open, true),
        ] {
            let case = format!("{lost:?}, {wrote:?}, failed by another: {by_another}");
            let (w, mut app, phone, service, attempt) = seen_since(lost, wrote, Some(early)).await;
            let mut expected = ClaimDoubt::default();
            if by_another {
                service.fail_attempt(CLAIM, attempt, app.app_id());
                app.read_claim(&CLAIM).await.unwrap().unwrap();
                expected.next_possibly_duplicate = true;
            } else if wrote == Wrote::Open {
                expected.orphaned = vec![attempt];
            } else {
                expected.unknown = vec![attempt];
            }
            delete(&w, &mut app, &service, early + RECONCILIATION_MS).await;
            write_pinned(&w, &service, &phone, AGAIN, Wrote::Failed, later);
            let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            assert_eq!((held.view, held.keep_until_ms), (read.view, None), "{case}");
            let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
            assert_eq!(doubt, expected, "{case}");

            let evidence = Some([3; 32]);
            let done = ClaimOp::done(CLAIM, 2, AGAIN, Basis::Evidence, evidence).unwrap();
            service.app_op(&phone, done.kind()).unwrap();
            app.read_claim(&CLAIM).await.unwrap().unwrap();
            let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
            assert_eq!(doubt, ClaimDoubt::default(), "{case}");
        }
    }
}

/// The times of a lost service go with its view: the evidence of a claim the next one shows
/// settled stays its full time from there, whatever the app knew of the lost claim's age.
#[tokio::test]
async fn test_claim_evidence_started_anew_is_kept_from_the_next_services_time() {
    for wrote in EACH {
        let (w, router, mut app, phone) = seen_pinned(wrote, None).await;
        let read_at = START + 300 * DAY_MS;
        w.clock.set_ms(read_at);
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        write_pinned(&w, &next, &phone, ANOTHER, Wrote::Done, None);
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert!(read.view.tombstone && read.entries.is_empty(), "{wrote:?}");
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        let until = read_at + MAX_CLAIM_AGE_MS;
        assert_eq!(held.keep_until_ms, Some(until), "{wrote:?}");
        for (at, dropped) in [(until, 0), (until + 1, 1)] {
            w.clock.set_ms(at);
            app.read_claim(&[99; 32]).await.unwrap();
            let pruned = app.prune_claim_evidence().await.unwrap();
            assert_eq!(pruned, dropped, "{wrote:?}, {at}");
        }
    }
}

/// A lost service whose clock was ahead of the next one's doesn't make that one's honest
/// deletion a rollback.
#[tokio::test]
async fn test_claim_evidence_started_anew_counts_on_the_next_services_clock() {
    for wrote in [Wrote::Open, Wrote::Failed, Wrote::Unknown] {
        let at = START - 10 * 60_000;
        let deletable = at + MAX_CLAIM_AGE_MS;
        for (gone_at, rollback) in [(deletable - 1, true), (deletable, false)] {
            let case = format!("{wrote:?}, {gone_at}");
            let (w, router, mut app, phone) = seen_pinned(wrote, None).await;
            w.clock.set_ms(at);
            let next = lose(&w, &router, &phone);
            follow(&mut app).await;
            write_pinned(&w, &next, &phone, ANOTHER, Wrote::Failed, None);
            app.read_claim(&CLAIM).await.unwrap().unwrap();
            w.clock.set_ms(gone_at);
            forget(&next);
            if rollback {
                assert_rollback(&mut app, &case).await;
            } else {
                let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
                assert!(matches!(lookup, ClaimLookup::DeletedAfterFinish(_)));
                assert_eq!(app.alarm(), None, "{case}");
            }
        }
    }
}

/// A claim the next service starts anew is followed there from its first step, and an
/// attempt left unresolved at the lost one still counts beside it: also once every attempt
/// there failed, however old.
#[tokio::test]
async fn test_claim_evidence_started_anew_keeps_the_lost_attempt() {
    for wrote in EACH {
        let (w, router, mut app, phone) = seen(wrote).await;
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        write(&w, &next, &phone, ANOTHER, Wrote::Open);
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        if wrote == Wrote::Done {
            // Settled stays settled.
            assert_eq!(held.view.status, ClaimStatus::Settled);
            assert_eq!(doubt, ClaimDoubt::default());
            continue;
        }
        // One step in, where the lost service was at least as far.
        assert_eq!(held.view.attempt_id, Some(ANOTHER), "{wrote:?}");
        assert_eq!(held.view.step, 1, "{wrote:?}");
        assert_eq!(doubt, doubt_after(wrote), "{wrote:?}");

        // The new attempt fails, seen in the feed: the claim is free there, and still in
        // doubt for this app, past the time a finished claim's evidence goes.
        let failed = ClaimOp::failed(CLAIM, 1, ANOTHER);
        next.app_op(&phone, failed.kind()).unwrap();
        app.receive(None).await.unwrap();
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(held.view.status, ClaimStatus::Free, "{wrote:?}");
        assert_eq!(held.keep_until_ms.is_some(), wrote == Wrote::Failed);
        w.clock.advance_ms(MAX_CLAIM_AGE_MS + DAY_MS);
        app.read_claim(&[99; 32]).await.unwrap();
        app.prune_claim_evidence().await.unwrap();
        let doubt = app.claim_doubt(&CLAIM).await.unwrap();
        let expected = (wrote != Wrote::Failed).then(|| doubt_after(wrote));
        assert_eq!(doubt, expected, "{wrote:?}");
        let ns = client_namespace(&app.app_id());
        let noted = w.store.scan(&ns, b"clseen/", None, 10).unwrap();
        assert_eq!(noted.is_empty(), wrote == Wrote::Failed, "{wrote:?}");
    }
}

/// An attempt a lost service left open is in doubt until the next one, which got it from an
/// upload, shows it: from then that service's own view says it.
#[tokio::test]
async fn test_claim_evidence_of_a_lost_attempt_ends_when_the_service_shows_it() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    // The phone's certificate, for the upload.
    app.receive(None).await.unwrap();
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.attempt(&ATTEMPT).unwrap().orphaned);
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
    let failed = ClaimOp::failed(CLAIM, read.view.step, ATTEMPT);
    next.app_op(&phone, failed.kind()).unwrap();
    app.receive(None).await.unwrap();
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(doubt.orphaned.is_empty(), "{doubt:?}");
}

/// A claim the next service shows settled under another attempt is settled: the one a lost
/// service left unresolved is in doubt no more, whether or not the app saw the other one open.
#[tokio::test]
async fn test_claim_evidence_of_a_lost_attempt_ends_when_the_claim_settles() {
    for wrote in [Wrote::Open, Wrote::Unknown] {
        for open_first in [false, true] {
            let case = format!("{wrote:?}, open first: {open_first}");
            let (w, router, mut app, phone) = seen(wrote).await;
            let next = lose(&w, &router, &phone);
            follow(&mut app).await;
            if open_first {
                write(&w, &next, &phone, ANOTHER, Wrote::Open);
                app.read_claim(&CLAIM).await.unwrap().unwrap();
                let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
                assert_eq!(doubt, doubt_after(wrote), "{case}");
                let done = ClaimOp::done(CLAIM, 1, ANOTHER, Basis::Owner, None).unwrap();
                next.app_op(&phone, done.kind()).unwrap();
            } else {
                write(&w, &next, &phone, ANOTHER, Wrote::Done);
            }
            app.read_claim(&CLAIM).await.unwrap().unwrap();
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            assert_eq!(held.view.status, ClaimStatus::Settled, "{case}");
            let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
            assert_eq!(doubt, ClaimDoubt::default(), "{case}");
            assert_eq!(app.doubtful_claims().await.unwrap(), [], "{case}");
        }
    }
}

/// An attempt the lost service showed failed by another app than its owner may have been
/// carried out. So the next one is possibly a duplicate, also where the next service starts the
/// claim anew without it, and after another loss, until the claim is settled.
#[tokio::test]
async fn test_claim_evidence_failed_by_another_app_stays_in_doubt_after_a_loss() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    w.dispatch.fail_attempt(CLAIM, ATTEMPT, app.app_id());
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    let doubtful = ClaimDoubt {
        next_possibly_duplicate: true,
        ..ClaimDoubt::default()
    };
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt, doubtful);

    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    write(&w, &next, &phone, ANOTHER, Wrote::Failed);
    for again in [false, true] {
        if again {
            let third = lose_again(&w, &router, &phone);
            app.refresh_identity().await.unwrap();
            app.follow_provider().await.unwrap();
            // Without what the app's upload brought, which it hasn't seen here.
            forget(&third);
            write(&w, &third, &phone, [9; 16], Wrote::Failed);
        }
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert!(read.view.attempt(&ATTEMPT).is_none());
        assert!(!read.view.next_possibly_duplicate);
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!((held.view, held.keep_until_ms), (read.view, None));
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt, doubtful, "after another loss: {again}");
    }
    w.clock.advance_ms(MAX_CLAIM_AGE_MS + DAY_MS);
    app.read_claim(&[99; 32]).await.unwrap();
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 0);
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt, doubtful);
}

/// A claim in doubt only for an attempt of a lost service is read again after a stub, also past
/// the time the next one may delete it: settled there since, it is in doubt no more.
#[tokio::test]
async fn test_claim_evidence_with_a_lost_attempt_is_read_again_past_its_window() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    write(&w, &next, &phone, ANOTHER, Wrote::Failed);
    app.receive(None).await.unwrap();
    w.clock.set_ms(DEADLINE + RECONCILIATION_MS + DAY_MS);
    forget(&next);
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt, doubt_after(Wrote::Open));
    write_pinned(&w, &next, &phone, [9; 16], Wrote::Done, None);
    app.receive(None).await.unwrap();
    let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt, ClaimDoubt::default());
}

/// The next service's steps start anew, and its entries leave those of the lost one as they
/// are: an upload that failed still brings them when it is made again, and so does the one
/// after another loss. An entry also kept in a row without the generation changes nothing.
#[tokio::test]
async fn test_claim_evidence_of_a_lost_service_is_uploaded_after_a_claim_started_anew() {
    for twice in [false, true] {
        let (w, router, mut app, phone) = seen(Wrote::Open).await;
        // The phone's certificate, for the upload.
        app.receive(None).await.unwrap();
        if twice {
            let ns = client_namespace(&app.app_id());
            let mut batch = WriteBatch::new();
            for (key, value) in w.store.scan(&ns, b"clent/", None, 10).unwrap() {
                let key = String::from_utf8(key).unwrap();
                let parts: Vec<&str> = key.split('/').collect();
                let [prefix, claim, _, step] = parts[..] else {
                    panic!("{key}")
                };
                let former = format!("{prefix}/{claim}/{step}");
                batch.put(&ns, former.into_bytes(), value).unwrap();
            }
            w.store.commit(batch).unwrap();
        }
        let next = lose(&w, &router, &phone);
        next.fail_next(Fault::Error {
            path: "recovery/upload".into(),
            code: ErrorCode::Unavailable,
            current: json!({}),
        });
        write(&w, &next, &phone, ANOTHER, Wrote::Open);
        app.refresh_identity().await.unwrap();
        app.receive(None).await.unwrap_err();
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert!(read.view.attempt(&ATTEMPT).is_none());

        for again in [false, true] {
            if again {
                lose_again(&w, &router, &phone);
            }
            follow(&mut app).await;
            let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
            let mut attempts: Vec<_> = read.view.attempts.iter().map(|a| a.attempt_id).collect();
            attempts.sort();
            let case = format!("twice: {twice}, after another loss: {again}");
            assert_eq!(attempts, [ATTEMPT, ANOTHER], "{case}");
            assert!(read.view.divergent, "{case}");
        }
    }
}

/// The app's own entry from before a key change, at which a claim keeps its steps, is still the
/// outcome of the same call made again.
#[tokio::test]
async fn test_claim_evidence_own_entry_is_found_after_a_key_change() {
    let w = World::new();
    let router = Router::of(&w);
    let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
    let mut app = join_on(&w, &router, store, w.protocol.clone(), &Permission::ALL).await;
    let own = ObligationDeadline::NoDeadline;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None);
    app.write_claim(attempt, vec![], own).await.unwrap();
    let failed = ClaimOp::failed(CLAIM, 1, ATTEMPT);
    app.write_claim(failed, vec![], own).await.unwrap();

    let service = w.dispatch.change_key_into(next_key().to_bytes());
    router.add(ORIGIN, &service);
    let inbox = Inbox::new(ORIGIN, service.service_key());
    publish_at(&w, &service, inbox, 2, None);
    follow(&mut app).await;
    assert_eq!(app.cursor().generation, 2);
    let written = app.write_claim(failed, vec![], own).await.unwrap();
    assert!(written.repeated);
    assert_eq!(written.proof.envelope().generation, 1);
}

/// An own entry of a lost service isn't the outcome of the same call at the next one: that one's
/// steps are its own.
#[tokio::test]
async fn test_claim_evidence_own_entry_of_a_lost_service_is_not_a_repeated_one() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    let own = ObligationDeadline::NotKnown;
    let failed = ClaimOp::failed(CLAIM, 1, ATTEMPT);
    // The wallet's own attempt in place of the phone's.
    forget(&w.dispatch);
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(DEADLINE));
    app.write_claim(attempt, vec![], own).await.unwrap();
    app.write_claim(failed, vec![], own).await.unwrap();
    assert!(app.write_claim(failed, vec![], own).await.unwrap().repeated);

    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    // Rebuilt there in one step from the wallet's upload, and the next step is the phone's.
    let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.rebuilt && read.view.step == 1);
    let attempt = ClaimOp::attempt(CLAIM, 1, ANOTHER, 3600, Some(DEADLINE));
    next.app_op(&phone, attempt.kind()).unwrap();
    let error = app.write_claim(failed, vec![], own).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
}

/// Two entries of one claim in one commit: the second builds on what the first left.
#[tokio::test]
async fn test_claim_evidence_of_two_entries_in_one_commit_builds_up() {
    // A page of the next service's feed, over an attempt the lost one left open.
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    write(&w, &next, &phone, ANOTHER, Wrote::Failed);
    app.receive(None).await.unwrap();
    let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!((held.view.status, held.view.step), (ClaimStatus::Free, 2));
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt, doubt_after(Wrote::Open));

    // The answer of a batch, whose first entry comes with the app's own deadline.
    let w = World::new();
    let router = Router::of(&w);
    let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
    let mut app = join_on(&w, &router, store, w.protocol.clone(), &Permission::ALL).await;
    let phone = w.other_app("phone", &Permission::ALL);
    write(&w, &w.dispatch, &phone, ATTEMPT, Wrote::Failed);
    let entries = app.client.claim(&CLAIM).await.unwrap().entries;
    assert_eq!(entries.len(), 2);
    let own = ObligationDeadline::At(DEADLINE);
    let mut tx = app.tx().unwrap();
    for (item, deadline) in entries.iter().zip([Some(own), None]) {
        let op = SignedOp::peek(&item.op).unwrap();
        let proof = TransitionProof::peek(&item.proof).unwrap();
        app.keep_claim_proof(&op, &proof, deadline, &mut tx)
            .await
            .unwrap();
    }
    app.commit(tx).await.unwrap();
    let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!((held.view.step, held.own_deadline), (2, own));
}

/// After a second loss, only what the app sees at the third service holds that one to it,
/// whether or not it saw the claim at the one in between.
#[tokio::test]
async fn test_claim_evidence_after_two_losses_is_judged_by_the_last() {
    for between in [false, true] {
        let (w, router, mut app, phone) = seen(Wrote::Done).await;
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        if between {
            write(&w, &next, &phone, ANOTHER, Wrote::Done);
            app.read_claim(&CLAIM).await.unwrap().unwrap();
        }
        let third = lose_again(&w, &router, &phone);
        follow(&mut app).await;
        assert_eq!(app.cursor().generation, 3);
        // A tombstone comes without a proof: the app had nothing to upload of it.
        assert!(!third.lock().shared.claims.contains_key(&CLAIM));
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(held.view.status, ClaimStatus::Settled);
        assert_eq!(held.view.attempt(&ANOTHER).is_some(), between);
        let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
        assert_eq!(lookup, ClaimLookup::DeletedAfterFinish(Box::new(held)));
        assert_eq!(app.alarm(), None);

        write(&w, &third, &phone, [9; 16], Wrote::Open);
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        forget(&third);
        assert_rollback(&mut app, &format!("between: {between}")).await;
    }
}

/// An attempt open at each of two lost services: both stay in doubt at the third.
#[tokio::test]
async fn test_claim_evidence_after_two_losses_keeps_both_open_attempts() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    write(&w, &next, &phone, ANOTHER, Wrote::Open);
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    lose_again(&w, &router, &phone);
    follow(&mut app).await;
    app.read_claim(&CLAIM).await.unwrap();
    let mut doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    doubt.orphaned.sort();
    assert_eq!(doubt.orphaned, [ATTEMPT, ANOTHER]);
}

/// A move after a loss changes nothing: the service moved to must hold what the app saw since
/// the loss, and no more.
#[tokio::test]
async fn test_claim_evidence_moved_after_a_loss_is_judged_by_the_loss() {
    for sees in [false, true] {
        let (w, router, mut app, phone) = seen(Wrote::Done).await;
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        if sees {
            write(&w, &next, &phone, ANOTHER, Wrote::Open);
            app.read_claim(&CLAIM).await.unwrap().unwrap();
        }
        let third = next.import_into_at([9; 32], THIRD);
        router.add(THIRD, &third);
        let inbox = Inbox::new(THIRD, third.service_key());
        publish_at(&w, &third, inbox, 3, Some(1));
        follow(&mut app).await;
        assert_eq!(app.cursor().generation, 3);
        forget(&third);
        if sees {
            assert_rollback(&mut app, "seen since the loss").await;
        } else {
            let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
            assert!(matches!(lookup, ClaimLookup::DeletedAfterFinish(_)));
        }
    }
}

/// A store that took its loss without noting it says nothing of where its claims were seen:
/// a missing one stays a rollback.
#[tokio::test]
async fn test_claim_evidence_of_a_loss_without_its_note_is_a_rollback() {
    let (w, router, mut app, phone) = seen(Wrote::Done).await;
    lose(&w, &router, &phone);
    follow(&mut app).await;
    drop(app);
    let ns = client_namespace(&app_keys("wallet").app_id_bytes());
    let mut batch = WriteBatch::new();
    batch.delete(&ns, b"clloss".to_vec()).unwrap();
    w.store.commit(batch).unwrap();
    let mut app = load(&w, &router, &w.store).await;
    assert_rollback(&mut app, "no note").await;
}

/// The store and the backups that a client without the notes of a loss wrote, byte for byte:
/// the wallet had read a note and three claims of the phone's (1 done, 2 open, 3 unknown), and
/// settled claim 4 itself.
#[derive(serde::Deserialize)]
struct Written {
    store: BTreeMap<String, String>,
    backup: String,
    layered: String,
}

/// The world [`Written`] was taken in, 61 seconds after its start.
fn written() -> (World, Router, AppKeys, Written) {
    let w = World::new();
    let router = Router::of(&w);
    approve_with(&w, &Permission::ALL);
    let phone = w.other_app("phone", &Permission::ALL);
    w.clock.advance_ms(61_000);
    let written = serde_json::from_str(include_str!("schema_3.json")).unwrap();
    (w, router, phone, written)
}

/// Such a store loads with its claims as they are, and follows a loss declared since.
#[tokio::test]
async fn test_claim_evidence_of_an_earlier_store_loads_and_follows_a_loss() {
    let (w, router, phone, written) = written();
    let ns = client_namespace(&app_keys("wallet").app_id_bytes());
    let mut batch = WriteBatch::new();
    for (key, value) in &written.store {
        let (key, value) = (key.clone().into_bytes(), value.clone().into_bytes());
        batch.put(&ns, key, value).unwrap();
    }
    w.store.commit(batch).unwrap();
    let mut app = load(&w, &router, &w.store).await;
    let mut held = Vec::new();
    for claim in 1..=4u8 {
        held.push(app.claim_evidence(&[claim; 32]).await.unwrap().unwrap());
    }
    for (key, value) in &written.store {
        if key.starts_with("claim/") || key.starts_with("clent/") {
            let now = w.store.get(&ns, key.as_bytes()).unwrap().unwrap();
            assert_eq!(now, value.as_bytes(), "{key}");
        }
    }

    let next = lose(&w, &router, &phone);
    follow(&mut app).await;
    assert_eq!(app.cursor().generation, 2);
    // Of claim 1 it holds no entry to upload, so the next service never had it.
    let lookup = app.read_claim_with_evidence(&[1; 32]).await.unwrap();
    let held = Box::new(held.swap_remove(0));
    assert_eq!(lookup, ClaimLookup::DeletedAfterFinish(held));
    // The others came with its upload, and are held to that service from then on.
    app.read_claim(&[2; 32]).await.unwrap().unwrap();
    let doubt = app.claim_doubt(&[2; 32]).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![[2; 16]]);
    app.read_claim(&[3; 32]).await.unwrap().unwrap();
    let doubt = app.claim_doubt(&[3; 32]).await.unwrap().unwrap();
    assert_eq!(doubt.unknown, vec![[3; 16]]);
    assert_eq!(app.alarm(), None);
    next.lock().shared.claims.remove(&[4; 32]).unwrap();
    let error = app.read_claim(&[4; 32]).await.unwrap_err();
    assert!(matches!(error, AppError::Alarm(Alarm::Rollback { .. })));
}

/// Such a backup, plain or layered, reads as the same bytes, restores, and follows a loss
/// declared since. A backup carries no claims, so nothing is missing at the next service.
#[tokio::test]
async fn test_claim_evidence_of_an_earlier_backup_restores_and_follows_a_loss() {
    for layered in [false, true] {
        let (w, router, phone, written) = written();
        let bytes = if layered {
            written.layered
        } else {
            written.backup
        };
        let backup = AppBackup::from_bytes(bytes.as_bytes()).unwrap();
        assert_eq!(backup.to_bytes().unwrap(), bytes.as_bytes());
        let mut app = App::restore(
            router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>),
            w.protocol.clone(),
            World::config(),
            &backup,
        )
        .await
        .unwrap();
        lose(&w, &router, &phone);
        follow(&mut app).await;
        assert_eq!(app.cursor().generation, 2, "layered: {layered}");
        for claim in 1..=4u8 {
            let lookup = app.read_claim_with_evidence(&[claim; 32]).await.unwrap();
            assert_eq!(lookup, ClaimLookup::Absent);
        }
        assert_eq!(app.alarm(), None, "layered: {layered}");
    }
}
