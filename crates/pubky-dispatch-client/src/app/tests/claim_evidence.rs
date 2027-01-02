//! The evidence an app keeps of a claim, when a service shows nothing for it or starts it
//! anew (Dispatch spec 6.3, 10.2, 12.6; Dispatch wire 6.8): a rollback only within what the
//! service must still hold, and never forgotten where an attempt may have been carried out.

use std::sync::Arc;

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::claims::{
    Basis, ClaimStatus, ClaimView, MAX_CLAIM_AGE_MS, RECONCILIATION_MS,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::SignedOp;
use pubky_dispatch_core::records::{DAY_MS, Inbox};
use pubky_dispatch_core::scopes::Permission;

use super::moves::{ATTEMPT, CLAIM};
use super::providers::{
    NEXT, Router, THIRD, freeze_for, join_on, next_key, publish_at, third_recovering,
};
use super::*;
use crate::app::{
    Alarm, AppError, AppEvent, ClaimDoubt, ClaimEvidence, ClaimLookup, ClaimOp, ObligationDeadline,
};
use crate::client::answers::ClaimEntryItem;
use crate::store::client_namespace;
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault};

/// Another attempt than [`ATTEMPT`].
const ANOTHER: [u8; 16] = [8; 16];

/// What another own app wrote at the claim.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Wrote {
    Done,
    Open,
    Failed,
    Unknown,
}

/// The deadline an attempt pins, unless a test names another.
pub(super) const DEADLINE: u64 = START + 30 * DAY_MS;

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
pub(super) fn lose(w: &World, router: &Router, phone: &AppKeys) -> Arc<ScriptedDispatch> {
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

pub(super) async fn follow(app: &mut App) {
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    if app.reconcile_mode() {
        app.end_reconcile_all().await.unwrap();
    }
}

fn forget(dispatch: &ScriptedDispatch) {
    dispatch.lock().shared.delete_claim(&CLAIM);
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

/// What a read answers of a claim that is gone, with the evidence `held` of it from the service
/// lost since.
fn gone_with_its_service(held: ClaimEvidence) -> ClaimLookup {
    ClaimLookup::DeletedAfterFinish(Box::new(ClaimEvidence {
        gone: true,
        view_lost: true,
        ..held
    }))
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
            assert_eq!(lookup, gone_with_its_service(held.clone()), "{wrote:?}");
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
        assert_eq!(lookup, gone_with_its_service(held));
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
            assert_eq!(
                app.events.pending().contains(&alert),
                alerted,
                "{wrote:?}, {at}"
            );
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

/// A service that says it doesn't host the account says nothing of the claim (Dispatch spec 12.7
/// step 5): the read fails as at one that can't be reached, and what the app holds of the claim
/// stays. The read raises no alarm, which would go on after the account is back.
#[tokio::test]
async fn test_claim_evidence_at_a_service_without_the_account_is_no_rollback() {
    for wrote in EACH {
        let (w, _, mut app, _) = seen(wrote).await;
        let held = app.claim_evidence(&CLAIM).await.unwrap();
        assert!(held.is_some(), "{wrote:?}");
        w.dispatch.lose_account();
        w.dispatch.lose_mark();
        let error = app.read_claim(&CLAIM).await.unwrap_err();
        assert!(
            matches!(&error, AppError::Dispatch(answer) if answer.is_not_hosted()),
            "{wrote:?}: {error:?}"
        );
        assert_eq!(app.alarm(), None, "{wrote:?}");
        assert_eq!(app.claim_evidence(&CLAIM).await.unwrap(), held, "{wrote:?}");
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
        let evidence = gone_with_its_service(held);
        for _ in 0..2 {
            let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
            assert_eq!(lookup, evidence);
        }
        assert_eq!(app.alarm(), None);
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt, ClaimDoubt::default());
        // The next service's pin was an early one: told once.
        let alert = AppEvent::ClaimPinDiffers { claim_key: CLAIM };
        let told = app
            .events
            .pending()
            .iter()
            .filter(|event| **event == alert)
            .count();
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

/// What the evidence says of its view: whether the claim is gone, whether the service that
/// showed it is lost, and whether it shows the claim SETTLED.
async fn stands_for(app: &App) -> (bool, bool, bool) {
    let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    let settled = held.view.status == ClaimStatus::Settled;
    (held.gone, held.view_lost, settled)
}

/// A claim is there for as long as no read finds it deleted, however long ago its service may
/// have deleted it, and gone from that read on, until one started again takes its place. A
/// settled one stays the evidence, and gone, beside the one its service started again.
#[tokio::test]
async fn test_claim_evidence_gone_from_the_read_that_finds_it_deleted() {
    let deleted = DEADLINE + RECONCILIATION_MS;
    for wrote in EACH {
        for via in [Via::Read, Via::Own] {
            let case = format!("{wrote:?}, {via:?}");
            let settled = wrote == Wrote::Done;
            let (w, _, mut app, phone) = seen(wrote).await;
            let service = Arc::clone(&w.dispatch);
            assert_eq!(stands_for(&app).await, (false, false, settled), "{case}");
            w.clock.set_ms(deleted - 1);
            app.read_claim(&CLAIM).await.unwrap().unwrap();
            w.clock.set_ms(deleted + DAY_MS);
            app.read_claim(&[99; 32]).await.unwrap();
            assert_eq!(stands_for(&app).await, (false, false, settled), "{case}");
            delete(&w, &mut app, &service, deleted + DAY_MS).await;
            assert_eq!(stands_for(&app).await, (true, false, settled), "{case}");

            // The evidence of a settled claim speaks against an own attempt.
            if settled && via == Via::Own {
                continue;
            }
            w.clock.advance_ms(DAY_MS);
            let again = (AGAIN, Wrote::Failed, None);
            start_again(&w, &mut app, &service, &phone, via, again).await;
            assert_eq!(stands_for(&app).await, (settled, false, settled), "{case}");
        }
    }
}

/// With its service a claim is gone, until one after the loss shows it. Its view gives way to
/// that one's, unless it is settled: then it stays the lost service's.
#[tokio::test]
async fn test_claim_evidence_gone_with_its_service_until_the_next_one_shows_it() {
    for wrote in EACH {
        let case = format!("{wrote:?}");
        let settled = wrote == Wrote::Done;
        let (w, router, mut app, phone) = seen(wrote).await;
        let next = lose(&w, &router, &phone);
        // A loss the app has read of, but doesn't follow yet, changes nothing.
        app.refresh_identity().await.unwrap();
        assert_eq!(stands_for(&app).await, (false, false, settled), "{case}");
        follow(&mut app).await;
        assert_eq!(stands_for(&app).await, (true, true, settled), "{case}");
        write(&w, &next, &phone, ANOTHER, Wrote::Failed);
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(stands_for(&app).await, (false, settled, settled), "{case}");
        // Once the next service shows the claim settled too, the view is its own.
        let again = ClaimOp::attempt(CLAIM, 2, AGAIN, 3600, Some(DEADLINE));
        next.app_op(&phone, again.kind()).unwrap();
        let done = ClaimOp::done(CLAIM, 3, AGAIN, Basis::Owner, None).unwrap();
        next.app_op(&phone, done.kind()).unwrap();
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(stands_for(&app).await, (false, false, true), "{case}");
    }
}

/// The next service shows a claim beside the settled view of the lost one, then deletes it, or
/// is lost too: the claim is gone again, and the view still the first one's.
#[tokio::test]
async fn test_claim_evidence_gone_beside_a_settled_claim_of_a_lost_service() {
    let early = START + 10 * DAY_MS;
    for lost_again in [false, true] {
        let (w, router, mut app, phone) = seen(Wrote::Done).await;
        let next = lose(&w, &router, &phone);
        follow(&mut app).await;
        write_pinned(&w, &next, &phone, ANOTHER, Wrote::Failed, Some(early));
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(stands_for(&app).await, (false, true, true));
        if !lost_again {
            delete(&w, &mut app, &next, early + RECONCILIATION_MS).await;
            assert_eq!(stands_for(&app).await, (true, true, true));
            continue;
        }
        let third = lose_again(&w, &router, &phone);
        app.refresh_identity().await.unwrap();
        app.follow_provider().await.unwrap();
        assert_eq!(app.cursor().generation, 3);
        assert_eq!(stands_for(&app).await, (true, true, true));
        // The app's upload brought the attempt, which it hasn't seen here.
        third.lock().shared.claims.remove(&CLAIM);
        write(&w, &third, &phone, AGAIN, Wrote::Failed);
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(stands_for(&app).await, (false, true, true));
    }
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
    assert_eq!(lookup, gone_with_its_service(held));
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

/// The service deletes the claim at `at`, in its time, and a read finds it gone.
async fn delete(w: &World, app: &mut App, service: &ScriptedDispatch, at: u64) -> ClaimLookup {
    w.clock.set_ms(at);
    forget(service);
    let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
    assert!(matches!(lookup, ClaimLookup::DeletedAfterFinish(_)));
    lookup
}

/// [`delete`], where the app, whose feed is read until then, reads the claim only if `seen`:
/// closed meanwhile, it finds only the one started again.
async fn delete_if_seen(w: &World, app: &mut App, service: &ScriptedDispatch, at: u64, seen: bool) {
    app.receive(None).await.unwrap();
    if seen {
        delete(w, app, service, at).await;
    } else {
        w.clock.set_ms(at);
        forget(service);
    }
}

/// A third attempt, on a claim started again.
const AGAIN: [u8; 16] = [9; 16];

/// How the app first sees a claim started again.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Via {
    Read,
    /// In its feed.
    Feed,
    /// It starts the claim itself.
    Own,
}

const EVERY_WAY: [Via; 3] = [Via::Read, Via::Feed, Via::Own];

/// The claim started again with `attempt`, left as `wrote`, and seen `via`. Returns its view, as
/// the service shows it.
async fn start_again(
    w: &World,
    app: &mut App,
    service: &ScriptedDispatch,
    phone: &AppKeys,
    via: Via,
    (attempt, wrote, deadline): ([u8; 16], Wrote, Option<u64>),
) -> ClaimView {
    if via == Via::Own {
        let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        let own = evidence.own_deadline;
        let opened = ClaimOp::attempt(CLAIM, 0, attempt, 3600, deadline);
        app.write_claim(opened, vec![], own).await.unwrap();
        let outcome = match wrote {
            Wrote::Done => Some(ClaimOp::done(CLAIM, 1, attempt, Basis::Owner, None).unwrap()),
            Wrote::Failed => Some(ClaimOp::failed(CLAIM, 1, attempt)),
            Wrote::Open | Wrote::Unknown => None,
        };
        if let Some(outcome) = outcome {
            app.write_claim(outcome, vec![], own).await.unwrap();
        }
    } else {
        write_pinned(w, service, phone, attempt, wrote, deadline);
    }
    match via {
        Via::Read => {
            app.read_claim(&CLAIM).await.unwrap().unwrap();
        }
        Via::Feed => {
            app.receive(None).await.unwrap();
        }
        Via::Own => {}
    }
    app.client.claim(&CLAIM).await.unwrap().claim
}

/// The entries the service shows of the claim, with their proofs, to be met later.
async fn entries_of(app: &App) -> Vec<Entry> {
    let entries = app.client.claim(&CLAIM).await.unwrap().entries;
    let read = |item: &ClaimEntryItem| {
        let op = SignedOp::peek(&item.op).unwrap();
        (op, TransitionProof::peek(&item.proof).unwrap())
    };
    entries.iter().map(read).collect()
}

/// An entry with its proof.
type Entry = (SignedOp, TransitionProof);

/// The phone's entry `op` at `service`, with its proof.
fn enter(service: &ScriptedDispatch, phone: &AppKeys, op: ClaimOp) -> Entry {
    let batch = service.app_batch(phone, vec![op.kind()]).unwrap();
    let (status, answer) = service.send_batch(phone.app_id_bytes(), &batch).unwrap();
    assert_eq!(status, 200, "{answer}");
    let proof = serde_json::from_value(answer["proofs"][0].clone()).unwrap();
    let proof = TransitionProof::peek(&proof).unwrap();
    (SignedOp::peek(&batch[0]).unwrap(), proof)
}

/// The phone's attempt, pinning `deadline`, and its `done`.
fn settle(
    service: &ScriptedDispatch,
    phone: &AppKeys,
    attempt: [u8; 16],
    deadline: Option<u64>,
) -> [Entry; 2] {
    let opened = ClaimOp::attempt(CLAIM, 0, attempt, 3600, deadline);
    let done = ClaimOp::done(CLAIM, 1, attempt, Basis::Owner, None).unwrap();
    [opened, done].map(|op| enter(service, phone, op))
}

/// The app meets `entries` only now, as in a page of its feed that was served before.
async fn meet(app: &mut App, entries: &[Entry]) {
    let mut tx = app.tx().unwrap();
    for (op, proof) in entries {
        crate::app::claims::keep_claim_proof(
            &app.records(),
            app.kept_renewal(),
            op,
            proof,
            None,
            &mut tx,
        )
        .await
        .unwrap();
    }
    app.commit(tx).await.unwrap();
}

/// The entry the app keeps of the claim's first step, at the newest generation.
async fn first_entry(app: &App) -> Option<(String, Value)> {
    let first = format!("/{}", crate::app::state::key::num(0));
    let mut rows: Vec<(String, Value)> = app.reader().scan("clent/").await.unwrap();
    rows.retain(|(key, _)| key.ends_with(&first));
    rows.pop()
}

/// What the app keeps of its claims, and where it saw them.
async fn kept_rows(app: &App) -> Vec<(String, Value)> {
    let mut rows = app.reader().scan("claim/").await.unwrap();
    rows.extend(app.reader().scan("clseen/").await.unwrap());
    rows
}

/// A claim seen again after its deletion is a new one, at whatever step, in a read, in the feed
/// or by the app's own entry: its service must hold it by the pin it has now.
#[tokio::test]
async fn test_claim_evidence_started_again_after_its_deletion_is_held_to_its_own_pin() {
    let early = START + 10 * DAY_MS;
    let later = START + 80 * DAY_MS;
    let deleted = early + RECONCILIATION_MS;
    let deletable = later + RECONCILIATION_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        for via in EVERY_WAY {
            // The same attempt written again makes a new claim too.
            for (at, rollback, seen, same) in [
                (deleted + 2 * DAY_MS, true, true, false),
                (deleted + 2 * DAY_MS, true, true, true),
                (deleted + 2 * DAY_MS, true, false, false),
                (deleted + 2 * DAY_MS, true, false, true),
                (deletable - 1, true, true, false),
                (deletable, false, true, false),
            ] {
                let case = format!("{lost:?}, {via:?}, {at}, seen gone: {seen}, same: {same}");
                let (w, mut app, phone, service, first) =
                    seen_since(lost, Wrote::Failed, Some(early)).await;
                delete_if_seen(&w, &mut app, &service, deleted, seen).await;
                w.clock.advance_ms(DAY_MS);
                let attempt = if same { first } else { AGAIN };
                let again = (attempt, Wrote::Open, Some(later));
                let shown = start_again(&w, &mut app, &service, &phone, via, again).await;
                assert_eq!(shown.step, 1, "{case}");
                let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                assert_eq!(held.view == shown, lost != Some(Wrote::Done), "{case}");
                assert_eq!(app.prune_claim_evidence().await.unwrap(), 0, "{case}");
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
}

/// Before that time another claim under the same key takes nothing from what the service must
/// hold, nor from what is in doubt.
#[tokio::test]
async fn test_claim_evidence_started_again_before_its_deletion_time_is_still_held_to_the_first() {
    let early = START + 10 * DAY_MS;
    let later = START + 80 * DAY_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        for via in EVERY_WAY {
            for (wrote, again) in [
                (Wrote::Failed, Wrote::Open),
                (Wrote::Open, Wrote::Open),
                (Wrote::Open, Wrote::Failed),
            ] {
                let case = format!("{lost:?}, {via:?}, {wrote:?}, {again:?}");
                let (w, mut app, phone, service, _) = seen_since(lost, wrote, Some(later)).await;
                app.receive(None).await.unwrap();
                let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                forget(&service);
                w.clock.advance_ms(DAY_MS);
                let again = (AGAIN, again, Some(early));
                start_again(&w, &mut app, &service, &phone, via, again).await;
                let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                assert_eq!(evidence.view, held.view, "{case}");
                w.clock.set_ms(early + RECONCILIATION_MS + DAY_MS);
                forget(&service);
                assert_rollback(&mut app, &case).await;
            }
        }
    }
}

/// Nor is the evidence that a claim is settled taken for that of another one, started too early
/// and settled with an attempt still open, whose entries a read shows.
#[tokio::test]
async fn test_claim_evidence_settled_again_before_its_deletion_time_stays_as_it_is() {
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let (w, mut app, phone, service, _) = seen_since(lost, Wrote::Done, Some(DEADLINE)).await;
        let held = app.claim_evidence(&CLAIM).await.unwrap();
        forget(&service);
        write_pinned(&w, &service, &phone, AGAIN, Wrote::Unknown, None);
        let next = ClaimOp::attempt(CLAIM, 2, [7; 16], 3600, None);
        service.app_op(&phone, next.kind()).unwrap();
        let done = ClaimOp::done(CLAIM, 3, AGAIN, Basis::Evidence, Some([3; 32])).unwrap();
        service.app_op(&phone, done.kind()).unwrap();
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(
            (read.view.status, read.entries.len()),
            (ClaimStatus::Settled, 4)
        );
        assert_eq!(app.claim_evidence(&CLAIM).await.unwrap(), held, "{lost:?}");
    }
}

/// The same claim read again keeps the times it has, though the service could have deleted it as
/// far as the app knows.
#[tokio::test]
async fn test_claim_evidence_read_again_keeps_its_times() {
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let (w, mut app, ..) = seen_since(lost, Wrote::Done, None).await;
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(
            held.keep_until_ms,
            Some(w.clock.now_ms() + MAX_CLAIM_AGE_MS)
        );
        w.clock.advance_ms(10 * DAY_MS);
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        let again = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(again, held, "{lost:?}");
    }
}

/// A claim that an upload brought back at an earlier step, after a read found it gone, is taken by
/// the next read, though its attempt is the same one.
#[tokio::test]
async fn test_claim_evidence_back_from_an_upload_after_its_deletion_is_taken() {
    let early = START + 10 * DAY_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let case = format!("{lost:?}");
        let (w, mut app, phone, service, attempt) =
            seen_since(lost, Wrote::Open, Some(early)).await;
        let claim = service.lock().shared.claims.get(&CLAIM).unwrap().clone();
        let failed = ClaimOp::failed(CLAIM, 1, attempt);
        service.app_op(&phone, failed.kind()).unwrap();
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        delete(&w, &mut app, &service, early + RECONCILIATION_MS).await;
        service.lock().shared.claims.insert(CLAIM, claim);
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(read.view.step, 1);
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(held.view == read.view, lost != Some(Wrote::Done), "{case}");
        // Beside a lost service's view it shows in the pin, told again once it is gone again.
        let own = ObligationDeadline::At(DEADLINE);
        app.set_obligation_deadline(&CLAIM, own).await.unwrap();
        app.take_events();
        forget(&service);
        app.read_claim_with_evidence(&CLAIM).await.unwrap();
        let alert = AppEvent::ClaimPinDiffers { claim_key: CLAIM };
        assert_eq!(app.take_events(), [alert], "{case}");
    }
}

/// Nor do the times of the deleted claim count for the new one: settled, its evidence stays the
/// full time from there, and a proof the app has of it is of that claim.
#[tokio::test]
async fn test_claim_evidence_started_again_after_its_deletion_counts_from_its_own_time() {
    let early = START + 10 * DAY_MS;
    let deleted = early + RECONCILIATION_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        // Compacted at once, a settled claim is shown in the feed as stubs only.
        for via in [Via::Read, Via::Own] {
            for (wrote, seen) in [
                (Wrote::Failed, true),
                (Wrote::Failed, false),
                (Wrote::Done, true),
                (Wrote::Done, false),
            ] {
                let case = format!("{lost:?}, {via:?}, {wrote:?}, seen gone: {seen}");
                let (w, mut app, phone, service, _) =
                    seen_since(lost, Wrote::Failed, Some(early)).await;
                // More steps than the claim started again has.
                let next = ClaimOp::attempt(CLAIM, 2, [7; 16], 3600, Some(early));
                service.app_op(&phone, next.kind()).unwrap();
                let end = match wrote {
                    Wrote::Done => ClaimOp::done(CLAIM, 3, [7; 16], Basis::Owner, None).unwrap(),
                    _ => ClaimOp::failed(CLAIM, 3, [7; 16]),
                };
                service.app_op(&phone, end.kind()).unwrap();
                app.read_claim(&CLAIM).await.unwrap().unwrap();
                delete_if_seen(&w, &mut app, &service, deleted, seen).await;
                w.clock.advance_ms(DAY_MS);
                let again = (AGAIN, Wrote::Done, None);
                let shown = start_again(&w, &mut app, &service, &phone, via, again).await;
                assert_eq!(app.prune_claim_evidence().await.unwrap(), 0, "{case}");
                let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                let until = deleted + DAY_MS + MAX_CLAIM_AGE_MS;
                assert_eq!(held.view, shown, "{case}");
                assert_eq!(held.keep_until_ms, Some(until), "{case}");
                assert_eq!(held.settled_proof.is_some(), via == Via::Own, "{case}");
                if let Some(proof) = held.settled_proof {
                    let proof = TransitionProof::peek(&proof).unwrap();
                    assert_eq!(proof.body().state, shown.to_value(), "{case}");
                }
            }
        }
    }
}

/// A finished claim pinned to "none" and shown without its entries gives no time for its deletion,
/// so another claim under its key is a new one, which counts from its own time. An entry of an
/// earlier one still isn't.
#[tokio::test]
async fn test_claim_evidence_started_again_after_an_entryless_claim_counts_from_its_own_time() {
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        for via in [Via::Read, Via::Own] {
            let case = format!("{lost:?}, {via:?}");
            let (w, mut app, phone, service, _) = seen_since(lost, Wrote::Done, None).await;
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            assert!(held.view.tombstone && held.settled_proof.is_none());
            // One the app doesn't see.
            forget(&service);
            w.clock.advance_ms(DAY_MS);
            let between = settle(&service, &phone, [7; 16], None);
            let again_at = START + 100 * DAY_MS;
            w.clock.set_ms(again_at);
            forget(&service);
            let again = (AGAIN, Wrote::Done, None);
            let shown = start_again(&w, &mut app, &service, &phone, via, again).await;
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            assert_eq!(held.view, shown, "{case}");
            let until = again_at + MAX_CLAIM_AGE_MS;
            assert_eq!(held.keep_until_ms, Some(until), "{case}");

            let before = kept_rows(&app).await;
            meet(&mut app, &between).await;
            assert_eq!(kept_rows(&app).await, before, "{case}");
        }
    }
}

/// An entry from before the deletion, met only after it, doesn't start the claim again.
#[tokio::test]
async fn test_claim_evidence_entry_from_before_a_deletion_changes_nothing() {
    let early = START + 10 * DAY_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        for wrote in [Wrote::Failed, Wrote::Open] {
            let case = format!("{lost:?}, {wrote:?}");
            let (w, mut app, _, service, _) = seen_since(lost, wrote, Some(early)).await;
            let own = ObligationDeadline::At(DEADLINE);
            app.set_obligation_deadline(&CLAIM, own).await.unwrap();
            let entries = entries_of(&app).await;
            let gone = delete(&w, &mut app, &service, early + RECONCILIATION_MS).await;
            let before = kept_rows(&app).await;
            let doubt = app.claim_doubt(&CLAIM).await.unwrap();
            meet(&mut app, &entries[..1]).await;
            assert_eq!(kept_rows(&app).await, before, "{case}");
            assert_eq!(app.claim_doubt(&CLAIM).await.unwrap(), doubt, "{case}");
            let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
            assert_eq!(lookup, gone, "{case}");
            // The early pin is told once, at the deletion.
            let alert = AppEvent::ClaimPinDiffers { claim_key: CLAIM };
            let told = app
                .events
                .pending()
                .iter()
                .filter(|event| **event == alert)
                .count();
            assert_eq!(told, 1, "{case}");
        }
    }
}

/// Nor does one the app meets once it read the claim started again, whatever its step: the new
/// claim's view, its doubt and its entry stay.
#[tokio::test]
async fn test_claim_evidence_entry_of_the_claim_before_leaves_the_new_one() {
    let early = START + 10 * DAY_MS;
    let later = Some(START + 80 * DAY_MS);
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        for seen in [true, false] {
            let case = format!("{lost:?}, seen gone: {seen}");
            let (w, mut app, phone, service, _) =
                seen_since(lost, Wrote::Failed, Some(early)).await;
            let entries = entries_of(&app).await;
            assert_eq!(entries.len(), 2);
            delete_if_seen(&w, &mut app, &service, early + RECONCILIATION_MS, seen).await;
            let again = (AGAIN, Wrote::Open, later);
            start_again(&w, &mut app, &service, &phone, Via::Read, again).await;
            let before = kept_rows(&app).await;
            let doubt = app.claim_doubt(&CLAIM).await.unwrap();
            let opened = first_entry(&app).await;
            assert!(opened.is_some());
            meet(&mut app, &entries).await;
            assert_eq!(first_entry(&app).await, opened, "{case}");
            assert_eq!(kept_rows(&app).await, before, "{case}");
            assert_eq!(app.claim_doubt(&CLAIM).await.unwrap(), doubt, "{case}");
            forget(&service);
            assert_rollback(&mut app, &case).await;
        }
    }
}

/// Nor does an entry of the held claim met out of order: its later view stays, and the later of
/// two proofs that show it settled.
#[tokio::test]
async fn test_claim_evidence_entry_out_of_order_changes_nothing() {
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let case = format!("{lost:?}");
        let (_, mut app, phone, service, first) =
            seen_since(lost, Wrote::Failed, Some(DEADLINE)).await;
        let mut entries = entries_of(&app).await;
        let evidence = Some([3; 32]);
        for (op, settled) in [
            (
                ClaimOp::attempt(CLAIM, 2, AGAIN, 3600, Some(DEADLINE)),
                false,
            ),
            (
                ClaimOp::done(CLAIM, 3, first, Basis::Evidence, evidence).unwrap(),
                true,
            ),
            // Finishes the claim, SETTLED before.
            (ClaimOp::failed(CLAIM, 4, AGAIN), true),
        ] {
            let entry = enter(&service, &phone, op);
            meet(&mut app, std::slice::from_ref(&entry)).await;
            let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
            if settled {
                assert_eq!(
                    held.settled_proof.as_ref(),
                    Some(entry.1.signed()),
                    "{case}"
                );
                assert_eq!(held.view.to_value(), entry.1.body().state, "{case}");
            }
            let before = kept_rows(&app).await;
            meet(&mut app, &entries).await;
            assert_eq!(kept_rows(&app).await, before, "{case}, {op:?}");
            entries.push(entry);
        }
    }
}

/// An entry that shows a claim before the held one settled proves the obligation done, whatever
/// its step: it is kept over a claim started again that isn't settled. Beside the SETTLED view of
/// a lost service it says nothing new, and the service still holds the newer claim.
#[tokio::test]
async fn test_claim_evidence_late_entry_of_a_settled_claim_settles_a_newer_one() {
    let early = START + 10 * DAY_MS;
    let deleted = early + RECONCILIATION_MS;
    for lost in [None, Some(Wrote::Failed), Some(Wrote::Done)] {
        let case = format!("{lost:?}");
        let (w, mut app, phone, service, _) = seen_since(lost, Wrote::Failed, Some(early)).await;
        w.clock.set_ms(deleted);
        forget(&service);
        // One the app doesn't see, deleted in its time too.
        let between = settle(&service, &phone, [7; 16], Some(deleted + DAY_MS));
        w.clock.set_ms(deleted + DAY_MS + RECONCILIATION_MS);
        forget(&service);
        let later = Some(START + 100 * DAY_MS);
        write_pinned(&w, &service, &phone, AGAIN, Wrote::Failed, later);
        let next = ClaimOp::attempt(CLAIM, 2, ANOTHER, 3600, later);
        service.app_op(&phone, next.kind()).unwrap();
        app.read_claim(&CLAIM).await.unwrap().unwrap();
        let before = kept_rows(&app).await;
        meet(&mut app, &between[..1]).await;
        assert_eq!(kept_rows(&app).await, before, "{case}");

        meet(&mut app, &between[1..]).await;
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(held.view.status, ClaimStatus::Settled, "{case}");
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt, ClaimDoubt::default(), "{case}");
        if lost == Some(Wrote::Done) {
            assert_eq!(kept_rows(&app).await, before, "{case}");
            forget(&service);
            assert_rollback(&mut app, &case).await;
        } else {
            assert_eq!(held.settled_proof.as_ref(), Some(between[1].1.signed()));
            assert_eq!(held.view.to_value(), between[1].1.body().state, "{case}");
        }
    }
}

/// An attempt has one opening time at a service, wherever the app meets it: in the proof of an
/// entry, in a read, once an upload added another, and after a move. So a later view of the
/// claim is always taken.
#[tokio::test]
async fn test_claim_evidence_attempt_keeps_its_opening_time() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    let first_opened = app.client.claim(&CLAIM).await.unwrap().claim.attempts[0].opened_at;
    // The phone's certificate, for the upload.
    app.receive(None).await.unwrap();
    w.clock.advance_ms(DAY_MS);
    let next = lose(&w, &router, &phone);
    next.fail_next(Fault::Error {
        path: "recovery/upload".into(),
        code: ErrorCode::Unavailable,
        current: json!({}),
    });
    let opened = ClaimOp::attempt(CLAIM, 0, ANOTHER, 3600, Some(DEADLINE));
    let opened = enter(&next, &phone, opened);
    let another_opened = opened.1.envelope().server_time;
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap_err();
    meet(&mut app, &[opened]).await;

    let failed = ClaimOp::failed(CLAIM, 2, ANOTHER);
    for step in ["read", "uploaded", "failed", "moved"] {
        w.clock.advance_ms(DAY_MS);
        match step {
            "uploaded" => follow(&mut app).await,
            "failed" => {
                let entry = enter(&next, &phone, failed);
                meet(&mut app, std::slice::from_ref(&entry)).await;
                let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                assert_eq!(held.view.to_value(), entry.1.body().state);
            }
            "moved" => {
                let third = next.import_into_at([9; 32], THIRD);
                router.add(THIRD, &third);
                let inbox = Inbox::new(THIRD, third.service_key());
                publish_at(&w, &third, inbox, 3, Some(1));
                follow(&mut app).await;
                assert_eq!(app.cursor().generation, 3);
            }
            _ => {}
        }
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(held.view, read.view, "{step}");
        let of = |id| held.view.attempt(id).map(|a| a.opened_at);
        assert_eq!(of(&ANOTHER), Some(another_opened), "{step}");
        let uploaded = (step != "read").then_some(first_opened);
        assert_eq!(of(&ATTEMPT), uploaded, "{step}");
    }
}

/// Settled evidence of a claim its service deleted keeps its bound too, beside that of the claim
/// started again and settled, in a read or by the app's own entries: for good at an early pin.
#[tokio::test]
async fn test_claim_evidence_settled_again_after_its_deletion_is_kept_for_good() {
    let early = START + 10 * DAY_MS;
    for (own, seen) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("own: {own}, seen gone: {seen}");
        let (w, mut app, phone, service, _) = seen_since(None, Wrote::Done, Some(early)).await;
        let none = ObligationDeadline::NoDeadline;
        app.set_obligation_deadline(&CLAIM, none).await.unwrap();
        delete_if_seen(&w, &mut app, &service, early + RECONCILIATION_MS, seen).await;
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
        assert!(held.view.attempt(&AGAIN).is_some(), "{case}");
        assert_eq!(held.keep_until_ms, None, "{case}");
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
        for via in EVERY_WAY {
            for (wrote, by_another, again, seen) in [
                (Wrote::Open, false, Wrote::Failed, true),
                (Wrote::Open, false, Wrote::Failed, false),
                (Wrote::Unknown, false, Wrote::Failed, true),
                (Wrote::Unknown, false, Wrote::Open, true),
                (Wrote::Open, true, Wrote::Failed, true),
                (Wrote::Open, true, Wrote::Open, false),
            ] {
                let case = format!(
                    "{lost:?}, {via:?}, {wrote:?}, by another: {by_another}, {again:?}, \
                     seen gone: {seen}"
                );
                let (w, mut app, phone, service, attempt) =
                    seen_since(lost, wrote, Some(early)).await;
                let mut expected = ClaimDoubt::default();
                if by_another {
                    // After the feed: the script leaves the claim's step as it is.
                    app.receive(None).await.unwrap();
                    service.fail_attempt(CLAIM, attempt, app.app_id());
                    app.read_claim(&CLAIM).await.unwrap().unwrap();
                    expected.next_possibly_duplicate = true;
                } else if wrote == Wrote::Open {
                    expected.orphaned = vec![attempt];
                } else {
                    expected.unknown = vec![attempt];
                }
                delete_if_seen(&w, &mut app, &service, early + RECONCILIATION_MS, seen).await;
                let anew = (AGAIN, again, later);
                let shown = start_again(&w, &mut app, &service, &phone, via, anew).await;
                let held = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
                assert_eq!(
                    (held.view, held.keep_until_ms),
                    (shown.clone(), None),
                    "{case}"
                );
                let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
                assert_eq!(doubt, expected, "{case}");

                let evidence = Some([3; 32]);
                let done = ClaimOp::done(CLAIM, shown.step, AGAIN, Basis::Evidence, evidence);
                service.app_op(&phone, done.unwrap().kind()).unwrap();
                app.read_claim(&CLAIM).await.unwrap().unwrap();
                let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
                assert_eq!(doubt, ClaimDoubt::default(), "{case}");
            }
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
/// after another loss.
#[tokio::test]
async fn test_claim_evidence_of_a_lost_service_is_uploaded_after_a_claim_started_anew() {
    let (w, router, mut app, phone) = seen(Wrote::Open).await;
    // The phone's certificate, for the upload.
    app.receive(None).await.unwrap();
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
        let case = format!("after another loss: {again}");
        assert_eq!(attempts, [ATTEMPT, ANOTHER], "{case}");
        assert!(read.view.divergent, "{case}");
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
        crate::app::claims::keep_claim_proof(
            &app.records(),
            app.kept_renewal(),
            &op,
            &proof,
            deadline,
            &mut tx,
        )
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

#[tokio::test]
async fn test_claim_404_absent_and_unreadable_view_preserve_base_lookup_behavior() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::error::StoreError;
    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, StateStore, StoreHandle, StoreOwner, WriteBatch,
    };

    struct CountKeyGetsStore {
        inner: Arc<dyn StateStore>,
        target: Vec<u8>,
        hits: Arc<AtomicUsize>,
    }

    impl StateStore for CountKeyGetsStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            if key == self.target.as_slice() {
                self.hits.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.get(ns, key)
        }
        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<KeyValue>, StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }
        fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
            self.inner.commit(batch)
        }
        fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
            self.inner.acquire(ns, owner)
        }
        fn commit_if(
            &self,
            ns: &str,
            owner: StoreOwner,
            batch: WriteBatch,
        ) -> Result<CommitOutcome, StoreError> {
            self.inner.commit_if(ns, owner, batch)
        }
    }

    // Part 1: 404 on an absent claim reads `claim/<key>` exactly once (no duplicate lookup),
    // clears any `clread/<key>` mark, and returns `ClaimLookup::Absent`.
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
    let ns = client_namespace(&app.app_id());
    let claim_k = format!("claim/{}", pubky_dispatch_core::enc::b64(&CLAIM));
    let reread_k = format!("clread/{}", pubky_dispatch_core::enc::b64(&CLAIM));
    let mut seed = WriteBatch::new();
    seed.put(&ns, reread_k.as_bytes(), serde_json::to_vec(&1u64).unwrap())
        .unwrap();
    w.store.commit(seed).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let counting = Arc::new(CountKeyGetsStore {
        inner: Arc::clone(&w.store) as Arc<dyn StateStore>,
        target: claim_k.as_bytes().to_vec(),
        hits: Arc::clone(&hits),
    });
    app.set_store(StoreHandle::inline(counting as Arc<dyn StateStore>));

    let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
    assert_eq!(lookup, ClaimLookup::Absent);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "absent claim 404 must not re-read claim/<key>"
    );
    assert!(w.store.get(&ns, reread_k.as_bytes()).unwrap().is_none());

    // Part 2: preserve base `check_missing_claim` semantics when a stored view cannot be
    // parsed (both normal and after provider loss): returns `ClaimLookup::Absent` in a single
    // read without re-reading `claim/<key>`.
    for after_loss in [false, true] {
        let (w2, router2, mut app2, phone2) = seen(Wrote::Done).await;
        if after_loss {
            let next = lose(&w2, &router2, &phone2);
            follow(&mut app2).await;
            write(&w2, &next, &phone2, ANOTHER, Wrote::Open);
            app2.read_claim(&CLAIM).await.unwrap().unwrap();
            forget(&next);
        } else {
            forget(&w2.dispatch);
        }
        let ns2 = client_namespace(&app2.app_id());
        let raw = w2.store.get(&ns2, claim_k.as_bytes()).unwrap().unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let data = json
            .get_mut("d")
            .and_then(serde_json::Value::as_object_mut)
            .expect("schema envelope data object");
        assert!(data.contains_key("view"), "stored claim must hold view");
        data.insert("view".into(), serde_json::json!({ "corrupt": true }));
        let mut corrupt = WriteBatch::new();
        corrupt
            .put(&ns2, claim_k.as_bytes(), serde_json::to_vec(&json).unwrap())
            .unwrap();
        w2.store.commit(corrupt).unwrap();
        if after_loss {
            let seen_k = format!("clseen/{}", pubky_dispatch_core::enc::b64(&CLAIM));
            let seen_raw = w2
                .store
                .get(&ns2, seen_k.as_bytes())
                .unwrap()
                .expect("clseen/<key> after provider loss");
            let mut seen_json: serde_json::Value = serde_json::from_slice(&seen_raw).unwrap();
            let beside = seen_json
                .get_mut("d")
                .and_then(|d| d.get_mut("beside"))
                .and_then(serde_json::Value::as_object_mut)
                .expect("beside view after post-loss read");
            assert!(
                beside.contains_key("view"),
                "stored beside entry must hold view"
            );
            beside.insert("view".into(), serde_json::json!({ "corrupt": true }));
            let mut seen_corrupt = WriteBatch::new();
            seen_corrupt
                .put(
                    &ns2,
                    seen_k.as_bytes(),
                    serde_json::to_vec(&seen_json).unwrap(),
                )
                .unwrap();
            w2.store.commit(seen_corrupt).unwrap();
        }
        let hits2 = Arc::new(AtomicUsize::new(0));
        let counting2 = Arc::new(CountKeyGetsStore {
            inner: Arc::clone(&w2.store) as Arc<dyn StateStore>,
            target: claim_k.as_bytes().to_vec(),
            hits: Arc::clone(&hits2),
        });
        app2.set_store(StoreHandle::inline(counting2 as Arc<dyn StateStore>));
        let lookup2 = app2.read_claim_with_evidence(&CLAIM).await.unwrap();
        assert_eq!(lookup2, ClaimLookup::Absent, "after_loss={after_loss}");
        assert_eq!(
            hits2.load(Ordering::SeqCst),
            1,
            "unreadable view must not re-read claim/<key> (after_loss={after_loss})"
        );
    }
}
