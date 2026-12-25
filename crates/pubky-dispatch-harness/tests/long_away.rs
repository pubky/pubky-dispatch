//! An app closed for longer than the service keeps a claim it saw with an attempt open
//! (Dispatch spec 6.3, Dispatch wire 6.8).
// Helpers of tests fail the test on any error.
#![allow(clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;

use pubky_dispatch_client::app::{
    App, AppConfig, ClaimLookup, ClaimOp, ObligationDeadline, OpBatch,
};
use pubky_dispatch_client::clock::TestClock;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::TestIdentity;
use pubky_dispatch_core::claims::{Basis, ClaimStatus};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::DAY_MS;
use pubky_dispatch_harness::parties::{Asking, notes_protocol};
use pubky_dispatch_harness::{Backend, World};
use pubky_dispatch_signer::Signer;

const ORIGIN: &str = "https://dispatch.example";
const CLAIM: [u8; 32] = [0x5a; 32];
const FIRST: [u8; 16] = [1; 16];
const SECOND: [u8; 16] = [2; 16];
const STEP_MS: u64 = 61_250;
const HOUR_MS: u64 = 3_600_000;
const TEN_MINUTES_MS: i64 = 600_000;

async fn join(
    world: &World,
    signer: &mut Signer,
    who: &TestIdentity,
    name: &str,
) -> (App, Arc<MemoryStore>) {
    let asking = Asking::new(world.app_keys(who, name).unwrap()).unwrap();
    let checked = signer
        .review(asking.request.signed(), &asking.auth)
        .unwrap();
    let approved = Box::pin(signer.approve(checked)).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut app = Box::pin(App::join(
        world.app_env(store.clone()),
        notes_protocol(),
        AppConfig::default(),
        asking.join_request(who.public(), &approved).unwrap(),
    ))
    .await
    .unwrap();
    Box::pin(app.receive_and_look_up(None)).await.unwrap();
    (app, store)
}

/// What is written of the claim, by whom, and how long the wallet is closed.
#[derive(Default)]
struct Away {
    /// Written by the wallet itself before it closes.
    own: Vec<ClaimOp>,
    /// Written by the phone before the wallet closes, which reads it.
    seen: Vec<ClaimOp>,
    /// Written by the phone while the wallet is closed, after `resolved_after_days`.
    missed: Vec<ClaimOp>,
    resolved_after_days: u64,
    days: u64,
    /// How far the wallet's clock is off once it opens again.
    clock_off_ms: i64,
    /// The wallet reads the claim before its feed once it opens again.
    claim_first: bool,
}

/// The wallet opens again, reads its feed and the claim, with no alarm: what the read finds.
async fn opened_again(world: &World, away: Away) -> ClaimLookup {
    let alice = world.identity("alice").unwrap();
    world.add_dispatch(ORIGIN, &[&alice]).await.unwrap();
    let mut signer = Box::pin(Signer::create(
        world
            .signer_env(&alice, Arc::new(MemoryStore::new()))
            .unwrap(),
        world.keyring(&alice).unwrap(),
        ORIGIN,
    ))
    .await
    .unwrap();
    Box::pin(signer.resume()).await.unwrap();
    let (mut wallet, store) = Box::pin(join(world, &mut signer, &alice, "wallet")).await;
    let (mut phone, _) = Box::pin(join(world, &mut signer, &alice, "phone")).await;

    for (app, entries) in [(&mut wallet, away.own), (&mut phone, away.seen)] {
        for entry in entries {
            Box::pin(app.write_claim(entry, Vec::new(), ObligationDeadline::NotKnown))
                .await
                .unwrap();
            world.advance_ms(STEP_MS);
        }
    }
    Box::pin(wallet.receive(None)).await.unwrap();
    let seen = Box::pin(wallet.read_claim(&CLAIM)).await.unwrap().unwrap();
    assert!(seen.view.attempts.iter().any(|a| a.outcome.unresolved()));
    Box::pin(wallet.flush_cursor()).await.unwrap();
    let id = wallet.app_id();
    drop(wallet);

    // The phone and the signer go on meanwhile, and the certificates are renewed.
    let mut missed = Some(away.missed);
    for day in 1..=away.days {
        world.advance_ms(DAY_MS);
        if day > away.resolved_after_days {
            for entry in missed.take().into_iter().flatten() {
                Box::pin(phone.write_claim(entry, Vec::new(), ObligationDeadline::NotKnown))
                    .await
                    .unwrap();
            }
        }
        if day % 20 == 0 {
            Box::pin(signer.run_due()).await.unwrap();
            Box::pin(phone.receive(None)).await.unwrap();
        }
    }

    let mut env = world.app_env(store);
    env.clock = Arc::new(TestClock::new(
        world.now_ms().saturating_add_signed(away.clock_off_ms),
    ));
    let mut wallet = Box::pin(App::load(env, notes_protocol(), AppConfig::default(), id))
        .await
        .unwrap();
    let before_the_feed = if away.claim_first {
        let read = Box::pin(wallet.read_claim_with_evidence(&CLAIM)).await;
        Some(read.unwrap())
    } else {
        None
    };
    // The read of the feed reads the claim again itself (Dispatch wire 7.5).
    Box::pin(wallet.receive(None)).await.unwrap();
    let read = Box::pin(wallet.read_claim_with_evidence(&CLAIM))
        .await
        .unwrap();
    assert!(before_the_feed.is_none_or(|before| before == read));
    assert_eq!(wallet.alarm(), None);
    // It never learned the outcome, so it attempts nothing by itself.
    assert!(
        wallet
            .claim_doubt(&CLAIM)
            .await
            .unwrap()
            .unwrap()
            .doubtful()
    );
    read
}

fn attempt(step: u64, id: [u8; 16], deadline: Option<u64>) -> ClaimOp {
    ClaimOp::attempt(CLAIM, step, id, 60, deadline)
}

fn evidence(step: u64) -> ClaimOp {
    ClaimOp::done(CLAIM, step, FIRST, Basis::Evidence, Some([7; 32])).unwrap()
}

/// Run `away`, given the deadline of an hour from now, on a service of its own. `None`
/// without a test database.
async fn run(away: impl FnOnce(u64) -> Away) -> Option<ClaimLookup> {
    let world = World::start(Backend::Service).unwrap()?;
    let away = away(world.now_ms() + HOUR_MS);
    let read = Box::pin(opened_again(&world, away)).await;
    world.close().await.unwrap();
    Some(read)
}

/// The claim is gone, and the wallet still holds the view it closed with.
fn deleted_as(read: Option<ClaimLookup>, status: ClaimStatus) {
    match read {
        Some(ClaimLookup::DeletedAfterFinish(kept)) => assert_eq!(kept.view.status, status),
        None => {}
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn test_long_away_own_attempt_settled_and_deleted_raises_no_alarm() {
    let read = run(|deadline| Away {
        own: vec![attempt(0, FIRST, Some(deadline))],
        missed: vec![evidence(1)],
        days: 31,
        clock_off_ms: TEN_MINUTES_MS,
        ..Away::default()
    })
    .await;
    deleted_as(read, ClaimStatus::Attempting);
}

#[tokio::test]
async fn test_long_away_attempt_settled_past_its_window_raises_no_alarm() {
    // The outcome comes once the deadline's window has passed, and the claim goes at once.
    let read = run(|deadline| Away {
        seen: vec![attempt(0, FIRST, Some(deadline))],
        missed: vec![ClaimOp::done(CLAIM, 1, FIRST, Basis::Owner, None).unwrap()],
        resolved_after_days: 45,
        days: 61,
        clock_off_ms: -TEN_MINUTES_MS,
        ..Away::default()
    })
    .await;
    deleted_as(read, ClaimStatus::Attempting);
}

#[tokio::test]
async fn test_long_away_settled_claim_with_an_open_attempt_raises_no_alarm() {
    let read = run(|deadline| Away {
        seen: vec![
            attempt(0, FIRST, Some(deadline)),
            ClaimOp::failed(CLAIM, 1, FIRST),
            attempt(2, SECOND, Some(deadline)),
            evidence(3),
        ],
        missed: vec![ClaimOp::failed(CLAIM, 4, SECOND)],
        days: 31,
        ..Away::default()
    })
    .await;
    deleted_as(read, ClaimStatus::Settled);
}

#[tokio::test]
async fn test_long_away_unknown_attempt_raises_no_alarm() {
    let read = run(|deadline| Away {
        seen: vec![
            attempt(0, FIRST, Some(deadline)),
            ClaimOp::unknown(CLAIM, 1, FIRST),
        ],
        missed: vec![evidence(2)],
        days: 31,
        ..Away::default()
    })
    .await;
    deleted_as(read, ClaimStatus::Free);
}

#[tokio::test]
async fn test_long_away_claim_read_before_the_feed_raises_no_alarm() {
    // Only the answer that shows the claim gone tells the wallet how late it is.
    let read = run(|deadline| Away {
        seen: vec![attempt(0, FIRST, Some(deadline))],
        missed: vec![evidence(1)],
        days: 31,
        clock_off_ms: -TEN_MINUTES_MS,
        claim_first: true,
        ..Away::default()
    })
    .await;
    deleted_as(read, ClaimStatus::Attempting);
}

#[tokio::test]
async fn test_long_away_claim_without_a_deadline_raises_no_alarm() {
    let read = run(|_| Away {
        seen: vec![attempt(0, FIRST, None)],
        missed: vec![ClaimOp::done(CLAIM, 1, FIRST, Basis::Owner, None).unwrap()],
        days: 402,
        ..Away::default()
    })
    .await;
    deleted_as(read, ClaimStatus::Attempting);
}

#[tokio::test]
async fn test_long_away_unresolved_claim_is_still_there() {
    // Age alone never deletes it, so the wallet finds its attempt.
    let read = run(|deadline| Away {
        own: vec![attempt(0, FIRST, Some(deadline))],
        days: 61,
        ..Away::default()
    })
    .await;
    match read {
        Some(ClaimLookup::Found { read, .. }) => {
            assert_eq!(read.view.status, ClaimStatus::Attempting);
        }
        None => {}
        other => panic!("{other:?}"),
    }
}

/// The chain items a service with the default settings lets go of at once.
const CHECKPOINT_BEHIND: u64 = 1_000;

/// alice's phone denies pubkys, eight a batch, until the newest chain item is `through`.
async fn write_through(world: &World, phone: &mut App, through: u64) {
    // The first batch, of one, tells where the chain stands.
    let (mut head, mut count) = (0, 1);
    while head < through {
        let batch = (0..count).fold(OpBatch::new(), |batch, n| {
            let mut pubky = [0xd0; 32];
            pubky[..8].copy_from_slice(&(head + n).to_be_bytes());
            batch.op(OpKind::DenyPut { pubky })
        });
        head = Box::pin(phone.submit_batch(batch)).await.unwrap().head.seq;
        count = through.saturating_sub(head).min(8);
        world.advance_ms(2_000);
    }
    assert_eq!(head, through);
}

/// An account whose newest chain item is the last a checkpoint waits for, and quiet since.
/// 29 days on the wallet reads the claims, whose answer names that item, and closes before
/// its feed. Two days later the phone writes once more, and the service lets go of every
/// older item by its rule. The wallet goes on past the gap, with no alarm.
async fn quiet_account(backend: Backend) {
    let Some(world) = World::start(backend).unwrap() else {
        return;
    };
    let alice = world.identity("alice").unwrap();
    world.add_dispatch(ORIGIN, &[&alice]).await.unwrap();
    let mut signer = Box::pin(Signer::create(
        world
            .signer_env(&alice, Arc::new(MemoryStore::new()))
            .unwrap(),
        world.keyring(&alice).unwrap(),
        ORIGIN,
    ))
    .await
    .unwrap();
    Box::pin(signer.resume()).await.unwrap();
    let (mut wallet, store) = Box::pin(join(&world, &mut signer, &alice, "wallet")).await;
    let (mut phone, _) = Box::pin(join(&world, &mut signer, &alice, "phone")).await;
    Box::pin(wallet.receive(None)).await.unwrap();
    Box::pin(wallet.flush_cursor()).await.unwrap();
    let id = wallet.app_id();
    drop(wallet);
    Box::pin(write_through(&world, &mut phone, CHECKPOINT_BEHIND)).await;

    world.advance_ms(29 * DAY_MS);
    let load = || {
        App::load(
            world.app_env(store.clone()),
            notes_protocol(),
            AppConfig::default(),
            id,
        )
    };
    let mut wallet = Box::pin(load()).await.unwrap();
    Box::pin(wallet.read_claims(&[CLAIM])).await.unwrap();
    drop(wallet);

    world.advance_ms(2 * DAY_MS);
    Box::pin(phone.deny(&[0xee; 32])).await.unwrap();
    let mut wallet = Box::pin(load()).await.unwrap();
    Box::pin(wallet.receive(None)).await.unwrap();
    assert_eq!(wallet.alarm(), None);
    assert!(wallet.chain_gap(), "nothing dropped");
    world.close().await.unwrap();
}

#[tokio::test]
async fn test_long_away_quiet_account_raises_no_alarm_at_service() {
    Box::pin(quiet_account(Backend::Service)).await;
}

#[tokio::test]
async fn test_long_away_quiet_account_raises_no_alarm_at_scripted_dispatch() {
    Box::pin(quiet_account(Backend::Scripted)).await;
}
