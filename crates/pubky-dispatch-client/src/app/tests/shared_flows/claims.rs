//! Claims: attempts, outcomes, tombstones, missing claims and repeated entries.

use pubky_dispatch_core::claims::{Basis, ClaimStatus, ClaimView, RECONCILIATION_MS};

use super::*;
use crate::app::claim_conflict;

// -------------------------------------------------------------------------------------
// Claims

#[tokio::test]
async fn test_claims_attempt_then_done_keeps_the_settled_proof() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    let written = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    assert_eq!(written.view.status, ClaimStatus::Attempting);
    assert_eq!(written.view.owner, Some(app.app_id()));
    let condition = app.claim_condition(&CLAIM).await.unwrap();
    let done = app
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![condition],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    assert_eq!(done.view.status, ClaimStatus::Settled);
    let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.settled_proof.as_ref(), Some(done.proof.signed()));
    assert_eq!(evidence.keep_until_ms, Some(deadline + RECONCILIATION_MS));
    // A second attempt on a settled claim is refused, with the claim.
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 2, [7; 16], 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    assert_eq!(claim_conflict(&error).unwrap().status, ClaimStatus::Settled);
}

async fn settled(s: &Setup) -> (App, u64) {
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline)),
        vec![],
        ObligationDeadline::At(deadline),
    )
    .await
    .unwrap();
    app.write_claim(
        ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
        vec![],
        ObligationDeadline::At(deadline),
    )
    .await
    .unwrap();
    (app, deadline)
}

#[tokio::test]
async fn test_claims_and_records_hand_over_their_evidence() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    put_items(&mut app, &s.target("n1"), &["a"]).await;
    let evidence = app.shared_evidence().await.unwrap();
    // The record write and the two claim entries, each with its certificate and proof, and
    // the SETTLED proof.
    assert_eq!(evidence.ops.len(), 3);
    assert!(
        evidence
            .ops
            .iter()
            .all(|op| op.proof.is_some() && op.cert == *app.cert().signed())
    );
    assert_eq!(evidence.proofs.len(), 1);
    // Once the window ends, the claim's evidence goes, and only the record's stays.
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    app.prune_claim_evidence().await.unwrap();
    let evidence = app.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert!(evidence.proofs.is_empty());
}

/// The evidence of one record or claim is what the whole collection holds of it, and none of
/// another's.
#[tokio::test]
async fn test_shared_evidence_of_one_record_or_claim_is_read_by_its_key() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    let other = [8; 32];
    app.write_claim(
        ClaimOp::attempt(other, 0, [9; 16], 3600, Some(deadline)),
        vec![],
        ObligationDeadline::At(deadline),
    )
    .await
    .unwrap();
    for name in ["n1", "n2"] {
        app.put_record(&s.target(name), &value(&[name]), vec![])
            .await
            .unwrap();
    }
    let all = app.shared_evidence().await.unwrap().ops;
    let mut by_key = Vec::new();
    for name in ["n1", "n2"] {
        let key = app.record_key(&s.target(name)).unwrap();
        let op = app.kept_record_op(&key).await.unwrap().unwrap();
        let body = SignedOp::peek(&op.op).unwrap();
        assert!(matches!(&body.body().kind, OpKind::RecordPut(put) if put.key == key));
        by_key.push(op);
    }
    let settled = app.kept_claim_ops(&CLAIM).await.unwrap();
    let open = app.kept_claim_ops(&other).await.unwrap();
    assert_eq!((settled.len(), open.len()), (2, 1));
    for (claim, ops) in [(CLAIM, &settled), (other, &open)] {
        assert!(ops.iter().all(|op| {
            let body = SignedOp::peek(&op.op).unwrap();
            matches!(&body.body().kind, OpKind::Claim(c) if c.claim_key == claim)
        }));
    }
    by_key.extend(settled);
    by_key.extend(open);
    assert_eq!(by_key.len(), all.len());
    assert!(by_key.iter().all(|op| all.contains(op)));
    // Nothing for a record or claim the app holds nothing of.
    let none = app.record_key(&s.target("n3")).unwrap();
    assert!(app.kept_record_op(&none).await.unwrap().is_none());
    assert!(app.kept_claim_ops(&[7; 32]).await.unwrap().is_empty());
}

#[tokio::test]
async fn test_shared_evidence_goes_into_the_uploads() {
    let s = Setup::new();
    let (mut app, _) = settled(&s).await;
    put_items(&mut app, &s.target("n1"), &["a"]).await;
    // A move's or a loss's uploads carry the shared state's proofs with the evidence kept
    // on its own (Dispatch spec 12.5 step 3, 12.6 step 3).
    let shared = app.shared_evidence().await.unwrap();
    let proofs = app.kept_proofs(None).await.unwrap();
    for proof in shared
        .proofs
        .iter()
        .chain(shared.ops.iter().filter_map(|op| op.proof.as_ref()))
    {
        assert!(proofs.contains(proof));
    }
    // Each proof once: the SETTLED proof is the `done` entry's own.
    for (i, proof) in proofs.iter().enumerate() {
        assert!(!proofs[i + 1..].contains(proof), "a proof twice");
    }
    assert_eq!(proofs.len(), 3);
}

#[tokio::test]
async fn test_claims_tombstone_kept_until_its_window_ends() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    // Inside the window: the Dispatch shows the tombstone, and the evidence stays.
    s.w.clock.set_ms(deadline + 10 * DAY_MS);
    let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.tombstone);
    assert!(read.entries.is_empty());
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 0);
    assert!(app.claim_evidence(&CLAIM).await.unwrap().is_some());
    // Past it: the Dispatch deleted it honestly, and the evidence goes.
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    assert!(app.alarm().is_none());
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 1);
    assert!(app.claim_evidence(&CLAIM).await.unwrap().is_none());
}

#[tokio::test]
async fn test_claims_deleted_after_finish_returns_kept_evidence_until_retention_bound() {
    // After a claim's deletion time at the service, `read_claim_with_evidence` returns
    // `ClaimLookup::DeletedAfterFinish` carrying the kept evidence rather than `Absent`,
    // and keeps that evidence until its own retention bound (Dispatch spec 6.3, 10.2;
    // Dispatch wire 6.8).
    use crate::app::ClaimLookup;
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    // An own deadline later than the pinned deadline keeps the evidence past the service's
    // deletion time until `own_deadline + RECONCILIATION_MS`.
    let own_deadline = deadline + 60 * DAY_MS;
    app.set_obligation_deadline(&CLAIM, ObligationDeadline::At(own_deadline))
        .await
        .unwrap();

    // A claim that never existed returns `ClaimLookup::Absent`.
    assert_eq!(
        app.read_claim_with_evidence(&[99; 32]).await.unwrap(),
        ClaimLookup::Absent
    );

    // Past the service's deletion time (`deadline + RECONCILIATION_MS`), the Dispatch
    // answers 404, while this app still keeps evidence until `own_deadline + RECONCILIATION_MS`.
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
    let ClaimLookup::DeletedAfterFinish(evidence) = lookup else {
        panic!("expected DeletedAfterFinish carrying kept evidence, got {lookup:?}");
    };
    assert_eq!(evidence.view.status, ClaimStatus::Settled);
    assert!(evidence.settled_proof.is_some());
    assert_eq!(evidence.own_deadline, ObligationDeadline::At(own_deadline));
    assert_eq!(
        evidence.keep_until_ms,
        Some(own_deadline + RECONCILIATION_MS)
    );
    assert!(app.alarm().is_none());

    // Pruning before our own retention bound keeps the evidence intact.
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 0);
    assert!(matches!(
        app.read_claim_with_evidence(&CLAIM).await.unwrap(),
        ClaimLookup::DeletedAfterFinish(_)
    ));

    // Once our own retention bound passes and evidence is pruned, the claim reads as Absent.
    s.w.clock.set_ms(own_deadline + RECONCILIATION_MS + HOUR);
    // Refresh verified service time so pruning observes the new horizon.
    let _ = app.read_claim_with_evidence(&[99; 32]).await.unwrap();
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 1);
    assert_eq!(
        app.read_claim_with_evidence(&CLAIM).await.unwrap(),
        ClaimLookup::Absent
    );
}

#[tokio::test]
async fn test_claims_reader_of_pin_to_none_tombstone_gets_no_alarm_on_honest_404() {
    // A second app that only ever saw a SETTLED tombstone pinned to "none" has no entry
    // timestamps (`last_entry_ms == None`): an honest `404` 400+ days later must not raise
    // `Alarm::Rollback`, and the kept evidence has a finite retention bound so it prunes
    // cleanly (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    use crate::app::ClaimLookup;
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;

    // Writer opens an attempt pinned to "none" and settles it into a tombstone.
    writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    writer
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();

    // Reader never saw any entry: reading the SETTLED tombstone leaves `last_entry_ms == None`
    // while giving a finite retention bound from the observation time.
    let observed_at = START + DAY_MS;
    s.w.clock.set_ms(observed_at);
    let read = reader.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.tombstone);
    assert!(read.entries.is_empty());
    let evidence = reader.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.keep_until_ms, Some(observed_at + MAX_CLAIM_AGE_MS));

    // 400+ days after the last entry, the service deletes the tombstone honestly and returns
    // 404: the reader must not raise a rollback alarm.
    s.w.clock.set_ms(START + MAX_CLAIM_AGE_MS + HOUR);
    let lookup = reader.read_claim_with_evidence(&CLAIM).await.unwrap();
    assert!(
        matches!(lookup, ClaimLookup::DeletedAfterFinish(ref ev) if ev.view.status == ClaimStatus::Settled),
        "expected DeletedAfterFinish without alarm, got {lookup:?}"
    );
    assert!(reader.alarm().is_none());

    // Once the reader's finite retention bound passes, the tombstone evidence prunes cleanly.
    s.w.clock.set_ms(observed_at + MAX_CLAIM_AGE_MS + HOUR);
    let _ = reader.read_claim_with_evidence(&[99; 32]).await.unwrap();
    assert_eq!(reader.prune_claim_evidence().await.unwrap(), 1);
    assert!(reader.claim_evidence(&CLAIM).await.unwrap().is_none());
}

#[tokio::test]
async fn test_claims_non_settled_read_or_feed_entry_never_overwrites_kept_settled_view() {
    // Once an app holds a kept SETTLED view (even proofless from reading a tombstone), neither
    // a later `read_claim` returning a recreated FREE claim at step >= held nor feed entries
    // (`receive` -> `feed_claim_entry` -> `keep_entry`) may overwrite that kept SETTLED view or
    // bump its timestamps (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    use pubky_dispatch_core::claims::RECONCILIATION_MS;
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader_by_read = s.join("reader-a").await;
    let mut reader_by_feed = s.join("reader-b").await;
    let deadline = START + HOUR;

    // Writer opens an attempt and settles it into a step-2 tombstone.
    writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    writer
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();

    // Both readers only read the SETTLED tombstone (proofless SETTLED view at step 2).
    for reader in [&mut reader_by_read, &mut reader_by_feed] {
        let read = reader.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(read.view.status, ClaimStatus::Settled);
        assert_eq!(read.view.step, 2);
        let ev = reader.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(ev.view.status, ClaimStatus::Settled);
        assert!(ev.settled_proof.is_none());
    }
    let orig_keep_until = reader_by_read
        .claim_evidence(&CLAIM)
        .await
        .unwrap()
        .unwrap()
        .keep_until_ms;

    // Advance past the tombstone deletion bound, sweep the tombstone, and have writer recreate
    // the claim with a failed attempt -> FREE at step 2. Verify that retrying writer's own
    // attempt after a lost answer still recognizes the kept entry (`repeated: true`).
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    assert!(writer.read_claim(&CLAIM).await.unwrap().is_none());
    let attempt2 = [9u8; 16];
    let later_deadline = deadline + RECONCILIATION_MS + 10 * DAY_MS;
    let first_attempt2 = writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, attempt2, 3600, Some(later_deadline)),
            vec![],
            ObligationDeadline::At(later_deadline),
        )
        .await
        .unwrap();
    assert!(!first_attempt2.repeated);
    let retried_attempt2 = writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, attempt2, 3600, Some(later_deadline)),
            vec![],
            ObligationDeadline::At(later_deadline),
        )
        .await
        .unwrap();
    assert!(
        retried_attempt2.repeated,
        "own attempt entry on recreated claim must stay kept for idempotent retry"
    );
    writer
        .write_claim(
            ClaimOp::failed(CLAIM, 1, attempt2),
            vec![],
            ObligationDeadline::At(later_deadline),
        )
        .await
        .unwrap();

    // 1. Direct `read_claim` returns the service's FREE view at step 2, while kept evidence
    // stays SETTLED at step 2 with its original retention bound untouched.
    let fresh = reader_by_read.read_claim(&CLAIM).await.unwrap().unwrap();
    assert_eq!(fresh.view.status, ClaimStatus::Free);
    assert_eq!(fresh.view.step, 2);
    let kept_after_read = reader_by_read
        .claim_evidence(&CLAIM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept_after_read.view.status, ClaimStatus::Settled);
    assert_eq!(kept_after_read.view.step, 2);
    assert_eq!(kept_after_read.keep_until_ms, orig_keep_until);

    // 2. Routine `receive()` walking the recreated FREE entries in the feed likewise leaves the
    // kept SETTLED view and its original retention bound intact.
    reader_by_feed.receive(None).await.unwrap();
    let kept_after_feed = reader_by_feed
        .claim_evidence(&CLAIM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept_after_feed.view.status, ClaimStatus::Settled);
    assert_eq!(kept_after_feed.view.step, 2);
    assert_eq!(kept_after_feed.keep_until_ms, orig_keep_until);
}

#[tokio::test]
async fn test_claims_missing_before_its_window_is_a_rollback() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    s.w.clock.set_ms(deadline + DAY_MS);
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    let error = app.read_claim(&CLAIM).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
        "{error:?}"
    );
}

/// What an app that saw `CLAIM`'s attempt open, pinned to `deadline`, and still open at each
/// of `reads`, makes of the claim gone at `gone_at`: whether it raises the alarm.
async fn open_claim_gone_at(deadline: Option<u64>, reads: &[u64], gone_at: u64) -> bool {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, deadline),
        vec![],
        ObligationDeadline::NotKnown,
    )
    .await
    .unwrap();
    for at in reads {
        s.w.clock.set_ms(*at);
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(read.view.status, ClaimStatus::Attempting);
    }
    s.w.clock.set_ms(gone_at);
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    let read = app.read_claim_with_evidence(&CLAIM).await;
    if matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))) {
        assert!(app.alarm().is_some());
        return true;
    }
    let Ok(crate::app::ClaimLookup::DeletedAfterFinish(evidence)) = read else {
        panic!("neither the alarm nor the kept evidence: {read:?}");
    };
    // The outcome isn't known: the view stays as it was, for good, and doubtful.
    assert_eq!(evidence.view.status, ClaimStatus::Attempting);
    assert_eq!(evidence.keep_until_ms, None);
    assert!(app.claim_doubt(&CLAIM).await.unwrap().unwrap().doubtful());
    assert!(app.alarm().is_none());
    false
}

#[tokio::test]
async fn test_claims_open_missing_is_a_rollback_until_the_service_may_delete_it() {
    // An attempt the app saw open may have been resolved since, and its claim deleted: its
    // absence is a rollback until the pinned deadline plus the reconciliation window, or 400
    // days after its last entry, and none from that instant (Dispatch wire 6.8).
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let deadline = START + DAY_MS;
    let window = deadline + RECONCILIATION_MS;
    assert!(open_claim_gone_at(Some(deadline), &[], window - 1).await);
    assert!(!open_claim_gone_at(Some(deadline), &[], window).await);
    let aged = START + MAX_CLAIM_AGE_MS;
    assert!(open_claim_gone_at(None, &[], aged - 1).await);
    assert!(!open_claim_gone_at(None, &[], aged).await);
}

#[tokio::test]
async fn test_claims_open_missing_counts_from_the_last_read_that_showed_it_open() {
    // The entry that resolves an attempt a read showed open comes no earlier than that read,
    // so with a pin to "none" the service keeps the claim 400 days from then at least. A
    // pinned deadline doesn't move (Dispatch wire 6.8).
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let last = START + 399 * DAY_MS;
    let reads = [START + 100 * DAY_MS, last];
    let aged = last + MAX_CLAIM_AGE_MS;
    assert!(open_claim_gone_at(None, &reads, START + MAX_CLAIM_AGE_MS).await);
    assert!(open_claim_gone_at(None, &reads, aged - 1).await);
    assert!(!open_claim_gone_at(None, &reads, aged).await);
    assert!(!open_claim_gone_at(Some(START + DAY_MS), &reads, last + 1).await);
}

#[tokio::test]
async fn test_claims_missing_tells_a_pin_beside_a_deadline_set_later() {
    // Found deleted before the app has said what deadline it computes: the pin is told when it
    // does, and not when it says the same again.
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline));
    app.write_claim(attempt, vec![], ObligationDeadline::NotKnown)
        .await
        .unwrap();
    // Not before it is found deleted.
    app.set_obligation_deadline(&CLAIM, ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    app.set_obligation_deadline(&CLAIM, ObligationDeadline::NotKnown)
        .await
        .unwrap();
    s.w.clock.set_ms(deadline + RECONCILIATION_MS);
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    assert_eq!(pins_told(&app.take_events()), 0);
    for times in [1, 0] {
        app.set_obligation_deadline(&CLAIM, ObligationDeadline::NoDeadline)
            .await
            .unwrap();
        assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
        assert_eq!(pins_told(&app.take_events()), times);
    }
}

#[tokio::test]
async fn test_claims_open_missing_is_doubtful_whatever_its_orphan_after() {
    // An attempt may be orphaned later than the service may delete its claim. Once the claim
    // is found gone the attempt may have been carried out, and the service, which holds
    // nothing of it, takes another one: only the doubt holds that back (Dispatch wire 6.8).
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    let long = 45 * DAY_MS / 1000;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, long, Some(deadline)),
        vec![],
        ObligationDeadline::NotKnown,
    )
    .await
    .unwrap();
    s.w.clock.set_ms(deadline + RECONCILIATION_MS);
    // Still there: its owner has it, and nobody else may attempt.
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(!doubt.doubtful(), "{doubt:?}");
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
    assert!(doubt.doubtful());
    assert_eq!(app.doubtful_claims().await.unwrap().len(), 1);
    // Another attempt is taken, so the claim is there again and its attempt isn't orphaned. The
    // one before may still have been carried out.
    let later = deadline + 60 * DAY_MS;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, [7; 16], long, Some(later)),
        vec![],
        ObligationDeadline::At(later),
    )
    .await
    .unwrap();
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
}

#[tokio::test]
async fn test_claims_finished_missing_counts_from_the_last_read_that_showed_it_open() {
    // An app that saw an attempt open, then the claim finished without its entries, knows the
    // last entry came no earlier than the read that still showed the attempt open (Dispatch
    // wire 6.8).
    use crate::app::ClaimLookup;
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let last = START + 100 * DAY_MS;
    for (gone_at, rollback) in [
        (START + MAX_CLAIM_AGE_MS, true),
        (last + MAX_CLAIM_AGE_MS - 1, true),
        (last + MAX_CLAIM_AGE_MS, false),
    ] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        attempt_as(&mut phone, CLAIM, 0, ATTEMPT).await;
        wallet.receive(None).await.unwrap();
        s.w.clock.set_ms(last);
        wallet.read_claim(&CLAIM).await.unwrap().unwrap();
        s.w.clock.advance_ms(HOUR);
        report_as(&mut phone, CLAIM, 1, ATTEMPT, true).await;
        let read = wallet.read_claim(&CLAIM).await.unwrap().unwrap();
        assert!(read.view.tombstone && read.entries.is_empty());
        // The evidence that tells the two apart stays at least as long.
        s.w.clock.set_ms(gone_at);
        wallet.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(wallet.prune_claim_evidence().await.unwrap(), 0, "{gone_at}");
        s.w.dispatch.lock().shared.claims.remove(&CLAIM);
        let read = wallet.read_claim_with_evidence(&CLAIM).await;
        if rollback {
            assert!(
                matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
                "{read:?}"
            );
        } else {
            assert!(
                matches!(read, Ok(ClaimLookup::DeletedAfterFinish(_))),
                "{read:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_claims_doubt_names_an_early_pin() {
    // A pinned deadline before the app's own, or where the app computes none, is an early pin,
    // and the obligation is doubtful (Dispatch wire 6.8).
    use ObligationDeadline::{At, NoDeadline, NotKnown};
    let deadline = START + DAY_MS;
    for (pinned, own, early) in [
        (Some(deadline), At(deadline + 1), true),
        (Some(deadline), NoDeadline, true),
        (Some(deadline), At(deadline), false),
        (Some(deadline), At(deadline - 1), false),
        (Some(deadline), NotKnown, false),
        (None, At(deadline), false),
        (None, NoDeadline, false),
    ] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, pinned),
            vec![],
            own,
        )
        .await
        .unwrap();
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt.early_pin, early, "{pinned:?} beside {own:?}");
        assert_eq!(doubt.doubtful(), early, "{pinned:?} beside {own:?}");
    }
}

/// How often `events` tell that `CLAIM`'s pin differs.
fn pins_told(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::ClaimPinDiffers { claim_key } if *claim_key == CLAIM))
        .count()
}

#[tokio::test]
async fn test_claims_missing_tells_a_differing_pin_once() {
    // Any pin that differs from the app's own deadline, early, later or "none" beside a
    // deadline, is told once the service may have deleted the claim, whether the app last saw
    // it finished or with an attempt open, and not again at the next read (Dispatch wire 6.8).
    use ObligationDeadline::{At, NoDeadline, NotKnown};
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let deadline = START + DAY_MS;
    let window = deadline + RECONCILIATION_MS;
    let aged = START + MAX_CLAIM_AGE_MS;
    for (pinned, own, gone_at, times) in [
        (Some(deadline), NoDeadline, window, 1),
        (Some(deadline), At(deadline + 1), window, 1),
        (Some(deadline), At(deadline - 1), window, 1),
        (Some(deadline), At(deadline), window, 0),
        (Some(deadline), NotKnown, window, 0),
        (None, At(deadline), aged, 1),
        (None, NoDeadline, aged, 0),
    ] {
        for finished in [false, true] {
            let s = Setup::new();
            let mut app = s.join("wallet").await;
            let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, pinned);
            app.write_claim(attempt, vec![], own).await.unwrap();
            if finished {
                let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
                app.write_claim(done, vec![], own).await.unwrap();
            }
            s.w.clock.set_ms(gone_at);
            s.w.dispatch.lock().shared.claims.remove(&CLAIM);
            for times in [times, 0] {
                assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
                assert_eq!(
                    pins_told(&app.take_events()),
                    times,
                    "{pinned:?} beside {own:?}, finished: {finished}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_claims_open_missing_tells_its_pin_once_until_found_again() {
    // The missing claim is read again after every stub. Its pin isn't told again, over a
    // restart either, until a read finds the claim.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let deadline = START + DAY_MS;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline));
    wallet
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    s.w.clock.set_ms(deadline + RECONCILIATION_MS);
    let claim = s.w.dispatch.lock().shared.claims.remove(&CLAIM).unwrap();
    for (other, found_before, times) in [(21, false, 1), (22, false, 0), (23, true, 1)] {
        if found_before {
            // Back, as after a recovery upload, and gone again.
            let back = claim.clone();
            s.w.dispatch.lock().shared.claims.insert(CLAIM, back);
            assert!(wallet.read_claim(&CLAIM).await.unwrap().is_some());
            s.w.dispatch.lock().shared.claims.remove(&CLAIM);
        }
        // Compacted at once, so the wallet's feed shows both entries as stubs.
        attempt_as(&mut phone, [other; 32], 0, ATTEMPT).await;
        report_as(&mut phone, [other; 32], 1, ATTEMPT, true).await;
        let id = wallet.app_id();
        drop(wallet);
        wallet = s.load(id).await.unwrap();
        let from = s.log().len();
        let report = wallet.receive(None).await.unwrap();
        assert_eq!(claim_reads(&s, from), 1);
        assert_eq!(pins_told(&report.events), times, "{:?}", report.events);
    }
}

#[tokio::test]
async fn test_claims_seen_in_the_feed_and_orphaned_is_doubtful() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == CLAIM)),
        "{:?}",
        report.events
    );
    let doubt = wallet.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(!doubt.doubtful(), "{doubt:?}");
    s.w.clock.advance_ms(120_000);
    wallet.receive(None).await.unwrap();
    let doubt = wallet.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
    assert_eq!(wallet.doubtful_claims().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_claims_attempt_refused_in_reconcile_mode() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        s.env_on(store as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let error = restored
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
            vec![],
            ObligationDeadline::NotKnown,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Refused(_)), "{error:?}");
    // Outcomes aren't attempts.
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
        vec![],
        ObligationDeadline::NotKnown,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn test_claims_attempt_answer_lost_is_checked_when_sent_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .is_err()
    );
    // The next write sends it again; its proof gets the attempt's checks and is kept.
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap();
    let events = app.take_events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::AttemptNotHeld { .. })),
        "{events:?}"
    );
    let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.view.status, ClaimStatus::Attempting);
    assert_eq!(evidence.view.owner, Some(app.app_id()));
}

fn claim_changes(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == CLAIM))
        .count()
}

#[tokio::test]
async fn test_claims_entry_met_again_raises_one_change() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .is_err()
    );
    // The read sends the kept attempt again, whose proof the app keeps, then meets the
    // same entry in its feed: one change.
    let report = app.receive(None).await.unwrap();
    assert_eq!(claim_changes(&report.events), 1, "{:?}", report.events);
    let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.view.status, ClaimStatus::Attempting);
    // Its own next entry changes the claim again.
    let done = app
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    assert_eq!(done.view.status, ClaimStatus::Settled);
    assert_eq!(claim_changes(&app.take_events()), 1);
}

/// The claim reads (`GET /claims`) in the router's log from `from` on.
fn claim_reads(s: &Setup, from: usize) -> usize {
    s.log()[from..]
        .iter()
        .filter(|line| line.starts_with("GET ") && line.contains("/claims/"))
        .count()
}

async fn attempt_as(app: &mut App, claim: [u8; 32], step: u64, attempt: [u8; 16]) {
    app.write_claim(
        ClaimOp::attempt(claim, step, attempt, 3600, None),
        vec![],
        ObligationDeadline::NoDeadline,
    )
    .await
    .unwrap();
}

async fn report_as(app: &mut App, claim: [u8; 32], step: u64, attempt: [u8; 16], done: bool) {
    let op = if done {
        ClaimOp::done(claim, step, attempt, Basis::Owner, None).unwrap()
    } else {
        ClaimOp::failed(claim, step, attempt)
    };
    app.write_claim(op, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_claims_compacted_entry_has_the_claim_read_again() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    phone.receive(None).await.unwrap();
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Attempting);
    // The done settles the claim, which is compacted at once: the phone's feed shows both
    // entries as stubs, naming no claim, so it reads the claim again at the end of its read.
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, true).await;
    let from = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    let feed = s.log()[from..]
        .iter()
        .rposition(|line| line.contains("/feed"))
        .unwrap();
    let read = s.log()[from..]
        .iter()
        .position(|line| line.contains("/claims/"))
        .unwrap();
    assert!(read > feed, "the claim is read after the feed");
    assert_eq!(claim_changes(&report.events), 1, "{:?}", report.events);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
    assert!(held.view.tombstone);
    // Held as finished now: later stubs don't have it read again.
    let other = [0x41; 32];
    attempt_as(&mut wallet, other, 0, ATTEMPT).await;
    report_as(&mut wallet, other, 1, ATTEMPT, false).await;
    let from = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0, "{:?}", &s.log()[from..]);
    assert_eq!(claim_changes(&report.events), 0);
}

#[tokio::test]
async fn test_claims_settled_with_an_attempt_open_is_still_read_again() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    // The first attempt fails; a second is opened; late evidence settles the first, so the
    // claim is SETTLED with the second attempt still open, and stays live.
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, false).await;
    attempt_as(&mut wallet, CLAIM, 2, [7; 16]).await;
    wallet
        .write_claim(
            ClaimOp::done(CLAIM, 3, ATTEMPT, Basis::Evidence, Some([8; 32])).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
    assert!(!held.view.tombstone);
    // The open attempt's outcome compacts the claim: it comes as a stub, and the phone,
    // which holds the claim SETTLED but not finished, reads it again.
    report_as(&mut wallet, CLAIM, 4, [7; 16], false).await;
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert!(held.view.tombstone);
    assert_eq!(held.view.step, 5);
}

#[tokio::test]
async fn test_claims_own_compacted_entries_of_a_finished_claim_read_nothing() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, true).await;
    // The wallet holds the claim finished from its own proofs; its own entries, compacted,
    // come as stubs in its feed and have nothing read.
    let from = s.log().len();
    wallet.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0, "{:?}", &s.log()[from..]);
}

#[tokio::test]
async fn test_claims_read_again_at_most_a_bound_per_read() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let claims: Vec<[u8; 32]> = (0..crate::app::CLAIM_REREADS_PER_READ + 2)
        .map(|n| [u8::try_from(n).unwrap() + 0x50; 32])
        .collect();
    for claim in &claims {
        attempt_as(&mut wallet, *claim, 0, ATTEMPT).await;
    }
    phone.receive(None).await.unwrap();
    // One claim's done compacts it: every claim the phone follows is marked. The list of claims
    // answers for that one, but not for the others, whose attempts are orphaned by then: one
    // read reads the bound of them, and the rest wait for the next read, which sees no new
    // stub.
    report_as(&mut wallet, claims[0], 1, ATTEMPT, true).await;
    s.w.clock.advance_ms(3_601_000);
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), crate::app::CLAIM_REREADS_PER_READ);
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0);
    let held = phone.claim_evidence(&claims[0]).await.unwrap().unwrap();
    assert!(held.view.tombstone);
}

#[tokio::test]
async fn test_claims_read_again_that_fails_stays_marked() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    phone.receive(None).await.unwrap();
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, true).await;
    // The claim's read doesn't reach the Dispatch: the feed's read still succeeds, and the
    // claim stays marked.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "claims".into(),
        after: 0,
    });
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_changes(&report.events), 0);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Attempting);
    // Loaded again, as after a crash: the mark was kept, and the next read reads the claim,
    // though its feed shows nothing new.
    let me = phone.app_id();
    drop(phone);
    let mut phone = s.load(me).await.unwrap();
    let from = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    assert_eq!(claim_changes(&report.events), 1);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
}

#[tokio::test]
async fn test_claims_app_without_claims_read_reads_nothing_again() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut writer = s
        .join_with("phone", &[Permission::ClaimsWrite, Permission::ListsRead])
        .await;
    attempt_as(&mut writer, CLAIM, 0, ATTEMPT).await;
    attempt_as(&mut wallet, [0x42; 32], 0, ATTEMPT).await;
    // Every claim item is a stub to it, and it holds its own claim open, but it can't read
    // claims: nothing is read.
    let from = s.log().len();
    writer.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0, "{:?}", &s.log()[from..]);
}

/// An `attempt` kept and never sent, its service time unverifiable when it was written, and
/// reconcile mode begun before it goes: the read that sends it again first can't verify a
/// time either, and its feed shows the continuity unverified (Dispatch spec 8.3). No new
/// attempt is made in reconcile mode (Dispatch spec 12.4): the batch, never applied, is
/// dropped, and the protocol told of it and its attempt.
#[tokio::test]
async fn test_claims_unsent_kept_attempt_isnt_sent_in_reconcile_mode() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    app.receive(None).await.unwrap();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    s.w.dispatch.lock().faults.clear();
    let kept = error.kept_batch().unwrap();
    assert_eq!(app.kept_batches().await.unwrap()[0].1.kept_ms, None);
    // A month later the service checkpointed past the app's position and dropped the
    // stubs behind it.
    s.w.clock.advance_ms(31 * DAY_MS);
    phone
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap();
    {
        let mut inner = s.w.dispatch.lock();
        inner.checkpoint = Some(pubky_dispatch_core::chain::SignedHead::sign(
            &inner.service,
            &inner.identity.public(),
            &inner.tip,
        ));
        inner.dropped_through = inner.seq;
    }
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    app.receive(None).await.unwrap();
    assert!(app.reconcile_mode());
    assert_eq!(app.kept_batches().await.unwrap()[0].0, kept);
    // The next read doesn't send it.
    let report = app.receive(None).await.unwrap();
    let attempts = |s: &Setup| {
        s.w.dispatch
            .applied()
            .iter()
            .filter(|op| matches!(op.body().kind, OpKind::Claim(_)))
            .count()
    };
    assert_eq!(attempts(&s), 0);
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchDropped { batch_id, .. } if *batch_id == kept)),
        "{:?}",
        report.events
    );
    assert!(
        report.events.iter().any(|e| matches!(
            e,
            AppEvent::AttemptDropped { attempt_id, .. } if *attempt_id == ATTEMPT
        )),
        "{:?}",
        report.events
    );
    // Never sent, so never applied: its end says so, by its ID and by its attempt.
    let dropped = Some(crate::app::KeptBatchStatus::Dropped {
        dropped_at_ms: s.w.clock.now_ms(),
        reason: crate::app::KeptBatchDrop::Unsent,
    });
    assert_eq!(app.kept_batch(kept).await.unwrap(), dropped);
    let by_attempt = app
        .kept_attempt(crate::app::ClaimAttempt {
            claim_key: CLAIM,
            attempt_id: ATTEMPT,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (Some(by_attempt.batch_id), Some(by_attempt.status)),
        (Some(kept), dropped)
    );
}

#[tokio::test]
async fn test_claims_attempt_made_again_returns_the_kept_attempt() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None);
    lost(&s, &mut app, attempt).await;
    app.take_events();
    // Made again at once: the kept batch goes first and takes the claim; this call's own
    // attempt meets `409 conflict` showing the claim held by that attempt, so the call
    // returns its outcome, with its proof.
    let written = app
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.attempt_id, ATTEMPT);
    assert_eq!(written.view.status, ClaimStatus::Attempting);
    assert_eq!(written.view.owner, Some(app.app_id()));
    assert_eq!(written.proof.body().step, Some(1));
    // The kept batch's settle, in this call, changed the claim the app holds.
    assert_eq!(claim_changes(&app.take_events()), 1);
    assert!(app.kept_batches().await.unwrap().is_empty());
    // Made again once more: nothing changes in that call, and nothing is raised.
    let written = app
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(claim_changes(&app.take_events()), 0);
}

#[tokio::test]
async fn test_claims_attempt_with_a_new_id_gets_the_conflict() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    lost(
        &s,
        &mut app,
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
    )
    .await;
    // A read settles the kept attempt; the protocol, which never saw it, attempts again
    // under a new ID: the earlier attempt isn't this one, so the conflict stands, and its
    // claim shows the app's own attempt holding the claim.
    app.receive(None).await.unwrap();
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let view = claim_conflict(&error).unwrap();
    assert_eq!(view.attempt_id, Some(ATTEMPT));
    assert_eq!(view.owner, Some(app.app_id()));
}

/// Two devices of one app share its keys (Dispatch spec 3.1 "Several devices"). Device A
/// attempts; device B, which read its feed, attempts the same claim under an ID of its own:
/// A's entry is the app's own, but not B's attempt, so B gets the conflict, and only A
/// carries its attempt out.
#[tokio::test]
async fn test_claims_second_device_attempt_under_its_own_id_gets_the_conflict() {
    let s = Setup::new();
    let mut a = s.join("wallet").await;
    a.set_multi_device(true).await.unwrap();
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        s.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    assert_eq!(a.app_id(), b.app_id());
    attempt_as(&mut a, CLAIM, 0, ATTEMPT).await;
    // Device B reads its feed: A's attempt is the app's own entry, kept at step 0.
    b.receive(None).await.unwrap();
    let error = b
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let view = claim_conflict(&error).unwrap();
    assert_eq!(view.attempt_id, Some(ATTEMPT), "device A's attempt");
    assert_eq!(view.owner, Some(b.app_id()));
    // The same attempt asked again is the app's own entry: repeated.
    let written = b
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.attempt_id, ATTEMPT);
}

/// An own attempt asked again once it is orphaned, its `orphan_after` passed, isn't held by
/// the caller any more: any app may resolve it `unknown` (Dispatch spec 10.2), so the conflict
/// stands.
#[tokio::test]
async fn test_claims_attempt_made_again_once_orphaned_gets_the_conflict() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None);
    lost(&s, &mut app, attempt).await;
    s.w.clock.advance_ms(120_000);
    let error = app
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let view = claim_conflict(&error).unwrap();
    assert!(view.attempt(&ATTEMPT).unwrap().orphaned, "{view:?}");
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(doubt.doubtful(), "{doubt:?}");
}

/// An own outcome of another attempt held at the step asked for is not this entry's
/// outcome: the conflict stands.
#[tokio::test]
async fn test_claims_own_outcome_of_another_attempt_at_the_step_gets_the_conflict() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let other = [0x0d; 16];
    attempt_as(&mut app, CLAIM, 0, ATTEMPT).await;
    report_as(&mut app, CLAIM, 1, ATTEMPT, false).await;
    attempt_as(&mut app, CLAIM, 2, other).await;
    report_as(&mut app, CLAIM, 3, other, false).await;
    // `failed` of the first attempt, asked at step 3, where the own `failed` of the second
    // is held.
    let result = app
        .write_claim(
            ClaimOp::failed(CLAIM, 3, ATTEMPT),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await;
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.code() == Some(ErrorCode::Conflict)),
        "{result:?}"
    );
}

#[tokio::test]
async fn test_claims_outcome_made_again_returns_the_kept_outcome() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    attempt_as(&mut app, CLAIM, 0, ATTEMPT).await;
    let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
    lost(&s, &mut app, done).await;
    app.take_events();
    let written = app
        .write_claim(done, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.attempt_id, ATTEMPT);
    assert_eq!(written.view.status, ClaimStatus::Settled);
    assert_eq!(written.proof.body().step, Some(2));
    assert_eq!(claim_changes(&app.take_events()), 1);
    // A `failed` the same way.
    let other = [0x43; 32];
    attempt_as(&mut app, other, 0, ATTEMPT).await;
    let failed = ClaimOp::failed(other, 1, ATTEMPT);
    lost(&s, &mut app, failed).await;
    let written = app
        .write_claim(failed, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.view.status, ClaimStatus::Free);
}

#[tokio::test]
async fn test_claims_unknown_made_again_returns_the_kept_unknown() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    s.w.clock.advance_ms(120_000);
    let unknown = ClaimOp::unknown(CLAIM, 1, ATTEMPT);
    lost(&s, &mut phone, unknown).await;
    let written = phone
        .write_claim(unknown, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.view.status, ClaimStatus::Free);
}

#[tokio::test]
async fn test_claims_repeated_entry_needs_the_conflict_to_show_it() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    attempt_as(&mut app, CLAIM, 0, ATTEMPT).await;
    let attempting = app.claim_evidence(&CLAIM).await.unwrap().unwrap().view;
    report_as(&mut app, CLAIM, 1, ATTEMPT, true).await;
    let settled = app.claim_evidence(&CLAIM).await.unwrap().unwrap().view;
    let conflict = |view: &ClaimView| Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "claim": view.to_value() }),
    };
    // The own done is held at the step asked for, but the conflict shows the attempt still
    // open: not that done's outcome.
    let mut open = settled.clone();
    open.status = ClaimStatus::Attempting;
    open.attempts[0].outcome = pubky_dispatch_core::claims::Outcome::Open;
    open.attempts[0].resolved_by = None;
    s.w.dispatch.fail_next(conflict(&open));
    let error = app
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    // The own attempt is held at the step asked for, but the conflict shows another owner.
    let mut theirs = attempting.clone();
    theirs.owner = Some([0x55; 16]);
    assert_ne!(theirs.owner, Some(me));
    s.w.dispatch.fail_next(conflict(&theirs));
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
}

#[tokio::test]
async fn test_claims_conflict_not_of_the_own_entry_stands() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    // Another app's attempt holds the claim: the conflict stands.
    attempt_as(&mut phone, CLAIM, 0, ATTEMPT).await;
    wallet.receive(None).await.unwrap();
    let error = wallet
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    // The app's own attempt, past the step asked for: the conflict stands too.
    let other = [0x44; 32];
    attempt_as(&mut wallet, other, 0, ATTEMPT).await;
    report_as(&mut wallet, other, 1, ATTEMPT, false).await;
    let error = wallet
        .write_claim(
            ClaimOp::attempt(other, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    // Its `failed` made again is its own outcome; a `done` where the own attempt was
    // resolved `failed` is of another type: the conflict.
    let error = wallet
        .write_claim(
            ClaimOp::failed(other, 1, ATTEMPT),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await;
    assert!(error.as_ref().is_ok_and(|w| w.repeated), "{error:?}");
    let error = wallet
        .write_claim(
            ClaimOp::done(other, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
}
